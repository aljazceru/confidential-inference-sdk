use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use std::task::Poll;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use confidential_inference_attestation::{
    parse_ppq_ehbp_evidence, sha256_digest, verify_ppq_ehbp_quote, ParsedPpqEvidence,
    PpqEhbpLiveEvidence, SevSnpTinfoilQuoteVerifier, TinfoilAttestationFormat,
};
use confidential_inference_openai::ChatCompletionResponse;
use zeroize::Zeroizing;

use crate::ehbp::EhbpResponseStream;
use crate::http::{
    checked_response_bytes, checked_stream_response, https_or_test_loopback, require_tls_peer,
    take_sse_frame, SseTake, MAX_PROVIDER_RESPONSE_BYTES,
};
use crate::provider::EvidenceStateStore;
use crate::tls::{reqwest_client_builder, CONNECT_TIMEOUT, FETCH_REQUEST_TIMEOUT, READ_TIMEOUT};
use crate::{
    EvidenceRequest, ProviderAdapter, ProviderChatRequest, ProviderChatStream, ProviderError,
    ProviderRequestConfidentiality, Result, RouteDefinition,
};

#[derive(Clone)]
struct Enclave {
    key: [u8; 32],
    domain: String,
}

#[derive(Clone)]
pub struct PpqPrivateHttpProvider {
    routes: Vec<RouteDefinition>,
    api_key: Zeroizing<String>,
    client: reqwest::Client,
    /// Exposes the peer certificate of the router handshake.
    router_client: reqwest::Client,
    state: Arc<Mutex<EvidenceStateStore<Enclave>>>,
}

impl PpqPrivateHttpProvider {
    pub fn new(routes: Vec<RouteDefinition>, api_key: impl Into<String>) -> Result<Self> {
        let client = reqwest_client_builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        let router_client = reqwest_client_builder()
            .tls_info(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        Ok(Self {
            routes,
            api_key: Zeroizing::new(api_key.into()),
            client,
            router_client,
            state: Arc::new(Mutex::new(EvidenceStateStore::new())),
        })
    }

    /// Fetch PPQ's bundle and wrap it as evidence for `route`.
    async fn fetch_bundle(
        &self,
        route: &RouteDefinition,
        request: &EvidenceRequest,
    ) -> Result<PpqEhbpLiveEvidence> {
        let response = self
            .client
            .get(&route.evidence_endpoint)
            .timeout(FETCH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        let bundle = checked_response_bytes(response, "PPQ attestation bundle").await?;
        Ok(PpqEhbpLiveEvidence {
            schema: PpqEhbpLiveEvidence::SCHEMA.into(),
            provider: route.provider.clone(),
            route_id: route.route_id.clone(),
            evidence_family: route.evidence_family.clone(),
            requested_model: request.requested_model.clone(),
            policy_digest: request.policy_digest.clone(),
            evidence_endpoint: route.evidence_endpoint.clone(),
            raw_bundle_base64: STANDARD.encode(bundle),
        })
    }

    /// The SPKI SHA-256 of the certificate serving at the bundle's `domain`,
    /// from a WebPKI-validated handshake.
    async fn router_spki_sha256(&self, domain: &str) -> Result<String> {
        let response = self
            .router_client
            .get(router_probe_url(domain)?)
            .timeout(FETCH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|error| {
                ProviderError::Http(format!("PPQ router handshake failed: {error}"))
            })?;
        Ok(require_tls_peer(&response, "PPQ router handshake")?.spki_sha256)
    }

    /// Posts an EHBP-encrypted invocation to the router; the headers are
    /// shared by the non-streaming and streaming paths.
    async fn post_encrypted(
        &self,
        route: &RouteDefinition,
        enclave: &Enclave,
        encrypted: &crate::ehbp::EncryptedRequest,
    ) -> Result<reqwest::Response> {
        self.client
            .post(format!(
                "{}/chat/completions",
                route.api_base_url.trim_end_matches('/')
            ))
            .bearer_auth(self.api_key.as_str())
            .header("Content-Type", "application/json")
            .header("Ehbp-Encapsulated-Key", hex_encode(&encrypted.enc))
            .header(
                "X-Tinfoil-Enclave-Url",
                format!("https://{}", enclave.domain),
            )
            .header("X-Private-Model", &route.provider_model)
            .header("x-query-source", "api")
            .body(encrypted.body.clone())
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))
    }
}

/// Reads the response nonce header that keys response decryption.
fn response_nonce(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("Ehbp-Response-Nonce")
        .or_else(|| response.headers().get("X-EHbp-Response-Nonce"))
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// How many bundles to try when the bundle's enclave key is not the key the
/// router serves. PPQ caches its bundle, so the first one can predate a
/// router key rotation; a second mismatch is not a race.
///
/// This assumes one enclave key answers at the bundle's `domain` at a time.
/// If PPQ balanced that name over several enclaves with distinct keys, a
/// probe could reach an instance other than the bundle's and miss. The
/// refusal is therefore reported as an outage, which callers may retry or
/// fail over from, not as a verdict on the provider.
const ROUTER_KEY_ATTEMPTS: usize = 2;

/// The URL probed for the router's live certificate. `domain` comes from
/// PPQ's bundle, so it must be a bare DNS name: nothing that could carry a
/// port, path, credentials or another host into the URL.
fn router_probe_url(domain: &str) -> Result<String> {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    // A name whose last label starts with a digit is an IPv4 literal in one
    // of its spellings (`127.0.0.1`, `0x7f.1`, `0177.0.0.1`), never a DNS
    // name under a real top-level domain.
    let numeric_host = domain
        .rsplit('.')
        .next()
        .is_some_and(|label| label.starts_with(|c: char| c.is_ascii_digit()));
    if domain.len() > 253
        || !domain.contains('.')
        || numeric_host
        || domain.parse::<std::net::IpAddr>().is_ok()
        || !domain.split('.').all(label_ok)
    {
        return Err(ProviderError::Adapter(
            "PPQ bundle domain is not a DNS name".into(),
        ));
    }
    Ok(format!("https://{domain}/.well-known/tinfoil-attestation"))
}

/// Authenticate a bundle as far as that is possible without the network,
/// before anything it names is contacted.
///
/// A SEV-SNP bundle carries its own VCEK, so its report is verified here
/// against the pinned AMD roots together with the binding of the enclave
/// certificate (whose names the bundle's `domain` was matched against) into
/// `report_data`. The route's pinned measurement is not known to the adapter
/// and is checked afterwards with the rest of the evidence. A TDX quote needs
/// Intel collateral and is authenticated only in that later step.
fn authenticate_bundle(capture: &PpqEhbpLiveEvidence, parsed: &ParsedPpqEvidence) -> Result<()> {
    match parsed.format {
        TinfoilAttestationFormat::SevSnpGuestV2 => verify_ppq_ehbp_quote(
            capture,
            parsed,
            &SevSnpTinfoilQuoteVerifier::new(parsed.vcek.clone()),
        )
        .map(|_| ())
        .map_err(|error| ProviderError::Adapter(format!("PPQ bundle did not verify: {error}"))),
        TinfoilAttestationFormat::TdxGuestV2 => Ok(()),
    }
}

/// Fetch bundles until one attests the key the router is serving.
///
/// Each bundle goes through `authenticate` before the router named in it is
/// probed. For SEV-SNP that limits the hosts a bundle can make the SDK dial
/// to ones holding a certificate bound into a genuine AMD-signed report; the
/// measurement is not checked at this point, and a TDX bundle is not
/// authenticated at all before the probe. The probe itself is one
/// WebPKI-validated GET to a fixed path on port 443 whose response is
/// discarded.
async fn bundle_served_by_router<Fetch, FetchFuture, Probe, ProbeFuture>(
    mut fetch: Fetch,
    authenticate: impl Fn(&PpqEhbpLiveEvidence, &ParsedPpqEvidence) -> Result<()>,
    probe: Probe,
) -> Result<(PpqEhbpLiveEvidence, ParsedPpqEvidence)>
where
    Fetch: FnMut() -> FetchFuture,
    FetchFuture: std::future::Future<Output = Result<PpqEhbpLiveEvidence>>,
    Probe: Fn(String) -> ProbeFuture,
    ProbeFuture: std::future::Future<Output = Result<String>>,
{
    let mut attempt = 1;
    loop {
        let capture = fetch().await?;
        let parsed = parse_ppq_ehbp_evidence(&capture)
            .map_err(|error| ProviderError::Adapter(error.to_string()))?;
        authenticate(&capture, &parsed)?;
        let live_spki = probe(parsed.domain.clone()).await?;
        if same_spki(&parsed.spki, &live_spki) {
            return Ok((capture, parsed));
        }
        if attempt == ROUTER_KEY_ATTEMPTS {
            return Err(ProviderError::Http(format!(
                "PPQ bundle attests an enclave key that {} is not serving",
                parsed.domain
            )));
        }
        attempt += 1;
    }
}

fn same_spki(left: &str, right: &str) -> bool {
    let bare = |value: &str| value.trim_start_matches("sha256:").to_ascii_lowercase();
    let (left, right) = (bare(left), bare(right));
    left.len() == 64 && left == right
}

fn ensure_route(route: &RouteDefinition) -> Result<()> {
    if route.provider != "ppq"
        || route.evidence_family != "ppq_ehbp"
        || !https_or_test_loopback(&route.api_base_url)
        || !https_or_test_loopback(&route.evidence_endpoint)
    {
        return Err(ProviderError::Compatibility(
            "PPQ requires a ppq_ehbp route with HTTPS endpoints".into(),
        ));
    }
    Ok(())
}

#[async_trait]
impl ProviderAdapter for PpqPrivateHttpProvider {
    fn provider_id(&self) -> &str {
        "ppq"
    }
    fn routes(&self) -> Vec<RouteDefinition> {
        self.routes.clone()
    }

    async fn fetch_evidence(
        &self,
        route: &RouteDefinition,
        request: &EvidenceRequest,
    ) -> Result<Vec<u8>> {
        ensure_route(route)?;
        // The bundle carries no verifier nonce, so nothing in it shows that
        // its enclave is still the one in service. Require the key it attests
        // to be the key the router presents right now.
        let (capture, parsed) = bundle_served_by_router(
            || self.fetch_bundle(route, request),
            authenticate_bundle,
            |domain| async move { self.router_spki_sha256(&domain).await },
        )
        .await?;
        let raw = serde_json::to_vec(&capture)?;
        self.state
            .lock()
            .map_err(|_| ProviderError::Adapter("PPQ evidence state lock poisoned".into()))?
            .insert(
                &route.route_id,
                &sha256_digest(&raw),
                None,
                Enclave {
                    key: parsed.hpke_public_key,
                    domain: parsed.domain,
                },
            );
        Ok(raw)
    }

    async fn chat(
        &self,
        route: &RouteDefinition,
        request: ProviderChatRequest,
    ) -> Result<ChatCompletionResponse> {
        ensure_route(route)?;
        if request.confidentiality() != &ProviderRequestConfidentiality::AdapterManagedEncrypted {
            return Err(ProviderError::Compatibility(
                "PPQ requires adapter-managed E2EE".into(),
            ));
        }
        let enclave = self
            .state
            .lock()
            .map_err(|_| ProviderError::Adapter("PPQ evidence state lock poisoned".into()))?
            .lookup_for_request(route, &request, "PPQ enclave key")?
            .clone();
        let mut body = request.body().clone();
        let model = route
            .provider_model
            .strip_prefix("private/")
            .unwrap_or(&route.provider_model);
        body["model"] = model.into();
        let encrypted = crate::ehbp::encrypt(&enclave.key, &serde_json::to_vec(&body)?)?;
        let response = self.post_encrypted(route, &enclave, &encrypted).await?;
        let nonce = response_nonce(&response);
        let ciphertext = checked_response_bytes(response, "PPQ chat").await?;
        let nonce = nonce
            .ok_or_else(|| ProviderError::Adapter("PPQ response missing EHBP nonce".into()))?;
        let nonce = decode_hex(&nonce)?;
        let plaintext = crate::ehbp::decrypt(
            &encrypted.exported_secret,
            &encrypted.enc,
            &nonce,
            &ciphertext,
        )?;
        serde_json::from_slice(&plaintext).map_err(Into::into)
    }

    /// Streams a PPQ E2EE response. EHBP decrypts length-prefixed chunks in
    /// sequence (each AEAD-sealed, so replay, reorder and tampering fail), and
    /// the OpenAI SSE inside them must carry `data: [DONE]` before EOF — the
    /// protocol itself allows truncation at any chunk boundary, so the sealed
    /// terminator is what proves completeness.
    async fn chat_stream(
        &self,
        route: &RouteDefinition,
        request: ProviderChatRequest,
    ) -> Result<ProviderChatStream> {
        ensure_route(route)?;
        if request.confidentiality() != &ProviderRequestConfidentiality::AdapterManagedEncrypted {
            return Err(ProviderError::Compatibility(
                "PPQ requires adapter-managed E2EE".into(),
            ));
        }
        let enclave = self
            .state
            .lock()
            .map_err(|_| ProviderError::Adapter("PPQ evidence state lock poisoned".into()))?
            .lookup_for_request(route, &request, "PPQ enclave key")?
            .clone();
        let mut body = request.body().clone();
        let model = route
            .provider_model
            .strip_prefix("private/")
            .unwrap_or(&route.provider_model);
        body["model"] = model.into();
        body["stream"] = serde_json::Value::Bool(true);
        let encrypted = crate::ehbp::encrypt(&enclave.key, &serde_json::to_vec(&body)?)?;
        let response = self.post_encrypted(route, &enclave, &encrypted).await?;
        let nonce = response_nonce(&response);
        use futures_util::StreamExt as _;
        let response = checked_stream_response(response, "PPQ E2EE stream").await?;
        let nonce = nonce
            .ok_or_else(|| ProviderError::Adapter("PPQ response missing EHBP nonce".into()))?;
        let material = EhbpResponseStream::new(
            &encrypted.exported_secret,
            &encrypted.enc,
            &decode_hex(&nonce)?,
        )?;
        Ok(ppq_ehbp_sse_stream(
            Box::pin(response.bytes_stream().map(|item| {
                item.map(|bytes| bytes.to_vec())
                    .map_err(|error| ProviderError::Http(error.to_string()))
            })),
            material,
        ))
    }
}

/// Decrypts the EHBP chunk stream and re-emits the OpenAI SSE payloads inside
/// it as complete events. A stream that reaches end-of-input without the
/// sealed `data: [DONE]` terminator is an error, never a clean end.
fn ppq_ehbp_sse_stream(
    source: ProviderChatStream,
    mut material: EhbpResponseStream,
) -> ProviderChatStream {
    let mut source = source;
    let mut sse = Vec::<u8>::new();
    let mut out = VecDeque::<Result<Vec<u8>>>::new();
    let mut saw_done = false;
    let mut ended = false;
    let mut failed = false;
    Box::pin(futures_util::stream::poll_fn(move |cx| loop {
        if let Some(item) = out.pop_front() {
            return Poll::Ready(Some(item));
        }
        if failed || ended {
            return Poll::Ready(None);
        }
        let decrypted = match source.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => material.push(&bytes).map(|_| {
                let mut fragments = Vec::new();
                while let Some(fragment) = material.next_plaintext() {
                    fragments.push(fragment);
                }
                fragments
            }),
            Poll::Ready(Some(Err(error))) => Err(ProviderError::Http(error.to_string())),
            Poll::Ready(None) => {
                ended = true;
                if let Err(error) = material.finish() {
                    failed = true;
                    return Poll::Ready(Some(Err(error)));
                }
                if !saw_done {
                    return Poll::Ready(Some(Err(ProviderError::Adapter(
                        "PPQ E2EE stream ended without [DONE]".into(),
                    ))));
                }
                return Poll::Ready(None);
            }
            Poll::Pending => return Poll::Pending,
        };
        match decrypted {
            Ok(fragments) => {
                for fragment in fragments {
                    sse.extend_from_slice(&fragment);
                }
                if sse.len() > MAX_PROVIDER_RESPONSE_BYTES {
                    failed = true;
                    out.push_back(Err(ProviderError::Http(
                        "PPQ E2EE stream SSE frame exceeds the provider response limit".into(),
                    )));
                }
                loop {
                    match take_sse_frame(&mut sse) {
                        // Nothing after the sealed terminator is delivered.
                        SseTake::Data(payload) if !saw_done => {
                            let mut event = b"data: ".to_vec();
                            event.extend_from_slice(&payload);
                            event.extend_from_slice(b"\n\n");
                            out.push_back(Ok(event));
                        }
                        SseTake::Data(_) => {}
                        SseTake::Done => saw_done = true,
                        SseTake::Invalid(error) => {
                            failed = true;
                            out.push_back(Err(error));
                        }
                        SseTake::Consumed => {}
                        SseTake::Incomplete => break,
                    }
                }
            }
            Err(error) => {
                failed = true;
                out.push_back(Err(error));
            }
        }
    }))
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a string");
    }
    out
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.is_ascii() {
        return Err(ProviderError::Adapter("invalid PPQ response nonce".into()));
    }
    (0..value.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&value[i..i + 2], 16)
                .map_err(|_| ProviderError::Adapter("invalid PPQ response nonce".into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_probe_url_accepts_only_bare_dns_names() {
        assert_eq!(
            router_probe_url("inference.tinfoil.sh").unwrap(),
            "https://inference.tinfoil.sh/.well-known/tinfoil-attestation"
        );
        for domain in [
            "",
            "localhost",
            "inference.tinfoil.sh:8443",
            "inference.tinfoil.sh/path",
            "user@inference.tinfoil.sh",
            "inference.tinfoil.sh#fragment",
            "inference.tinfoil.sh?query",
            "inference..tinfoil.sh",
            ".tinfoil.sh",
            "-bad.tinfoil.sh",
            "bad-.tinfoil.sh",
            "*.tinfoil.sh",
            "inference.tinfoil.sh ",
            "[::1]",
            "ïnference.tinfoil.sh",
            "127.0.0.1",
            "10.0.0.1",
            "0x7f.1",
            "0177.0.0.1",
            "inference.tinfoil.123",
        ] {
            assert!(router_probe_url(domain).is_err(), "{domain:?}");
        }
        assert!(router_probe_url(&format!("{}.sh", "a".repeat(251))).is_err());
        assert!(router_probe_url(&format!("{}.sh", "a".repeat(63))).is_ok());
        assert!(router_probe_url(&format!("{}.sh", "a".repeat(64))).is_err());
        // Digits are fine anywhere but at the start of the last label.
        assert!(router_probe_url("1.example.com").is_ok());
    }

    #[test]
    fn spki_comparison_ignores_prefix_and_case_only() {
        let spki = "ab".repeat(32);
        assert!(same_spki(&spki, &spki));
        assert!(same_spki(&format!("sha256:{spki}"), &spki.to_uppercase()));
        assert!(!same_spki(&spki, &"cd".repeat(32)));
        assert!(!same_spki("", ""));
        assert!(!same_spki("sha256:", "sha256:"));
        assert!(!same_spki(&spki[..62], &spki[..62]));
    }

    fn test_capture() -> PpqEhbpLiveEvidence {
        PpqEhbpLiveEvidence {
            schema: PpqEhbpLiveEvidence::SCHEMA.into(),
            provider: "ppq".into(),
            route_id: "ppq-test".into(),
            evidence_family: "ppq_ehbp".into(),
            requested_model: "private/test".into(),
            policy_digest: "sha256:test".into(),
            evidence_endpoint: "https://api.ppq.ai/private/attestation".into(),
            raw_bundle_base64: STANDARD.encode(include_bytes!(
                "../../confidential-inference-attestation/src/ppq_test_bundle.json"
            )),
        }
    }

    #[tokio::test]
    async fn a_stale_bundle_is_refetched_once_and_then_refused() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let spki = parse_ppq_ehbp_evidence(&test_capture()).unwrap().spki;
        let run = |served: Vec<String>| {
            let spki = spki.clone();
            async move {
                let (fetches, probes) = (AtomicUsize::new(0), AtomicUsize::new(0));
                let outcome = bundle_served_by_router(
                    || {
                        fetches.fetch_add(1, Ordering::SeqCst);
                        async { Ok(test_capture()) }
                    },
                    |_, _| Ok(()),
                    |_| {
                        let answer = served[probes.fetch_add(1, Ordering::SeqCst)].clone();
                        async move { Ok(answer) }
                    },
                )
                .await
                .map(|(_, parsed)| assert_eq!(parsed.spki, spki));
                (outcome, fetches.into_inner(), probes.into_inner())
            }
        };
        let other = "ab".repeat(32);
        // The router serves the attested key: one fetch, one handshake.
        let (outcome, fetches, probes) = run(vec![spki.clone()]).await;
        assert!(outcome.is_ok());
        assert_eq!((fetches, probes), (1, 1));
        // The first bundle predates a rotation; the second fetch agrees.
        let (outcome, fetches, probes) = run(vec![other.clone(), spki.clone()]).await;
        assert!(outcome.is_ok());
        assert_eq!((fetches, probes), (2, 2));
        // Two mismatches are not a race: refused, with no third attempt.
        let (outcome, fetches, probes) = run(vec![other.clone(), other]).await;
        let error = outcome.unwrap_err();
        // An outage callers may fail over from, not a verdict.
        assert!(error.is_retryable_outage(), "{error}");
        let error = error.to_string();
        assert!(error.contains("is not serving"), "{error}");
        assert_eq!((fetches, probes), (2, 2));
    }

    #[tokio::test]
    async fn a_bundle_that_does_not_verify_is_never_probed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let probes = AtomicUsize::new(0);
        // A captured bundle whose VCEK no longer chains to AMD's roots. Its
        // domain still matches the enclave certificate, so it parses.
        let mut bundle: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../confidential-inference-attestation/src/ppq_test_bundle.json"
        ))
        .unwrap();
        let mut vcek = STANDARD.decode(bundle["vcek"].as_str().unwrap()).unwrap();
        let last = vcek.len() - 1;
        vcek[last] ^= 1;
        bundle["vcek"] = STANDARD.encode(vcek).into();
        let mut tampered = test_capture();
        tampered.raw_bundle_base64 = STANDARD.encode(serde_json::to_vec(&bundle).unwrap());
        assert!(parse_ppq_ehbp_evidence(&tampered).is_ok());
        let error = bundle_served_by_router(
            || async { Ok(tampered.clone()) },
            authenticate_bundle,
            |_| {
                probes.fetch_add(1, Ordering::SeqCst);
                async { Ok("ab".repeat(32)) }
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("PPQ bundle did not verify"), "{error}");
        assert_eq!(probes.into_inner(), 0);
    }

    /// Network: fetches PPQ's public bundle and handshakes with its router.
    #[tokio::test]
    #[ignore = "requires live PPQ and Tinfoil network access"]
    async fn live_bundle_enclave_key_is_served_by_the_router() {
        let mut route = crate::ProviderRegistry::phase2_fixtures()
            .unwrap()
            .find_route(Some("tinfoil-fixture"), "llama-3.3-70b")
            .unwrap()
            .1
            .clone();
        route.provider = "ppq".into();
        route.evidence_family = "ppq_ehbp".into();
        route.api_base_url = "https://api.ppq.ai/private/v1".into();
        route.evidence_endpoint = "https://api.ppq.ai/private/attestation".into();
        let provider = PpqPrivateHttpProvider::new(vec![route.clone()], "unused").unwrap();
        let request = EvidenceRequest {
            requested_model: route.provider_model.clone(),
            policy_digest: "sha256:live-test".into(),
            nonce: None,
            accept_kept_evidence: false,
        };
        let raw = provider.fetch_evidence(&route, &request).await.unwrap();
        let capture: PpqEhbpLiveEvidence = serde_json::from_slice(&raw).unwrap();
        let parsed = parse_ppq_ehbp_evidence(&capture).unwrap();
        // The same live bundle is refused when the router serves another key:
        // here the probe is answered with example.com's certificate.
        let other = provider.router_spki_sha256("example.com").await.unwrap();
        assert!(!same_spki(&parsed.spki, &other));
        let error = bundle_served_by_router(
            || provider.fetch_bundle(&route, &request),
            authenticate_bundle,
            |_| {
                let other = other.clone();
                async move { Ok(other) }
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("is not serving"), "{error}");
    }

    #[tokio::test]
    async fn chat_rejects_unknown_evidence_digest_before_dispatch() {
        let mut route = crate::ProviderRegistry::phase2_fixtures()
            .unwrap()
            .find_route(Some("tinfoil-fixture"), "llama-3.3-70b")
            .unwrap()
            .1
            .clone();
        route.provider = "ppq".into();
        route.evidence_family = "ppq_ehbp".into();
        let provider = PpqPrivateHttpProvider::new(vec![route.clone()], "key").unwrap();
        provider.state.lock().unwrap().insert(
            &route.route_id,
            "verified",
            None,
            Enclave {
                key: [1; 32],
                domain: "example.com".into(),
            },
        );
        let request =
            ProviderChatRequest::adapter_managed_encrypt(serde_json::json!({"model":"test"}))
                .with_verified_evidence_digest("other");
        assert!(provider
            .chat(&route, request)
            .await
            .unwrap_err()
            .is_key_rotation());
    }

    /// Builds the enclave side of an EHBP exchange and returns a stream over
    /// `chunks`, sealed exactly as the server frames a response body.
    fn sealed_stream(chunks: Vec<&[u8]>) -> ProviderChatStream {
        use crate::ehbp::{EhbpResponseSealer, EhbpResponseStream};
        use x25519_dalek::{PublicKey, StaticSecret};
        let enclave_secret = StaticSecret::from([9_u8; 32]);
        let enclave_public = PublicKey::from(&enclave_secret);
        let request = crate::ehbp::encrypt(&enclave_public.to_bytes(), b"request").unwrap();
        let response_nonce = [0x44_u8; 32];
        let mut sealer =
            EhbpResponseSealer::new(&request.exported_secret, &request.enc, &response_nonce);
        let mut body = Vec::new();
        for chunk in chunks {
            body.extend_from_slice(&sealer.seal(chunk));
        }
        let material =
            EhbpResponseStream::new(&request.exported_secret, &request.enc, &response_nonce)
                .unwrap();
        ppq_ehbp_sse_stream(
            Box::pin(futures_util::stream::iter(vec![Ok(body)])),
            material,
        )
    }

    #[tokio::test]
    async fn sealed_sse_stream_requires_the_sealed_terminator() {
        let mut stream = sealed_stream(vec![b"data: {\"a\":1}\n\n", b"data: [DONE]\n\n"]);
        let mut events = Vec::new();
        while let Some(item) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
            events.push(item.unwrap());
        }
        // The sealed terminator is consumed, not relayed (the house SSE
        // contract: payloads only, `[DONE]` ends the stream).
        assert_eq!(events, vec![b"data: {\"a\":1}\n\n".to_vec()]);

        let mut stream = sealed_stream(vec![b"data: {\"a\":1}\n\n"]);
        let mut last = None;
        while let Some(item) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
            last = Some(item);
        }
        let error = last.unwrap().unwrap_err().to_string();
        assert!(error.contains("without [DONE]"), "{error}");
    }
}
