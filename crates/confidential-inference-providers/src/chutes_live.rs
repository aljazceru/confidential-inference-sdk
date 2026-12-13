use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use confidential_inference_attestation::{
    chutes_expected_report_data_prefix, sha256_digest, ChutesLiveEvidence,
    NvidiaGpuAttestationEvidence,
};
use confidential_inference_openai::ChatCompletionResponse;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use futures_util::Stream;
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
    MlKem768,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

use crate::http::{checked_response_bytes, https_or_test_loopback};
use crate::nvidia::NvidiaNrasRemoteClient;
use crate::provider::EvidenceStateStore;
use crate::tls::{reqwest_client_builder, CONNECT_TIMEOUT, FETCH_REQUEST_TIMEOUT, READ_TIMEOUT};
use crate::{
    EvidenceRequest, ProviderAdapter, ProviderChatRequest, ProviderChatStream, ProviderError,
    ProviderRequestConfidentiality, Result, RouteDefinition,
};

const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1_184;
const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1_088;
const CHACHA_NONCE_BYTES: usize = 12;
const CHACHA_TAG_BYTES: usize = 16;
const MAX_DECRYPTED_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const E2EE_REQUEST_INFO: &[u8] = b"e2e-req-v1";
const E2EE_RESPONSE_INFO: &[u8] = b"e2e-resp-v1";
const E2EE_STREAM_INFO: &[u8] = b"e2e-stream-v1";
/// Cap on one outer SSE event line: the envelope comes from the relay and a
/// legitimate sealed frame carries one small OpenAI SSE line.
const STREAM_LINE_MAX_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct ChutesApiKey(Zeroizing<String>);

impl ChutesApiKey {
    fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for ChutesApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

#[derive(Clone, Debug)]
struct AttestedChutesInstance {
    chute_id: String,
    instance_id: String,
    e2e_public_key_base64: String,
    invocation_nonces: VecDeque<String>,
}

#[derive(Clone, Debug)]
pub struct ChutesHttpProvider {
    provider_id: String,
    routes: Vec<RouteDefinition>,
    api_key: ChutesApiKey,
    client: reqwest::Client,
    nras_client: Option<NvidiaNrasRemoteClient>,
    attested_instances: Arc<Mutex<EvidenceStateStore<AttestedChutesInstance>>>,
}

impl ChutesHttpProvider {
    pub fn new(
        provider_id: impl Into<String>,
        routes: Vec<RouteDefinition>,
        api_key: impl Into<String>,
    ) -> Result<Self> {
        let client = reqwest_client_builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        Ok(Self::with_clients(
            provider_id,
            routes,
            api_key.into(),
            client,
            Some(NvidiaNrasRemoteClient::with_default_http()?),
        ))
    }

    pub fn with_clients(
        provider_id: impl Into<String>,
        routes: Vec<RouteDefinition>,
        api_key: String,
        client: reqwest::Client,
        nras_client: Option<NvidiaNrasRemoteClient>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            routes,
            api_key: ChutesApiKey::new(api_key),
            client,
            nras_client,
            attested_instances: Arc::new(Mutex::new(EvidenceStateStore::new())),
        }
    }

    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request.bearer_auth(self.api_key.expose())
    }

    async fn resolve_chute_id(&self, route: &RouteDefinition) -> Result<String> {
        let url = format!("{}/models", route.api_base_url.trim_end_matches('/'));
        let response = self
            .authorize(self.client.get(url).timeout(FETCH_REQUEST_TIMEOUT))
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        let body = checked_response_bytes(response, "Chutes model discovery").await?;
        let model_list: ChutesModelList = serde_json::from_slice(&body)?;
        model_list
            .data
            .into_iter()
            .find(|model| model.id == route.provider_model)
            .and_then(|model| model.chute_id)
            .filter(|chute_id| !chute_id.trim().is_empty())
            .ok_or_else(|| {
                ProviderError::Adapter(format!(
                    "Chutes model {} did not resolve to a chute_id",
                    route.provider_model
                ))
            })
    }

    async fn discover_instance(
        &self,
        route: &RouteDefinition,
        chute_id: &str,
    ) -> Result<ChutesDiscoveredInstance> {
        let control_base = control_api_base(&route.evidence_endpoint)?;
        let url = format!(
            "{}/e2e/instances/{}",
            control_base.trim_end_matches('/'),
            chute_id
        );
        let response = self
            .authorize(self.client.get(url).timeout(FETCH_REQUEST_TIMEOUT))
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        // A chute with no running instance answers 404 here. That is the
        // same factual state as an empty instance list below — nothing to
        // attest — not a provider fault, so it reads as `Unavailable`.
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(ProviderError::Unavailable(format!(
                "Chutes has no active instance for chute {chute_id}"
            )));
        }
        let body = checked_response_bytes(response, "Chutes E2EE instance discovery").await?;
        let discovery: ChutesInstanceDiscovery = serde_json::from_slice(&body)?;
        discovery
            .instances
            .into_iter()
            .find(|instance| {
                !instance.instance_id.trim().is_empty()
                    && !instance.nonces.is_empty()
                    && STANDARD
                        .decode(&instance.e2e_pubkey)
                        .is_ok_and(|key| key.len() == ML_KEM_768_PUBLIC_KEY_BYTES)
            })
            .ok_or_else(|| {
                ProviderError::Unavailable("Chutes has no active ML-KEM-768 E2EE instance".into())
            })
    }

    async fn fetch_instance_evidence(
        &self,
        route: &RouteDefinition,
        instance_id: &str,
        nonce: &str,
    ) -> Result<ChutesInstanceEvidence> {
        let control_base = control_api_base(&route.evidence_endpoint)?;
        let url = format!(
            "{}/instances/{}/evidence",
            control_base.trim_end_matches('/'),
            instance_id
        );
        let response = self
            .authorize(
                self.client
                    .get(url)
                    .query(&[("nonce", nonce)])
                    .timeout(FETCH_REQUEST_TIMEOUT),
            )
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        let body = checked_response_bytes(response, "Chutes instance evidence").await?;
        let evidence: ChutesInstanceEvidence = serde_json::from_slice(&body)?;
        if evidence
            .instance_id
            .as_deref()
            .is_some_and(|returned| returned != instance_id)
        {
            return Err(ProviderError::key_rotation(
                route.route_id.clone(),
                "Chutes evidence returned a different instance_id",
            ));
        }
        Ok(evidence)
    }

    async fn gpu_attestation(
        &self,
        gpu_evidence: &[Value],
        nonce: &str,
    ) -> Result<Option<NvidiaGpuAttestationEvidence>> {
        if gpu_evidence.is_empty() {
            return Ok(None);
        }
        let payload = serde_json::to_vec(gpu_evidence)?;
        let arch = gpu_evidence
            .first()
            .and_then(|entry| entry.get("arch"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let evidence = NvidiaGpuAttestationEvidence {
            schema: NvidiaGpuAttestationEvidence::SCHEMA.into(),
            attestation_format: NvidiaGpuAttestationEvidence::NRAS_GPU_EVIDENCE_V3.into(),
            nonce: nonce.to_owned(),
            arch,
            payload_sha256: Some(sha256_digest(&payload)),
            raw_payload_base64: Some(STANDARD.encode(payload)),
            nras_token: None,
            nras_gpu_tokens: None,
        };
        match &self.nras_client {
            Some(client) => client.attest_gpu_evidence(&evidence).await.map(Some),
            None => Ok(Some(evidence)),
        }
    }

    fn take_attested_invocation(
        &self,
        route: &RouteDefinition,
        request: &ProviderChatRequest,
    ) -> Result<(AttestedChutesInstance, String)> {
        let mut instances = self.attested_instances.lock().map_err(|_| {
            ProviderError::Adapter("Chutes attested-instance state lock is poisoned".into())
        })?;
        let instance =
            instances.lookup_for_request_mut(route, request, "Chutes attested instance")?;
        let nonce = instance.invocation_nonces.pop_front().ok_or_else(|| {
            ProviderError::key_rotation(
                route.route_id.clone(),
                "attested Chutes instance has no unused invocation nonces",
            )
        })?;
        Ok((instance.clone(), nonce))
    }
}

#[async_trait]
impl ProviderAdapter for ChutesHttpProvider {
    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn routes(&self) -> Vec<RouteDefinition> {
        self.routes.clone()
    }

    async fn fetch_evidence(
        &self,
        route: &RouteDefinition,
        request: &EvidenceRequest,
    ) -> Result<Vec<u8>> {
        ensure_chutes_route(route, &self.provider_id)?;
        let request_nonce = request.nonce.as_deref().ok_or_else(|| {
            ProviderError::Compatibility(
                "Chutes live evidence requires a per-request 32-byte nonce".into(),
            )
        })?;
        validate_nonce(request_nonce, "Chutes evidence nonce")?;
        let chute_id = self.resolve_chute_id(route).await?;
        let instance = self.discover_instance(route, &chute_id).await?;
        let evidence = self
            .fetch_instance_evidence(route, &instance.instance_id, request_nonce)
            .await?;
        let gpu_nonce = chutes_expected_report_data_prefix(request_nonce, &instance.e2e_pubkey)
            .ok_or_else(|| {
                ProviderError::Adapter(
                    "Chutes evidence challenge or E2EE public key is malformed".into(),
                )
            })?;
        let gpu_attestation = self
            .gpu_attestation(&evidence.gpu_evidence, &gpu_nonce)
            .await?;

        let capture = ChutesLiveEvidence {
            schema: ChutesLiveEvidence::SCHEMA.into(),
            provider: route.provider.clone(),
            route_id: route.route_id.clone(),
            evidence_family: route.evidence_family.clone(),
            requested_model: request.requested_model.clone(),
            policy_digest: request.policy_digest.clone(),
            request_nonce: request_nonce.to_owned(),
            evidence_endpoint: route.evidence_endpoint.clone(),
            chute_id: chute_id.clone(),
            instance_id: instance.instance_id.clone(),
            e2e_public_key_base64: instance.e2e_pubkey.clone(),
            quote_base64: evidence.quote,
            certificate_der_base64: evidence.certificate,
            gpu_attestation,
        };
        let serialized = serde_json::to_vec(&capture)?;

        self.attested_instances
            .lock()
            .map_err(|_| {
                ProviderError::Adapter("Chutes attested-instance state lock is poisoned".into())
            })?
            .insert(
                &route.route_id,
                &sha256_digest(&serialized),
                None,
                AttestedChutesInstance {
                    chute_id,
                    instance_id: instance.instance_id,
                    e2e_public_key_base64: instance.e2e_pubkey,
                    invocation_nonces: instance.nonces.into(),
                },
            );
        Ok(serialized)
    }

    async fn chat(
        &self,
        route: &RouteDefinition,
        request: ProviderChatRequest,
    ) -> Result<ChatCompletionResponse> {
        ensure_chutes_route(route, &self.provider_id)?;
        if request.confidentiality() != &ProviderRequestConfidentiality::AdapterManagedEncrypted {
            return Err(ProviderError::Compatibility(
                "Chutes live chat requires adapter-managed E2EE".into(),
            ));
        }
        let (instance, invocation_nonce) = self.take_attested_invocation(route, &request)?;
        let encrypted = encrypt_request(&instance.e2e_public_key_base64, request.body())?;
        let control_base = control_api_base(&route.evidence_endpoint)?;
        let response = self
            .authorize(
                self.client
                    .post(format!("{}/e2e/invoke", control_base.trim_end_matches('/')))
                    .header("X-Chute-Id", &instance.chute_id)
                    .header("X-Instance-Id", &instance.instance_id)
                    .header("X-E2E-Nonce", invocation_nonce)
                    .header("X-E2E-Stream", "false")
                    .header("X-E2E-Path", "/v1/chat/completions")
                    .header("Content-Type", "application/octet-stream")
                    .body(encrypted.blob),
            )
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        let body = checked_response_bytes(response, "Chutes E2EE invocation").await?;
        let plaintext = decrypt_response(&body, &encrypted.response_decapsulation_key)?;
        serde_json::from_slice(&plaintext).map_err(Into::into)
    }

    /// Streams a Chutes E2EE response: one `e2e_init` keys the stream and every
    /// `e2e` frame decrypts to one OpenAI SSE line. What the stream guarantees
    /// is what the wire gives — per-frame AEAD and a sealed terminator, no
    /// ordering or completeness binding across frames. Usage rides the sealed
    /// frames; the relay's plaintext `usage` events are billing-side and read
    /// only by Chutes.
    async fn chat_stream(
        &self,
        route: &RouteDefinition,
        request: ProviderChatRequest,
    ) -> Result<ProviderChatStream> {
        ensure_chutes_route(route, &self.provider_id)?;
        if request.confidentiality() != &ProviderRequestConfidentiality::AdapterManagedEncrypted {
            return Err(ProviderError::Compatibility(
                "Chutes live chat requires adapter-managed E2EE".into(),
            ));
        }
        let (instance, invocation_nonce) = self.take_attested_invocation(route, &request)?;
        let mut body = request.body().clone();
        body["stream"] = Value::Bool(true);
        let encrypted = encrypt_request(&instance.e2e_public_key_base64, &body)?;
        let control_base = control_api_base(&route.evidence_endpoint)?;
        let response = self
            .authorize(
                self.client
                    .post(format!("{}/e2e/invoke", control_base.trim_end_matches('/')))
                    .header("X-Chute-Id", &instance.chute_id)
                    .header("X-Instance-Id", &instance.instance_id)
                    .header("X-E2E-Nonce", invocation_nonce)
                    .header("X-E2E-Stream", "true")
                    .header("X-E2E-Path", "/v1/chat/completions")
                    .header("Content-Type", "application/octet-stream")
                    .body(encrypted.blob),
            )
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        let response = crate::http::checked_stream_response(response, "Chutes E2EE stream").await?;
        Ok(chutes_stream(
            response,
            encrypted.response_decapsulation_key,
        ))
    }
}

/// Decodes the outer SSE envelope of a Chutes E2EE stream into normalized
/// OpenAI SSE events. Feed raw response bytes, then `finish` at end of source.
struct ChutesStreamDecoder {
    decap_key: <MlKem768 as Kem>::DecapsulationKey,
    stream_key: Option<[u8; 32]>,
    sealed_done: bool,
    line: Vec<u8>,
    out: VecDeque<Result<Vec<u8>>>,
    failed: bool,
}

impl ChutesStreamDecoder {
    fn new(decap_key: <MlKem768 as Kem>::DecapsulationKey) -> Self {
        Self {
            decap_key,
            stream_key: None,
            sealed_done: false,
            line: Vec::new(),
            out: VecDeque::new(),
            failed: false,
        }
    }

    fn fail(&mut self, error: ProviderError) {
        self.failed = true;
        self.out.push_back(Err(error));
    }

    fn push(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.failed {
                return;
            }
            if byte == b'\n' {
                let line = std::mem::take(&mut self.line);
                self.handle_line(&line);
            } else {
                self.line.push(byte);
                if self.line.len() > STREAM_LINE_MAX_BYTES {
                    self.fail(ProviderError::Adapter(
                        "Chutes E2EE stream event exceeds the size cap".into(),
                    ));
                }
            }
        }
    }

    fn finish(&mut self) {
        if self.failed {
            return;
        }
        if !self.line.is_empty() {
            let line = std::mem::take(&mut self.line);
            self.handle_line(&line);
        }
        if !self.failed && !self.sealed_done {
            // Only the sealed terminator proves the completion ended where the
            // enclave said; a truncated stream must not look like success.
            self.fail(ProviderError::Adapter(
                "Chutes E2EE stream ended without a sealed [DONE]".into(),
            ));
        }
    }

    fn handle_line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(payload) = line.strip_prefix(b"data:") else {
            return;
        };
        let payload = payload.strip_prefix(b" ").unwrap_or(payload);
        if payload == b"[DONE]" {
            // The plaintext terminator is forgeable by the relay; the sealed
            // one inside the encrypted channel is authoritative. Ignored.
            return;
        }
        let Ok(event) = serde_json::from_slice::<Value>(payload) else {
            return;
        };
        if let Some(init) = event.get("e2e_init").and_then(Value::as_str) {
            self.handle_init(init);
        } else if let Some(frame) = event.get("e2e").and_then(Value::as_str) {
            self.handle_frame(frame);
        } else if let Some(error) = event.get("e2e_error") {
            self.fail(ProviderError::Adapter(format!("Chutes e2e_error: {error}")));
        }
        // `usage`-only and unknown plaintext events are billing-side relays.
    }

    fn handle_init(&mut self, init: &str) {
        if self.stream_key.is_some() {
            self.fail(ProviderError::Adapter(
                "Chutes E2EE stream sent a second e2e_init".into(),
            ));
            return;
        }
        let Ok(decoded) = STANDARD.decode(init) else {
            self.fail(ProviderError::Adapter(
                "Chutes e2e_init is not base64".into(),
            ));
            return;
        };
        let Ok(ciphertext) = decoded.as_slice().try_into() else {
            self.fail(ProviderError::Adapter(
                "Chutes e2e_init ciphertext has wrong size".into(),
            ));
            return;
        };
        let secret = self.decap_key.decapsulate(&ciphertext);
        match derive_key(
            secret.as_ref(),
            &ciphertext[..ML_KEM_768_CIPHERTEXT_BYTES],
            E2EE_STREAM_INFO,
        ) {
            Ok(key) => self.stream_key = Some(key),
            Err(error) => self.fail(error),
        }
    }

    fn handle_frame(&mut self, frame: &str) {
        let Some(key) = self.stream_key else {
            self.fail(ProviderError::Adapter(
                "Chutes E2EE frame arrived before e2e_init".into(),
            ));
            return;
        };
        let Ok(raw) = STANDARD.decode(frame) else {
            self.fail(ProviderError::Adapter(
                "Chutes E2EE frame is not base64".into(),
            ));
            return;
        };
        if raw.len() < CHACHA_NONCE_BYTES + CHACHA_TAG_BYTES {
            self.fail(ProviderError::Adapter(
                "Chutes E2EE frame is truncated".into(),
            ));
            return;
        }
        let (nonce, sealed) = raw.split_at(CHACHA_NONCE_BYTES);
        let Ok(plaintext) = ChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| ())
            .and_then(|cipher| {
                cipher
                    .decrypt(
                        <&Nonce>::try_from(nonce).expect("validated Chutes nonce length"),
                        sealed,
                    )
                    .map_err(|_| ())
            })
        else {
            self.fail(ProviderError::Adapter(
                "Chutes E2EE frame authentication failed".into(),
            ));
            return;
        };
        self.emit_sealed(&plaintext);
    }

    /// A sealed frame carries one OpenAI SSE line (per the wire, sometimes bare
    /// JSON); re-emit it as one well-formed event for the shared SSE parser.
    fn emit_sealed(&mut self, plaintext: &[u8]) {
        for line in plaintext.split(|byte| *byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let payload = line
                .strip_prefix(b"data: ")
                .or_else(|| line.strip_prefix(b"data:"))
                .unwrap_or(line);
            if payload == b"[DONE]" {
                self.sealed_done = true;
                self.out.push_back(Ok(b"data: [DONE]\n\n".to_vec()));
                continue;
            }
            let mut event = b"data: ".to_vec();
            event.extend_from_slice(payload);
            event.extend_from_slice(b"\n\n");
            self.out.push_back(Ok(event));
        }
    }
}

fn chutes_stream(
    response: reqwest::Response,
    decap_key: <MlKem768 as Kem>::DecapsulationKey,
) -> ProviderChatStream {
    let mut source = Box::pin(response.bytes_stream());
    let mut decoder = ChutesStreamDecoder::new(decap_key);
    let mut ended = false;
    Box::pin(futures_util::stream::poll_fn(move |cx| loop {
        if let Some(item) = decoder.out.pop_front() {
            return std::task::Poll::Ready(Some(item));
        }
        if ended || decoder.failed {
            return std::task::Poll::Ready(None);
        }
        match source.as_mut().poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(bytes))) => decoder.push(&bytes),
            std::task::Poll::Ready(Some(Err(error))) => {
                decoder.fail(ProviderError::Http(error.to_string()));
            }
            std::task::Poll::Ready(None) => {
                ended = true;
                decoder.finish();
            }
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
    }))
}

struct EncryptedChutesRequest {
    blob: Vec<u8>,
    response_decapsulation_key: <MlKem768 as Kem>::DecapsulationKey,
}

fn encrypt_request(e2e_public_key_base64: &str, body: &Value) -> Result<EncryptedChutesRequest> {
    let public_key_bytes = STANDARD.decode(e2e_public_key_base64).map_err(|error| {
        ProviderError::Adapter(format!("Chutes E2EE public key is not base64: {error}"))
    })?;
    let public_key = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(&public_key_bytes)
        .map_err(|_| ProviderError::Adapter("Chutes ML-KEM-768 public key is invalid".into()))?;
    let (request_ciphertext, shared_secret) = public_key.encapsulate();
    let request_key = derive_key(
        shared_secret.as_ref(),
        request_ciphertext.as_ref(),
        E2EE_REQUEST_INFO,
    )?;

    let (response_decapsulation_key, response_public_key) = MlKem768::generate_keypair();
    let mut payload = body.clone();
    let fields = payload
        .as_object_mut()
        .ok_or_else(|| ProviderError::Adapter("Chutes chat payload is not a JSON object".into()))?;
    fields.insert(
        "e2e_response_pk".into(),
        Value::String(STANDARD.encode(response_public_key.to_bytes())),
    );
    let plaintext = serde_json::to_vec(&payload)?;
    let compressed = gzip(&plaintext)?;
    let mut nonce = [0_u8; CHACHA_NONCE_BYTES];
    getrandom::fill(&mut nonce).expect("OS randomness unavailable");
    let encrypted = ChaCha20Poly1305::new_from_slice(&request_key)
        .map_err(|_| ProviderError::Adapter("invalid Chutes request key".into()))?
        .encrypt((&nonce).into(), compressed.as_ref())
        .map_err(|_| ProviderError::Adapter("Chutes request encryption failed".into()))?;

    let mut blob =
        Vec::with_capacity(ML_KEM_768_CIPHERTEXT_BYTES + CHACHA_NONCE_BYTES + encrypted.len());
    blob.extend_from_slice(request_ciphertext.as_ref());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&encrypted);
    Ok(EncryptedChutesRequest {
        blob,
        response_decapsulation_key,
    })
}

fn decrypt_response(
    blob: &[u8],
    response_decapsulation_key: &<MlKem768 as Kem>::DecapsulationKey,
) -> Result<Vec<u8>> {
    let minimum = ML_KEM_768_CIPHERTEXT_BYTES + CHACHA_NONCE_BYTES + CHACHA_TAG_BYTES;
    if blob.len() < minimum {
        return Err(ProviderError::Adapter(
            "Chutes E2EE response is truncated".into(),
        ));
    }
    let (ciphertext_bytes, rest) = blob.split_at(ML_KEM_768_CIPHERTEXT_BYTES);
    let (nonce, encrypted) = rest.split_at(CHACHA_NONCE_BYTES);
    let ciphertext = ciphertext_bytes.try_into().map_err(|_| {
        ProviderError::Adapter("Chutes response ML-KEM ciphertext has wrong size".into())
    })?;
    let shared_secret = response_decapsulation_key.decapsulate(&ciphertext);
    let response_key = derive_key(shared_secret.as_ref(), ciphertext_bytes, E2EE_RESPONSE_INFO)?;
    let compressed = ChaCha20Poly1305::new_from_slice(&response_key)
        .map_err(|_| ProviderError::Adapter("invalid Chutes response key".into()))?
        .decrypt(
            <&Nonce>::try_from(nonce).expect("validated Chutes nonce length"),
            encrypted,
        )
        .map_err(|_| ProviderError::Adapter("Chutes response authentication failed".into()))?;
    gunzip_bounded(&compressed)
}

fn derive_key(shared_secret: &[u8], ciphertext: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let salt = ciphertext.get(..16).ok_or_else(|| {
        ProviderError::Adapter("Chutes ML-KEM ciphertext is too short for HKDF salt".into())
    })?;
    let mut key = [0_u8; 32];
    Hkdf::<Sha256>::new(Some(salt), shared_secret)
        .expand(info, &mut key)
        .map_err(|_| ProviderError::Adapter("Chutes HKDF expansion failed".into()))?;
    Ok(key)
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(bytes)
        .map_err(|error| ProviderError::Adapter(format!("Chutes gzip failed: {error}")))?;
    encoder
        .finish()
        .map_err(|error| ProviderError::Adapter(format!("Chutes gzip failed: {error}")))
}

fn gunzip_bounded(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take((MAX_DECRYPTED_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|error| ProviderError::Adapter(format!("Chutes gunzip failed: {error}")))?;
    if out.len() > MAX_DECRYPTED_RESPONSE_BYTES {
        return Err(ProviderError::Adapter(
            "Chutes decrypted response exceeds size limit".into(),
        ));
    }
    Ok(out)
}

fn ensure_chutes_route(route: &RouteDefinition, provider: &str) -> Result<()> {
    if route.provider != provider {
        return Err(ProviderError::Adapter(format!(
            "route {} belongs to provider {}, not {}",
            route.route_id, route.provider, provider
        )));
    }
    if route.evidence_family != "chutes_live_e2ee" {
        return Err(ProviderError::Compatibility(format!(
            "route {} is not a Chutes live-E2EE route",
            route.route_id
        )));
    }
    require_https(&route.api_base_url, "api_base_url", &route.route_id)?;
    require_https(
        &route.evidence_endpoint,
        "evidence_endpoint",
        &route.route_id,
    )
}

fn require_https(url: &str, field: &str, route_id: &str) -> Result<()> {
    if https_or_test_loopback(url) {
        Ok(())
    } else {
        Err(ProviderError::Compatibility(format!(
            "route {route_id} {field} must use https"
        )))
    }
}

fn control_api_base(evidence_endpoint: &str) -> Result<String> {
    let url = reqwest::Url::parse(evidence_endpoint).map_err(|error| {
        ProviderError::Compatibility(format!("invalid Chutes evidence endpoint: {error}"))
    })?;
    let host = url.host_str().ok_or_else(|| {
        ProviderError::Compatibility("Chutes evidence endpoint has no host".into())
    })?;
    let mut base = format!("{}://{}", url.scheme(), host);
    if let Some(port) = url.port() {
        base.push_str(&format!(":{port}"));
    }
    Ok(base)
}

fn validate_nonce(nonce: &str, field: &str) -> Result<()> {
    if nonce.len() == 64 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(ProviderError::Adapter(format!(
            "{field} must be exactly 32 bytes of hex"
        )))
    }
}

#[derive(Debug, Deserialize)]
struct ChutesModelList {
    data: Vec<ChutesModel>,
}

#[derive(Debug, Deserialize)]
struct ChutesModel {
    id: String,
    #[serde(default)]
    chute_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChutesInstanceDiscovery {
    instances: Vec<ChutesDiscoveredInstance>,
}

#[derive(Clone, Debug, Deserialize)]
struct ChutesDiscoveredInstance {
    instance_id: String,
    e2e_pubkey: String,
    nonces: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ChutesInstanceEvidence {
    quote: String,
    gpu_evidence: Vec<Value>,
    certificate: String,
    #[serde(default)]
    instance_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{
        ChutesHttpProvider, EvidenceRequest, ProviderAdapter, ProviderError, RouteDefinition,
    };
    use crate::{EncryptionRequirement, RouteLifecycle, StreamingSupport};
    use confidential_inference_attestation::{
        AliasConfidence, BoundDataRequirement, ChannelBindingKind, FreshnessClass,
        ResponseIntegrityRequirement, TrustTier,
    };

    /// The regression (live 2026-12-08): a per-session Chutes pin made the
    /// SDK stop sending an evidence nonce, and every dispatch died here on
    /// the precondition — before any network I/O. The nonce is the channel
    /// binding input (quote report data binds nonce + E2EE key + cert), so
    /// the adapter requires it unconditionally; the freshness class only
    /// decides whether the *policy* compares it.
    #[tokio::test]
    async fn evidence_requires_a_nonce_before_any_network_io() {
        let route = RouteDefinition {
            route_id: "chutes:m:live".into(),
            route_status: RouteLifecycle::Active,
            provider: "chutes".into(),
            provider_model: "m".into(),
            evidence_family: "chutes_live_e2ee".into(),
            api_base_url: "https://llm.chutes.ai/v1".into(),
            evidence_endpoint: "https://api.chutes.ai/instances/i/evidence".into(),
            adapter_version: "chutes-live-v1".into(),
            freshness_class: FreshnessClass::PerSession,
            channel_binding_kind: ChannelBindingKind::AttestedAppE2ee,
            trust_tier: TrustTier::AppE2ee,
            request_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
            response_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
            response_integrity_requirement: ResponseIntegrityRequirement::AnyBound,
            accepted_gpu_tees: vec![],
            request_encryption: EncryptionRequirement::Required,
            response_decryption: EncryptionRequirement::Required,
            streaming: StreamingSupport::Unsupported,
            alias_confidence: AliasConfidence::ProviderDeclared,
        };
        let provider = ChutesHttpProvider::with_clients(
            "chutes",
            vec![route.clone()],
            "test-key".to_string(),
            // A client that cannot reach anything: if the request got past
            // the nonce precondition it would fail with a transport error,
            // which is a different variant and fails this test.
            reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_millis(50))
                .build()
                .unwrap(),
            None,
        );
        let request = EvidenceRequest {
            requested_model: "m".into(),
            policy_digest: "sha256:test".into(),
            nonce: None,
        };
        let error = provider
            .fetch_evidence(&route, &request)
            .await
            .expect_err("no nonce must be refused");
        assert!(
            matches!(error, ProviderError::Compatibility(ref message) if message.contains("nonce")),
            "got {error:?}"
        );

        // With a nonce the adapter proceeds past the precondition (and here
        // dies on the unreachable endpoint, proving ordering).
        let request = EvidenceRequest {
            requested_model: "m".into(),
            policy_digest: "sha256:test".into(),
            nonce: Some("00".repeat(32)),
        };
        let error = provider
            .fetch_evidence(&route, &request)
            .await
            .expect_err("unreachable endpoint");
        assert!(matches!(error, ProviderError::Http(_)), "got {error:?}");
    }

    use super::*;

    #[test]
    fn chutes_crypto_round_trip_matches_wire_format() {
        let (server_secret, server_public) = MlKem768::generate_keypair();
        let request = encrypt_request(
            &STANDARD.encode(server_public.to_bytes()),
            &serde_json::json!({"model":"test","messages":[]}),
        )
        .unwrap();
        assert!(request.blob.len() > ML_KEM_768_CIPHERTEXT_BYTES + CHACHA_NONCE_BYTES);

        let request_ct: ml_kem::Ciphertext<MlKem768> = request.blob[..ML_KEM_768_CIPHERTEXT_BYTES]
            .try_into()
            .unwrap();
        let server_shared = server_secret.decapsulate(&request_ct);
        let server_key = derive_key(
            server_shared.as_ref(),
            request_ct.as_ref(),
            E2EE_REQUEST_INFO,
        )
        .unwrap();
        let compressed = ChaCha20Poly1305::new_from_slice(&server_key)
            .unwrap()
            .decrypt(
                <&Nonce>::try_from(
                    &request.blob[ML_KEM_768_CIPHERTEXT_BYTES
                        ..ML_KEM_768_CIPHERTEXT_BYTES + CHACHA_NONCE_BYTES],
                )
                .unwrap(),
                &request.blob[ML_KEM_768_CIPHERTEXT_BYTES + CHACHA_NONCE_BYTES..],
            )
            .unwrap();
        let plaintext = gunzip_bounded(&compressed).unwrap();
        let payload: Value = serde_json::from_slice(&plaintext).unwrap();
        let response_public = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(
            &STANDARD
                .decode(payload["e2e_response_pk"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();

        let (response_ct, response_shared) = response_public.encapsulate();
        let response_key = derive_key(
            response_shared.as_ref(),
            response_ct.as_ref(),
            E2EE_RESPONSE_INFO,
        )
        .unwrap();
        let response_plaintext = br#"{"id":"chatcmpl-test","object":"chat.completion","created":1,"model":"test","choices":[]}"#;
        let response_compressed = gzip(response_plaintext).unwrap();
        let response_nonce = [7_u8; CHACHA_NONCE_BYTES];
        let response_encrypted = ChaCha20Poly1305::new_from_slice(&response_key)
            .unwrap()
            .encrypt((&response_nonce).into(), response_compressed.as_ref())
            .unwrap();
        let mut response_blob = response_ct.as_slice().to_vec();
        response_blob.extend_from_slice(&response_nonce);
        response_blob.extend_from_slice(&response_encrypted);

        assert_eq!(
            decrypt_response(&response_blob, &request.response_decapsulation_key).unwrap(),
            response_plaintext
        );
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;

    struct Wire {
        decap_key: <MlKem768 as Kem>::DecapsulationKey,
        stream_key: [u8; 32],
        init: String,
    }

    /// Emulates the enclave side of the stream key exchange against a fresh
    /// client response keypair.
    fn wire() -> Wire {
        let (decap_key, response_public) = MlKem768::generate_keypair();
        let (ciphertext, shared) = response_public.encapsulate();
        let stream_key = derive_key(shared.as_ref(), ciphertext.as_ref(), E2EE_STREAM_INFO)
            .expect("derive stream key");
        Wire {
            decap_key,
            stream_key,
            init: STANDARD.encode(&ciphertext[..ML_KEM_768_CIPHERTEXT_BYTES]),
        }
    }

    fn seal(key: &[u8; 32], plaintext: &[u8]) -> String {
        let mut nonce = [0_u8; CHACHA_NONCE_BYTES];
        getrandom::fill(&mut nonce).expect("os randomness");
        let sealed = ChaCha20Poly1305::new_from_slice(key)
            .expect("stream key")
            .encrypt((&nonce).into(), plaintext)
            .expect("frame encryption");
        let mut frame = nonce.to_vec();
        frame.extend_from_slice(&sealed);
        STANDARD.encode(frame)
    }

    fn feed(decoder: &mut ChutesStreamDecoder, events: &[String]) {
        for event in events {
            let mut wire_line = format!("data: {event}\n\n");
            decoder.push(wire_line.as_bytes());
            wire_line.clear();
        }
        decoder.finish();
    }

    fn outputs(decoder: ChutesStreamDecoder) -> (Vec<String>, Vec<String>) {
        let mut ok = Vec::new();
        let mut errors = Vec::new();
        for item in decoder.out {
            match item {
                Ok(bytes) => ok.push(String::from_utf8_lossy(&bytes).into_owned()),
                Err(error) => errors.push(error.to_string()),
            }
        }
        (ok, errors)
    }

    #[test]
    fn a_sealed_stream_decodes_to_sse_events_and_needs_the_sealed_terminator() {
        let wire = wire();
        let mut decoder = ChutesStreamDecoder::new(wire.decap_key);
        feed(
            &mut decoder,
            &[
                format!(r#"{{"e2e_init":"{}"}}"#, wire.init),
                format!(
                    r#"{{"e2e":"{}"}}"#,
                    seal(&wire.stream_key, b"data: {\"id\":\"c1\"}\n")
                ),
                format!(r#"{{"e2e":"{}"}}"#, seal(&wire.stream_key, b"\n")),
                r#"{"usage":{"prompt_tokens":3}}"#.to_string(),
                format!(r#"{{"e2e":"{}"}}"#, seal(&wire.stream_key, b"data: [DONE]")),
                "[DONE]".to_string(),
            ],
        );
        let (ok, errors) = outputs(decoder);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            ok,
            vec![
                "data: {\"id\":\"c1\"}\n\n".to_string(),
                "data: [DONE]\n\n".to_string()
            ]
        );
    }

    #[test]
    fn a_frame_before_the_key_exchange_fails_closed() {
        let wire = wire();
        let mut decoder = ChutesStreamDecoder::new(wire.decap_key);
        feed(
            &mut decoder,
            &[format!(
                r#"{{"e2e":"{}"}}"#,
                seal(&wire.stream_key, b"data: {}\n")
            )],
        );
        let (ok, errors) = outputs(decoder);
        assert!(ok.is_empty());
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("before e2e_init"), "{errors:?}");
    }

    #[test]
    fn a_tampered_frame_fails_closed() {
        let wire = wire();
        let mut decoder = ChutesStreamDecoder::new(wire.decap_key);
        let other = [7_u8; 32];
        feed(
            &mut decoder,
            &[
                format!(r#"{{"e2e_init":"{}"}}"#, wire.init),
                format!(r#"{{"e2e":"{}"}}"#, seal(&other, b"data: {}\n")),
            ],
        );
        let (ok, errors) = outputs(decoder);
        assert!(ok.is_empty());
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("authentication failed"), "{errors:?}");
    }

    #[test]
    fn a_plaintext_terminator_is_not_a_clean_end() {
        let wire = wire();
        let mut decoder = ChutesStreamDecoder::new(wire.decap_key);
        feed(
            &mut decoder,
            &[
                format!(r#"{{"e2e_init":"{}"}}"#, wire.init),
                format!(
                    r#"{{"e2e":"{}"}}"#,
                    seal(&wire.stream_key, b"data: {\"id\":\"c1\"}\n")
                ),
                "[DONE]".to_string(),
            ],
        );
        let (ok, errors) = outputs(decoder);
        assert_eq!(ok, vec!["data: {\"id\":\"c1\"}\n\n".to_string()]);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("without a sealed [DONE]"), "{errors:?}");
    }
}
