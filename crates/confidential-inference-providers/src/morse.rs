use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use confidential_inference_attestation::{
    sha256_digest, MorseNitroLiveEvidence, VerifiedMorseAttestation, MORSE_EVIDENCE_FAMILY,
};
use confidential_inference_openai::ChatCompletionResponse;
use futures_util::StreamExt;
use zeroize::Zeroizing;

use crate::http::{
    checked_response_bytes, checked_stream_response, https_or_test_loopback,
    MAX_PROVIDER_RESPONSE_BYTES,
};
use crate::morse_seal::{key_id_of, open_reply, seal_request, SealKey, SEALED_CONTENT_TYPE};
use crate::provider::EvidenceStateStore;
use crate::tls::{reqwest_client_builder, CONNECT_TIMEOUT, FETCH_REQUEST_TIMEOUT, READ_TIMEOUT};
use crate::{
    EvidenceRequest, ProviderAdapter, ProviderChatRequest, ProviderChatStream, ProviderError,
    ProviderRequestConfidentiality, Result, RouteDefinition,
};

const MAX_SEAL_KEYS: usize = 4;

#[derive(Clone)]
struct EnclaveFleet {
    keys: Vec<SealKey>,
}

#[derive(Clone)]
pub struct MorseHttpProvider {
    routes: Vec<RouteDefinition>,
    api_key: Zeroizing<String>,
    client: reqwest::Client,
    state: Arc<Mutex<EvidenceStateStore<EnclaveFleet>>>,
}

impl MorseHttpProvider {
    pub fn new(routes: Vec<RouteDefinition>, api_key: impl Into<String>) -> Result<Self> {
        let client = reqwest_client_builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        Ok(Self {
            routes,
            api_key: Zeroizing::new(api_key.into()),
            client,
            state: Arc::new(Mutex::new(EvidenceStateStore::new())),
        })
    }

    async fn fetch_bundle(
        &self,
        route: &RouteDefinition,
        request: &EvidenceRequest,
    ) -> Result<(MorseNitroLiveEvidence, Vec<u8>)> {
        let response = self
            .client
            .get(&route.evidence_endpoint)
            .timeout(FETCH_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        let bundle = checked_response_bytes(response, "Morse attestation").await?;
        Ok((
            MorseNitroLiveEvidence {
                schema: MorseNitroLiveEvidence::SCHEMA.into(),
                provider: route.provider.clone(),
                route_id: route.route_id.clone(),
                evidence_family: route.evidence_family.clone(),
                requested_model: request.requested_model.clone(),
                policy_digest: request.policy_digest.clone(),
                evidence_endpoint: route.evidence_endpoint.clone(),
                raw_attestation_base64: STANDARD.encode(&bundle),
            },
            bundle,
        ))
    }
}

fn ensure_route(route: &RouteDefinition) -> Result<()> {
    if route.provider != "morse"
        || route.evidence_family != MORSE_EVIDENCE_FAMILY
        || !https_or_test_loopback(&route.api_base_url)
        || !https_or_test_loopback(&route.evidence_endpoint)
    {
        return Err(ProviderError::Compatibility(
            "Morse requires a morse_nitro_hpke route with HTTPS endpoints".into(),
        ));
    }
    Ok(())
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn fleet_from_verified(verified: &VerifiedMorseAttestation) -> Result<EnclaveFleet> {
    let prefer_xwing = verified
        .instances
        .iter()
        .all(|instance| instance.xwing_public_key.is_some());
    let mut keys = Vec::new();
    for instance in verified.instances.iter().take(MAX_SEAL_KEYS) {
        let public_key = if prefer_xwing {
            instance
                .xwing_public_key
                .clone()
                .ok_or_else(|| ProviderError::Adapter("Morse X-Wing key missing".into()))?
        } else {
            instance.keys.x25519_public_key.to_vec()
        };
        keys.push(SealKey {
            key_id: key_id_of(&public_key),
            public_key,
        });
    }
    if keys.is_empty() {
        return Err(ProviderError::Adapter(
            "Morse attestation produced no seal keys".into(),
        ));
    }
    Ok(EnclaveFleet { keys })
}

fn chat_path(api_base_url: &str) -> Result<String> {
    let trimmed = api_base_url.trim_end_matches('/');
    if trimmed.ends_with("/v1") {
        Ok("/v1/chat/completions".into())
    } else {
        Err(ProviderError::Compatibility(
            "Morse api_base_url must end with /v1".into(),
        ))
    }
}

#[async_trait]
impl ProviderAdapter for MorseHttpProvider {
    fn provider_id(&self) -> &str {
        "morse"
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
        let (capture, bundle) = self.fetch_bundle(route, request).await?;
        // Authenticate Nitro signatures and HPKE binding before any request is
        // sealed. Measurement pins are applied by the SDK verifier next.
        let verified =
            confidential_inference_attestation::verify_morse_attestation_bundle_unpinned(
                &bundle,
                now_epoch_ms(),
            )
            .map_err(|error| ProviderError::Adapter(error.to_string()))?;
        let fleet = fleet_from_verified(&verified)?;
        let raw = serde_json::to_vec(&capture)?;
        self.state
            .lock()
            .map_err(|_| ProviderError::Adapter("Morse evidence state lock poisoned".into()))?
            .insert(&route.route_id, &sha256_digest(&raw), None, fleet);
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
                "Morse requires adapter-managed E2EE".into(),
            ));
        }
        let fleet = self
            .state
            .lock()
            .map_err(|_| ProviderError::Adapter("Morse evidence state lock poisoned".into()))?
            .lookup_for_request(route, &request, "Morse enclave key")?
            .clone();
        let mut body = request.body().clone();
        body["model"] = route.provider_model.clone().into();
        let path = chat_path(&route.api_base_url)?;
        let sealed = seal_request(
            &fleet.keys,
            "POST",
            &path,
            &serde_json::to_vec(&body)?,
            now_epoch_ms(),
        )?;
        let response = self
            .client
            .post(format!(
                "{}/chat/completions",
                route.api_base_url.trim_end_matches('/')
            ))
            .bearer_auth(self.api_key.as_str())
            .header("Content-Type", SEALED_CONTENT_TYPE)
            .header("Accept", SEALED_CONTENT_TYPE)
            .body(sealed.body.clone())
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        if response.status().as_u16() == 421 {
            return Err(ProviderError::key_rotation(
                &route.route_id,
                "Morse sealed key is unknown to the current enclaves",
            ));
        }
        let ciphertext = checked_response_bytes(response, "Morse sealed chat").await?;
        let opened = open_reply(&sealed.cek, &ciphertext)?;
        if !(200..300).contains(&opened.status) {
            return Err(ProviderError::HttpStatus {
                status: opened.status,
                message: String::from_utf8_lossy(&opened.body).into_owned(),
            });
        }
        serde_json::from_slice(&opened.body).map_err(Into::into)
    }

    async fn chat_stream(
        &self,
        route: &RouteDefinition,
        request: ProviderChatRequest,
    ) -> Result<ProviderChatStream> {
        ensure_route(route)?;
        if request.confidentiality() != &ProviderRequestConfidentiality::AdapterManagedEncrypted {
            return Err(ProviderError::Compatibility(
                "Morse requires adapter-managed E2EE".into(),
            ));
        }
        let fleet = self
            .state
            .lock()
            .map_err(|_| ProviderError::Adapter("Morse evidence state lock poisoned".into()))?
            .lookup_for_request(route, &request, "Morse enclave key")?
            .clone();
        let mut body = request.body().clone();
        body["model"] = route.provider_model.clone().into();
        body["stream"] = serde_json::Value::Bool(true);
        let path = chat_path(&route.api_base_url)?;
        let sealed = seal_request(
            &fleet.keys,
            "POST",
            &path,
            &serde_json::to_vec(&body)?,
            now_epoch_ms(),
        )?;
        let response = self
            .client
            .post(format!(
                "{}/chat/completions",
                route.api_base_url.trim_end_matches('/')
            ))
            .bearer_auth(self.api_key.as_str())
            .header("Content-Type", SEALED_CONTENT_TYPE)
            .header("Accept", SEALED_CONTENT_TYPE)
            .body(sealed.body.clone())
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        if response.status().as_u16() == 421 {
            return Err(ProviderError::key_rotation(
                &route.route_id,
                "Morse sealed key is unknown to the current enclaves",
            ));
        }
        let response = checked_stream_response(response, "Morse sealed stream").await?;
        let mut collected = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| ProviderError::Http(error.to_string()))?;
            if collected.len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE_BYTES {
                return Err(ProviderError::Adapter(
                    "Morse sealed stream exceeds the response size limit".into(),
                ));
            }
            collected.extend_from_slice(&chunk);
        }
        let opened = open_reply(&sealed.cek, &collected)?;
        if !(200..300).contains(&opened.status) {
            return Err(ProviderError::HttpStatus {
                status: opened.status,
                message: String::from_utf8_lossy(&opened.body).into_owned(),
            });
        }
        Ok(Box::pin(futures_util::stream::once(async move {
            Ok(opened.body)
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::morse_seal::seal_reply_for_test;
    use confidential_inference_attestation::{
        verify_morse_attestation_bundle, verify_nitro_document,
    };

    fn live_bundle() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/evidence/morse/live-attestation.json"
        ))
        .unwrap()
    }

    #[test]
    fn live_capture_yields_xwing_seal_keys() {
        let bundle = live_bundle();
        let parsed =
            confidential_inference_attestation::parse_morse_attestation_bundle(&bundle).unwrap();
        let document = STANDARD.decode(&parsed.instances[0]).unwrap();
        let verified_doc = verify_nitro_document(&document).unwrap();
        let verified = verify_morse_attestation_bundle(
            &bundle,
            &[verified_doc.pcrs.measurement()],
            verified_doc.issued_at_epoch_ms,
        )
        .unwrap();
        let fleet = fleet_from_verified(&verified).unwrap();
        assert_eq!(fleet.keys.len(), 2);
        assert!(fleet.keys.iter().all(|key| key.public_key.len() == 1216));
        let sealed = seal_request(
            &fleet.keys,
            "POST",
            "/v1/chat/completions",
            br#"{"model":"glm"}"#,
            verified_doc.issued_at_epoch_ms,
        )
        .unwrap();
        assert_eq!(sealed.body[0], 2);
        let reply = seal_reply_for_test(&sealed.cek, 200, br#"{"ok":true}"#);
        assert_eq!(open_reply(&sealed.cek, &reply).unwrap().status, 200);
    }

    #[test]
    fn morse_route_requires_https_and_family() {
        let registry = crate::ProviderRegistry::bundled_demo().unwrap();
        let (_, route) = registry.find_route(Some("demo"), "gpt-oss-120b").unwrap();
        let mut route = route.clone();
        assert!(ensure_route(&route).is_err());
        route.provider = "morse".into();
        route.evidence_family = MORSE_EVIDENCE_FAMILY.into();
        route.api_base_url = "https://inference.trymorse.ai/v1".into();
        route.evidence_endpoint = "https://inference.trymorse.ai/v1/attestation".into();
        ensure_route(&route).unwrap();
        route.api_base_url = "http://example.test/v1".into();
        assert!(ensure_route(&route).is_err());
    }
}
