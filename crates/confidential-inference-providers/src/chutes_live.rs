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
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::http::{checked_response_bytes, checked_stream_response, https_or_test_loopback};
use crate::nvidia::NvidiaNrasRemoteClient;
use crate::provider::EvidenceStateStore;
use crate::tls::{reqwest_client_builder, CONNECT_TIMEOUT, FETCH_REQUEST_TIMEOUT, READ_TIMEOUT};
use crate::{
    EvidenceRequest, ProviderAdapter, ProviderChatRequest, ProviderChatStream, ProviderError,
    ProviderRequestConfidentiality, RememberedEvidence, Result, RouteDefinition,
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
/// Chutes dates its invocation tokens in the discovery response. Assumed when
/// it does not: the lifetime Chutes' own clients fall back to.
const DEFAULT_TOKEN_LIFETIME: Duration = Duration::from_secs(55);
/// A batch stops being used this long before its declared deadline, so a
/// token is never sent in the moment it stops being valid.
const TOKEN_EXPIRY_MARGIN: Duration = Duration::from_secs(5);
/// The longest token lifetime taken from a declaration. Two minutes is what
/// the longest-lived public client keeps one discovery; past that the
/// declaration is a provider mistake, and unbounded it would overflow the
/// clock arithmetic.
const MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(120);

/// How long a discovery's tokens are used: what Chutes declares, inside
/// those bounds.
fn token_lifetime(declared_expires_in: Option<u64>) -> Duration {
    declared_expires_in
        .filter(|seconds| *seconds > 0)
        .map_or(DEFAULT_TOKEN_LIFETIME, |seconds| {
            Duration::from_secs(seconds).min(MAX_TOKEN_LIFETIME)
        })
}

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

/// What an attestation bound: one instance and the key requests are sealed
/// to. The tokens used to invoke it are not part of this — a new key is a new
/// attestation, a new token is not.
#[derive(Clone, Debug)]
struct AttestedChutesInstance {
    chute_id: String,
    instance_id: String,
    e2e_public_key_base64: String,
    /// The evidence as fetched and the request it answered, for a client
    /// that may be back for it: proving this instance again is then a
    /// verification and no attestation call.
    evidence: Option<KeptEvidence>,
}

#[derive(Clone, Debug)]
struct KeptEvidence {
    request: EvidenceRequest,
    bytes: Vec<u8>,
}

/// The instance an evidence proved, by id and key.
fn same_instance(instance: &DiscoveredInstance, attested: &AttestedChutesInstance) -> bool {
    instance.instance_id == attested.instance_id
        && instance.e2e_pubkey == attested.e2e_public_key_base64
}

/// A one-time token, and the batch it was taken from.
#[derive(Clone, Debug)]
struct InvocationToken {
    nonce: String,
    generation: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct DiscoveredInstance {
    instance_id: String,
    e2e_pubkey: String,
    #[serde(default)]
    nonces: VecDeque<String>,
}

impl DiscoveredInstance {
    fn is_usable(&self) -> bool {
        !self.instance_id.trim().is_empty()
            && !self.nonces.is_empty()
            && STANDARD
                .decode(&self.e2e_pubkey)
                .is_ok_and(|key| key.len() == ML_KEM_768_PUBLIC_KEY_BYTES)
    }
}

/// One `/e2e/instances` call kept whole: every instance it listed, with the
/// tokens issued for each, usable until the provider's declared deadline.
#[derive(Clone, Debug)]
struct DiscoveryBatch {
    instances: Vec<DiscoveredInstance>,
    /// Anchored when the call was made, never extended by how long it took.
    expires_at: Instant,
    /// Tells a token refused from an older batch apart from a newer one.
    generation: u64,
}

impl DiscoveryBatch {
    fn is_live(&self) -> bool {
        Instant::now() < self.expires_at
    }

    /// Consumes one token for exactly this instance and key. `None` once the
    /// batch has expired, the instance is no longer listed, its key changed,
    /// or it is out of tokens.
    fn take_token(&mut self, attested: &AttestedChutesInstance) -> Option<InvocationToken> {
        if !self.is_live() {
            return None;
        }
        let instance = self
            .instances
            .iter_mut()
            .find(|instance| same_instance(instance, attested))?;
        instance.nonces.pop_front().map(|nonce| InvocationToken {
            nonce,
            generation: self.generation,
        })
    }
}

/// Instances the client's policy refused. A refusal is a property of the
/// instance under a policy the client keeps for its life, so it lasts as
/// long as this adapter does; the oldest fall out once a route has more than
/// a chute could list.
#[derive(Debug, Default)]
struct RefusedInstances {
    by_route: Mutex<BTreeMap<String, VecDeque<(String, String)>>>,
}

impl RefusedInstances {
    const MAX_PER_ROUTE: usize = 32;

    fn refuse(&self, route_id: &str, instance_id: &str, key: &str) -> Result<()> {
        let mut by_route = self.by_route.lock().map_err(|_| {
            ProviderError::Adapter("Chutes refused-instance state lock is poisoned".into())
        })?;
        let refused = by_route.entry(route_id.to_owned()).or_default();
        refused.push_back((instance_id.to_owned(), key.to_owned()));
        while refused.len() > Self::MAX_PER_ROUTE {
            refused.pop_front();
        }
        Ok(())
    }

    fn contains(&self, route_id: &str, instance_id: &str, key: &str) -> bool {
        self.by_route.lock().is_ok_and(|by_route| {
            by_route.get(route_id).is_some_and(|refused| {
                refused.iter().any(|(refused_id, refused_key)| {
                    refused_id == instance_id && refused_key == key
                })
            })
        })
    }
}

/// One batch per chute, refreshed one request at a time: the chute's lock is
/// held across the call, so requests that meet an expired batch wait for a
/// single discovery instead of each making one against the provider's limit.
#[derive(Debug, Default)]
struct DiscoveryCache {
    batches: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<Option<DiscoveryBatch>>>>>,
    next_generation: AtomicU64,
    /// Counts evidence fetches, to take the instances of one batch in turn.
    picks: AtomicU64,
}

impl DiscoveryCache {
    fn cell(&self, route_id: &str) -> Result<Arc<tokio::sync::Mutex<Option<DiscoveryBatch>>>> {
        Ok(self
            .batches
            .lock()
            .map_err(|_| ProviderError::Adapter("Chutes discovery cache lock is poisoned".into()))?
            .entry(route_id.to_owned())
            .or_default()
            .clone())
    }

    /// The instance the next evidence fetch proves: the batch's usable ones
    /// taken in turn. One batch serves several proofs — a pin takes three per
    /// model seconds apart, and a denied or failed one is tried again at
    /// once — and they must not all land on the first listed. Instances the
    /// client's policy refused are skipped while any other is left; once
    /// none is, they are proved like the rest, so a route the policy covers
    /// no instance of still ends in a refusal the client can report.
    fn next_instance<'a>(
        &self,
        batch: &'a DiscoveryBatch,
        wanted: impl Fn(&DiscoveredInstance) -> bool,
    ) -> Option<&'a DiscoveredInstance> {
        let usable: Vec<&DiscoveredInstance> = batch
            .instances
            .iter()
            .filter(|instance| instance.is_usable())
            .collect();
        let wanted: Vec<&DiscoveredInstance> = usable
            .iter()
            .copied()
            .filter(|instance| wanted(instance))
            .collect();
        let candidates = if wanted.is_empty() { usable } else { wanted };
        if candidates.is_empty() {
            return None;
        }
        let pick = self.picks.fetch_add(1, Ordering::Relaxed) as usize % candidates.len();
        candidates.get(pick).copied()
    }

    /// Ends the batch a refused token came from, unless a newer batch has
    /// replaced it in the meantime.
    async fn expire(&self, route_id: &str, generation: u64) {
        let cell = self
            .batches
            .lock()
            .map_err(|_| ProviderError::Adapter("Chutes discovery cache lock is poisoned".into()))
            .ok()
            .and_then(|batches| batches.get(route_id).cloned());
        let Some(cell) = cell else {
            return;
        };
        let mut cached = cell.lock().await;
        if let Some(batch) = cached.as_mut() {
            if batch.generation == generation {
                batch.expires_at = Instant::now();
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChutesHttpProvider {
    provider_id: String,
    routes: Vec<RouteDefinition>,
    api_key: ChutesApiKey,
    client: reqwest::Client,
    nras_client: Option<NvidiaNrasRemoteClient>,
    attested_instances: Arc<Mutex<EvidenceStateStore<AttestedChutesInstance>>>,
    refused_instances: Arc<RefusedInstances>,
    discoveries: Arc<DiscoveryCache>,
    /// Model → chute by route id: Chutes does not change it for a name, so it
    /// is resolved again only when a discovery finds the chute gone.
    chute_ids: Arc<Mutex<BTreeMap<String, String>>>,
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
            refused_instances: Arc::new(RefusedInstances::default()),
            discoveries: Arc::new(DiscoveryCache::default()),
            chute_ids: Arc::new(Mutex::new(BTreeMap::new())),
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

    /// The chute behind a model name, resolved once per route.
    async fn chute_id(&self, route: &RouteDefinition) -> Result<String> {
        let known = self
            .chute_ids
            .lock()
            .map_err(|_| ProviderError::Adapter("Chutes model map lock is poisoned".into()))?
            .get(&route.route_id)
            .cloned();
        if let Some(chute_id) = known {
            return Ok(chute_id);
        }
        let chute_id = self.resolve_chute_id(route).await?;
        self.chute_ids
            .lock()
            .map_err(|_| ProviderError::Adapter("Chutes model map lock is poisoned".into()))?
            .insert(route.route_id.clone(), chute_id.clone());
        Ok(chute_id)
    }

    /// The chute's live batch, discovered again when it has expired or was
    /// never made. One request refreshes it; the others wait for its result.
    async fn discovery_batch(
        &self,
        route: &RouteDefinition,
        chute_id: &str,
    ) -> Result<DiscoveryBatch> {
        let cell = self.discoveries.cell(&route.route_id)?;
        let mut cached = cell.lock().await;
        if let Some(live) = cached.as_ref().filter(|batch| batch.is_live()) {
            return Ok(live.clone());
        }
        let fresh = self.discover(route, chute_id).await?;
        *cached = Some(fresh.clone());
        Ok(fresh)
    }

    /// One `/e2e/instances` call, kept whole. Chutes dates the tokens it
    /// returns; the deadline is anchored when the call was made and shortened
    /// by a margin, so a token is never sent as it stops being valid.
    async fn discover(&self, route: &RouteDefinition, chute_id: &str) -> Result<DiscoveryBatch> {
        let control_base = control_api_base(&route.evidence_endpoint)?;
        let url = format!(
            "{}/e2e/instances/{}",
            control_base.trim_end_matches('/'),
            chute_id
        );
        let started_at = Instant::now();
        let response = self
            .authorize(self.client.get(url).timeout(FETCH_REQUEST_TIMEOUT))
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        // A chute with no running instance answers 404 here. That is the
        // same factual state as an empty instance list below — nothing to
        // attest — not a provider fault, so it reads as `Unavailable`. The
        // name may since have moved to another chute, so it is resolved anew.
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            self.chute_ids
                .lock()
                .map_err(|_| ProviderError::Adapter("Chutes model map lock is poisoned".into()))?
                .remove(&route.route_id);
            return Err(ProviderError::Unavailable(format!(
                "Chutes has no active instance for chute {chute_id}"
            )));
        }
        let body = checked_response_bytes(response, "Chutes E2EE instance discovery").await?;
        let discovery: ChutesInstanceDiscovery = serde_json::from_slice(&body)?;
        let lifetime = token_lifetime(discovery.nonce_expires_in);
        Ok(DiscoveryBatch {
            instances: discovery.instances,
            expires_at: started_at + lifetime.saturating_sub(TOKEN_EXPIRY_MARGIN.min(lifetime / 2)),
            generation: self
                .discoveries
                .next_generation
                .fetch_add(1, Ordering::Relaxed),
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

    /// A live token for exactly the attested instance — same id, same key —
    /// taken from the stored batch, never from a copy. An expired or absent
    /// batch is replaced first by a discovery call, which attests nothing. An
    /// instance no longer listed with the same key is a rotation; only then
    /// does the client attest again.
    async fn take_attested_invocation(
        &self,
        route: &RouteDefinition,
        request: &ProviderChatRequest,
    ) -> Result<(AttestedChutesInstance, InvocationToken)> {
        let taken = self.take_attested_invocation_for(route, request).await;
        // The entry that reported a rotation is no longer good to dispatch
        // on, so its evidence is not offered in place of an attestation
        // either: the client would be sent back to the instance that just
        // failed. Another instance's is, and a fresh attestation comes next.
        if taken.as_ref().is_err_and(ProviderError::is_key_rotation) {
            self.drop_kept_evidence(route, request);
        }
        taken
    }

    fn drop_kept_evidence(&self, route: &RouteDefinition, request: &ProviderChatRequest) {
        let Some(digest) = request.verified_evidence_digest() else {
            return;
        };
        if let Ok(mut store) = self.attested_instances.lock() {
            if let Some(attested) = store.get_mut(&route.route_id, digest) {
                attested.evidence = None;
            }
        }
    }

    async fn take_attested_invocation_for(
        &self,
        route: &RouteDefinition,
        request: &ProviderChatRequest,
    ) -> Result<(AttestedChutesInstance, InvocationToken)> {
        let attested = self
            .attested_instances
            .lock()
            .map_err(|_| {
                ProviderError::Adapter("Chutes attested-instance state lock is poisoned".into())
            })?
            .lookup_for_request(route, request, "Chutes attested instance")?
            .clone();
        let cell = self.discoveries.cell(&route.route_id)?;
        let mut cached = cell.lock().await;
        if let Some(token) = cached
            .as_mut()
            .and_then(|batch| batch.take_token(&attested))
        {
            return Ok((attested, token));
        }
        drop(cached);
        self.discovery_batch(route, &attested.chute_id).await?;
        let token = {
            let mut cached = cell.lock().await;
            cached
                .as_mut()
                .and_then(|batch| batch.take_token(&attested))
        };
        token.map(|token| (attested, token)).ok_or_else(|| {
            ProviderError::key_rotation(
                route.route_id.clone(),
                "attested Chutes instance has no invocation nonce left in the current discovery — it is no longer listed with the same key, or its nonces are spent; refetch evidence",
            )
        })
    }

    /// Seals `body` to the attested instance and relays it to `/e2e/invoke`
    /// with one token. Returns the relay's answer and the key its response is
    /// sealed to.
    async fn invoke(
        &self,
        route: &RouteDefinition,
        attested: &AttestedChutesInstance,
        token: &InvocationToken,
        stream: bool,
        body: Value,
    ) -> Result<(reqwest::Response, <MlKem768 as Kem>::DecapsulationKey)> {
        let encrypted = encrypt_request(&attested.e2e_public_key_base64, &body)?;
        let control_base = control_api_base(&route.evidence_endpoint)?;
        let response = self
            .authorize(
                self.client
                    .post(format!("{}/e2e/invoke", control_base.trim_end_matches('/')))
                    .header("X-Chute-Id", &attested.chute_id)
                    .header("X-Instance-Id", &attested.instance_id)
                    .header("X-E2E-Nonce", &token.nonce)
                    .header("X-E2E-Stream", if stream { "true" } else { "false" })
                    .header("X-E2E-Path", "/v1/chat/completions")
                    .header("Content-Type", "application/octet-stream")
                    .body(encrypted.blob),
            )
            .send()
            .await
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        Ok((response, encrypted.response_decapsulation_key))
    }

    /// The relay checks a token before it forwards anything, so one it refuses
    /// cost the instance no work. Such a refusal ends the batch the token came
    /// from — only that batch — and is reported as a rotation.
    async fn refused_token<T>(
        &self,
        route: &RouteDefinition,
        request: &ProviderChatRequest,
        token: &InvocationToken,
        outcome: Result<T>,
    ) -> Result<T> {
        match outcome {
            Err(ProviderError::HttpStatus {
                status,
                ref message,
            }) if token_refused(status, message) => {
                self.discoveries
                    .expire(&route.route_id, token.generation)
                    .await;
                self.drop_kept_evidence(route, request);
                Err(ProviderError::key_rotation(
                    route.route_id.clone(),
                    format!(
                        "Chutes refused the invocation nonce ({status}: {message}); \
                         the discovery it came from is discarded"
                    ),
                ))
            }
            other => other,
        }
    }
}

/// Whether a non-success `/e2e/invoke` status is the relay refusing the
/// token: the instance is gone or will not serve this client (404, 410,
/// 426), or a 403 that names the token. Chutes documents none of these for
/// invoke; they are what the public attested clients treat as a dead
/// session. Chutes also answers 403 for a key that may not use the instance;
/// that is not a rotation and is passed on as it is, as Chutes' own proxy
/// does.
fn token_refused(status: u16, message: &str) -> bool {
    matches!(status, 404 | 410 | 426)
        || (status == 403 && message.to_ascii_lowercase().contains("nonce"))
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
        let chute_id = self.chute_id(route).await?;
        let instance = self
            .discoveries
            .next_instance(&self.discovery_batch(route, &chute_id).await?, |instance| {
                !self.refused_instances.contains(
                    &route.route_id,
                    &instance.instance_id,
                    &instance.e2e_pubkey,
                )
            })
            .ok_or_else(|| {
                ProviderError::Unavailable("Chutes has no active ML-KEM-768 E2EE instance".into())
            })?
            .clone();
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
                    evidence: request.accept_kept_evidence.then(|| KeptEvidence {
                        request: request.clone(),
                        bytes: serialized.clone(),
                    }),
                },
            );
        Ok(serialized)
    }

    async fn remembered_evidence(
        &self,
        route: &RouteDefinition,
        request: &EvidenceRequest,
    ) -> Result<Option<RememberedEvidence>> {
        if !request.accept_kept_evidence {
            return Ok(None);
        }
        ensure_chutes_route(route, &self.provider_id)?;
        let chute_id = self.chute_id(route).await?;
        let batch = self.discovery_batch(route, &chute_id).await?;
        let store = self.attested_instances.lock().map_err(|_| {
            ProviderError::Adapter("Chutes attested-instance state lock is poisoned".into())
        })?;
        let found = store
            .entries_for_route(&route.route_id)
            .filter_map(|(_, attested)| attested.evidence.as_ref().map(|kept| (attested, kept)))
            .find(|(attested, kept)| {
                kept.request.requested_model == request.requested_model
                    && kept.request.policy_digest == request.policy_digest
                    // Live: listed now under the key it was attested with.
                    // Chutes makes that key inside the TEE when the instance
                    // starts, so the same key is the same launch — the
                    // measurements the evidence attested.
                    && batch
                        .instances
                        .iter()
                        .any(|instance| same_instance(instance, attested))
                    && !self.refused_instances.contains(
                        &route.route_id,
                        &attested.instance_id,
                        &attested.e2e_public_key_base64,
                    )
            })
            .map(|(_, kept)| RememberedEvidence {
                request: kept.request.clone(),
                bytes: kept.bytes.clone(),
            });
        Ok(found)
    }

    async fn reject_evidence(
        &self,
        route: &RouteDefinition,
        evidence_digest: &str,
    ) -> Result<bool> {
        ensure_chutes_route(route, &self.provider_id)?;
        let refused = {
            let mut store = self.attested_instances.lock().map_err(|_| {
                ProviderError::Adapter("Chutes attested-instance state lock is poisoned".into())
            })?;
            store
                .get_mut(&route.route_id, evidence_digest)
                .map(|attested| {
                    attested.evidence = None;
                    (
                        attested.chute_id.clone(),
                        attested.instance_id.clone(),
                        attested.e2e_public_key_base64.clone(),
                    )
                })
        };
        // Evidence this adapter did not fetch says nothing about what else it
        // could prove.
        let Some((chute_id, instance_id, key)) = refused else {
            return Ok(false);
        };
        self.refused_instances
            .refuse(&route.route_id, &instance_id, &key)?;
        let batch = self.discovery_batch(route, &chute_id).await?;
        Ok(batch
            .instances
            .iter()
            .filter(|instance| instance.is_usable())
            .any(|instance| {
                !self.refused_instances.contains(
                    &route.route_id,
                    &instance.instance_id,
                    &instance.e2e_pubkey,
                )
            }))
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
        let (attested, token) = self.take_attested_invocation(route, &request).await?;
        let (response, decapsulation_key) = self
            .invoke(route, &attested, &token, false, request.body().clone())
            .await?;
        let body = self
            .refused_token(
                route,
                &request,
                &token,
                checked_response_bytes(response, "Chutes E2EE invocation").await,
            )
            .await?;
        let plaintext = decrypt_response(&body, &decapsulation_key)?;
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
        let (attested, token) = self.take_attested_invocation(route, &request).await?;
        let mut body = request.body().clone();
        body["stream"] = Value::Bool(true);
        let (response, decapsulation_key) =
            self.invoke(route, &attested, &token, true, body).await?;
        let response = self
            .refused_token(
                route,
                &request,
                &token,
                checked_stream_response(response, "Chutes E2EE stream").await,
            )
            .await?;
        Ok(chutes_stream(response, decapsulation_key))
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
    instances: Vec<DiscoveredInstance>,
    /// Seconds until the listed tokens expire, as Chutes declares them.
    nonce_expires_in: Option<u64>,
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
            accept_kept_evidence: false,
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
            accept_kept_evidence: false,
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

/// Chutes' relay as its documentation describes it: a discovery that lists
/// instances with dated one-time tokens, an evidence document per instance,
/// and an invoke that checks the token before it forwards anything.
#[cfg(test)]
mod discovery_tests {
    use super::*;
    use crate::{EncryptionRequirement, RouteLifecycle, StreamingSupport};
    use confidential_inference_attestation::{
        AliasConfidence, BoundDataRequirement, ChannelBindingKind, FreshnessClass,
        ResponseIntegrityRequirement, TrustTier,
    };
    use futures_util::StreamExt;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const CHAT: &str = r#"{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#;
    const CHUNK: &str = r#"{"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}"#;
    /// What Chutes answers a token it will not forward.
    const EXPIRED_TOKEN: &str = r#"{"detail":"Invalid, expired, or already-used nonce"}"#;
    const NO_ACCESS: &str = r#"{"detail":"You do not have access to this instance"}"#;
    const GONE: &str = r#"{"detail":"instance gone"}"#;
    const UPGRADE: &str = r#"{"detail":"upgrade required"}"#;
    const NOT_FOUND: &str = r#"{"detail":"instance not found"}"#;
    const FAULT: &str = r#"{"detail":"upstream fault"}"#;
    /// Two-second tokens are usable for a second and a half: long enough for
    /// a test to use one, short enough to wait out.
    const SHORT: u64 = 2;
    const LONG: u64 = 600;
    const WAIT_OUT: Duration = Duration::from_millis(1700);

    /// What one discovery answers: instances by id and key, each with that
    /// many tokens, and the token lifetime Chutes declares for them.
    enum Listing {
        Dated(Vec<(&'static str, &'static str, usize)>, u64),
        Gone,
    }

    /// What one invoke answers.
    enum Answer {
        /// The relay refusing the token, before anything is forwarded.
        Refused(u16, &'static str),
        /// A chat completion sealed to the request's response key.
        Chat,
        /// A sealed stream carrying these OpenAI lines, then a sealed end.
        Stream(&'static [&'static str]),
    }

    struct Relay {
        listings: Mutex<VecDeque<Listing>>,
        answers: Mutex<VecDeque<Answer>>,
        discovery_delay: Option<Duration>,
        requests: Mutex<Vec<String>>,
        tokens_used: Mutex<Vec<String>>,
        /// The key behind instance `i-1`.
        server: <MlKem768 as Kem>::DecapsulationKey,
        instance_key: String,
        /// A second, valid key nobody in the test holds the secret half of.
        other_key: String,
        issued: AtomicUsize,
    }

    impl Relay {
        fn new(
            listings: Vec<Listing>,
            answers: Vec<Answer>,
            discovery_delay: Option<Duration>,
        ) -> Self {
            let (server, instance) = MlKem768::generate_keypair();
            let (_, other) = MlKem768::generate_keypair();
            Self {
                listings: Mutex::new(listings.into()),
                answers: Mutex::new(answers.into()),
                discovery_delay,
                requests: Mutex::new(Vec::new()),
                tokens_used: Mutex::new(Vec::new()),
                server,
                instance_key: STANDARD.encode(instance.to_bytes()),
                other_key: STANDARD.encode(other.to_bytes()),
                issued: AtomicUsize::new(0),
            }
        }

        fn count(&self, prefix: &str) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|request| request.starts_with(prefix))
                .count()
        }

        fn tokens_used(&self) -> Vec<String> {
            self.tokens_used.lock().unwrap().clone()
        }

        async fn answer(
            &self,
            method: &str,
            path: &str,
            headers: &BTreeMap<String, String>,
            body: &[u8],
        ) -> (u16, &'static str, Vec<u8>) {
            match (method, path) {
                ("GET", "/v1/models") => (
                    200,
                    "application/json",
                    br#"{"data":[{"id":"m","chute_id":"chute-1"}]}"#.to_vec(),
                ),
                ("GET", "/e2e/instances/chute-1") => {
                    if let Some(delay) = self.discovery_delay {
                        tokio::time::sleep(delay).await;
                    }
                    let listing = self.listings.lock().unwrap().pop_front();
                    match listing {
                        Some(Listing::Dated(instances, nonce_expires_in)) => {
                            let listed: Vec<Value> = instances
                                .iter()
                                .map(|(id, key, tokens)| {
                                    let key = match *key {
                                        "instance" => &self.instance_key,
                                        "other" => &self.other_key,
                                        _ => unreachable!("test key"),
                                    };
                                    let nonces: Vec<String> = (0..*tokens)
                                        .map(|_| {
                                            format!(
                                                "token-{}",
                                                self.issued.fetch_add(1, Ordering::SeqCst)
                                            )
                                        })
                                        .collect();
                                    serde_json::json!({
                                        "instance_id": id, "e2e_pubkey": key, "nonces": nonces,
                                    })
                                })
                                .collect();
                            let body = serde_json::json!({
                                "instances": listed,
                                "nonce_expires_in": nonce_expires_in,
                            });
                            (200, "application/json", body.to_string().into_bytes())
                        }
                        Some(Listing::Gone) => (
                            404,
                            "application/json",
                            br#"{"detail":"not found"}"#.to_vec(),
                        ),
                        None => (
                            500,
                            "application/json",
                            br#"{"detail":"no discovery scripted"}"#.to_vec(),
                        ),
                    }
                }
                ("GET", path) if path.starts_with("/instances/") && path.ends_with("/evidence") => {
                    let id = path
                        .trim_start_matches("/instances/")
                        .trim_end_matches("/evidence");
                    let body = serde_json::json!({
                        "quote": "cXVvdGU=", "gpu_evidence": [], "certificate": "Y2VydA==",
                        "instance_id": id,
                    });
                    (200, "application/json", body.to_string().into_bytes())
                }
                ("POST", "/e2e/invoke") => {
                    self.tokens_used
                        .lock()
                        .unwrap()
                        .push(headers.get("x-e2e-nonce").cloned().unwrap_or_default());
                    let answer = self.answers.lock().unwrap().pop_front();
                    match answer {
                        Some(Answer::Refused(status, body)) => {
                            (status, "application/json", body.as_bytes().to_vec())
                        }
                        Some(Answer::Chat) => {
                            let response_key = open(&self.server, body);
                            (
                                200,
                                "application/octet-stream",
                                seal_to(
                                    &response_key,
                                    E2EE_RESPONSE_INFO,
                                    &gzip(CHAT.as_bytes()).unwrap(),
                                ),
                            )
                        }
                        Some(Answer::Stream(lines)) => {
                            let response_key = open(&self.server, body);
                            let (ciphertext, shared) = response_key.encapsulate();
                            let ciphertext_bytes: &[u8] = ciphertext.as_ref();
                            let stream_key =
                                derive_key(shared.as_ref(), ciphertext_bytes, E2EE_STREAM_INFO)
                                    .unwrap();
                            let init = serde_json::json!({
                                "e2e_init": STANDARD.encode(ciphertext_bytes),
                            })
                            .to_string();
                            let mut body = format!("data: {init}\n\n");
                            for line in lines {
                                body.push_str(&format!(
                                    "data: {}\n\n",
                                    frame(&stream_key, &format!("data: {line}"))
                                ));
                            }
                            body.push_str(&format!(
                                "data: {}\n\n",
                                frame(&stream_key, "data: [DONE]")
                            ));
                            (200, "text/event-stream", body.into_bytes())
                        }
                        None => (
                            500,
                            "application/json",
                            br#"{"detail":"no invoke scripted"}"#.to_vec(),
                        ),
                    }
                }
                _ => (
                    404,
                    "application/json",
                    br#"{"detail":"unexpected request"}"#.to_vec(),
                ),
            }
        }
    }

    /// Opens a sealed request the way the instance does, and returns the key
    /// its response is to be sealed to.
    fn open(
        server: &<MlKem768 as Kem>::DecapsulationKey,
        blob: &[u8],
    ) -> <MlKem768 as Kem>::EncapsulationKey {
        let (ciphertext, rest) = blob.split_at(ML_KEM_768_CIPHERTEXT_BYTES);
        let (nonce, sealed) = rest.split_at(CHACHA_NONCE_BYTES);
        let shared = server.decapsulate(ciphertext.try_into().expect("ciphertext size"));
        let key = derive_key(shared.as_ref(), ciphertext, E2EE_REQUEST_INFO).unwrap();
        let compressed = ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .decrypt(nonce.try_into().unwrap(), sealed)
            .expect("request authentication");
        let request: Value = serde_json::from_slice(&gunzip_bounded(&compressed).unwrap()).unwrap();
        <MlKem768 as Kem>::EncapsulationKey::new_from_slice(
            &STANDARD
                .decode(request["e2e_response_pk"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap()
    }

    /// Seals `plaintext` to a response key the way the instance does.
    fn seal_to(
        response_key: &<MlKem768 as Kem>::EncapsulationKey,
        info: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let (ciphertext, shared) = response_key.encapsulate();
        let ciphertext_bytes: &[u8] = ciphertext.as_ref();
        let key = derive_key(shared.as_ref(), ciphertext_bytes, info).unwrap();
        let mut nonce = [0_u8; CHACHA_NONCE_BYTES];
        getrandom::fill(&mut nonce).expect("OS randomness");
        let sealed = ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .encrypt((&nonce).into(), plaintext)
            .expect("sealing");
        let mut blob = ciphertext_bytes.to_vec();
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&sealed);
        blob
    }

    /// One sealed stream frame carrying `plaintext`.
    fn frame(key: &[u8; 32], plaintext: &str) -> String {
        let mut nonce = [0_u8; CHACHA_NONCE_BYTES];
        getrandom::fill(&mut nonce).expect("OS randomness");
        let sealed = ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .encrypt((&nonce).into(), plaintext.as_bytes())
            .expect("frame sealing");
        let mut raw = nonce.to_vec();
        raw.extend_from_slice(&sealed);
        serde_json::json!({"e2e": STANDARD.encode(raw)}).to_string()
    }

    async fn read_request(stream: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
        let mut raw = Vec::new();
        let mut buffer = [0_u8; 4096];
        let head_end = loop {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "request ended before its headers",
                ));
            }
            raw.extend_from_slice(&buffer[..read]);
            if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                break at + 4;
            }
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let content_length = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while raw.len() < head_end + content_length {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..read]);
        }
        Ok((head, raw[head_end..head_end + content_length].to_vec()))
    }

    fn route(base: &str) -> RouteDefinition {
        RouteDefinition {
            route_id: "chutes:m:live".into(),
            route_status: RouteLifecycle::Active,
            provider: "chutes".into(),
            provider_model: "m".into(),
            evidence_family: "chutes_live_e2ee".into(),
            api_base_url: format!("{base}/v1"),
            evidence_endpoint: format!("{base}/instances/i/evidence"),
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
        }
    }

    /// One instance, `i-1`, with the key the relay holds.
    fn one_instance(tokens: usize, nonce_expires_in: u64) -> Listing {
        Listing::Dated(vec![("i-1", "instance", tokens)], nonce_expires_in)
    }

    /// The relay behind the real adapter, loopback HTTP standing in for Chutes.
    async fn spawn(
        listings: Vec<Listing>,
        answers: Vec<Answer>,
        discovery_delay: Option<Duration>,
    ) -> (Arc<Relay>, ChutesHttpProvider, RouteDefinition) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let route = route(&base);
        let relay = Arc::new(Relay::new(listings, answers, discovery_delay));
        let served = relay.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok((head, body)) = read_request(&mut stream).await else {
                    continue;
                };
                let mut lines = head.lines();
                let mut request_line = lines.next().unwrap_or_default().split_whitespace();
                let method = request_line.next().unwrap_or_default().to_owned();
                let path = request_line
                    .next()
                    .unwrap_or_default()
                    .split('?')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let headers: BTreeMap<String, String> = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
                    .collect();
                served
                    .requests
                    .lock()
                    .unwrap()
                    .push(format!("{method} {path}"));
                let (status, content_type, payload) =
                    served.answer(&method, &path, &headers, &body).await;
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.shutdown().await;
            }
        });
        let provider = ChutesHttpProvider::with_clients(
            "chutes",
            vec![route.clone()],
            "test-key".to_owned(),
            reqwest::Client::builder().build().unwrap(),
            None,
        );
        (relay, provider, route)
    }

    fn evidence_request() -> EvidenceRequest {
        EvidenceRequest {
            requested_model: "m".into(),
            policy_digest: "sha256:test".into(),
            nonce: Some("00".repeat(32)),
            accept_kept_evidence: false,
        }
    }

    /// What the SDK does with evidence it verified: keeps it, and binds later
    /// requests to its digest.
    async fn attest(provider: &ChutesHttpProvider, route: &RouteDefinition) -> Vec<u8> {
        provider
            .fetch_evidence(route, &evidence_request())
            .await
            .unwrap()
    }

    fn chat_request(evidence: &[u8]) -> ProviderChatRequest {
        ProviderChatRequest::adapter_managed_encrypt(serde_json::json!({
            "model": "m", "messages": [{"role": "user", "content": "hi"}],
        }))
        .with_verified_evidence_digest(sha256_digest(evidence))
    }

    async fn end_stored_batch(cell: &tokio::sync::Mutex<Option<DiscoveryBatch>>) {
        cell.lock()
            .await
            .as_mut()
            .expect("a stored batch")
            .expires_at = Instant::now();
    }

    /// Chutes dates its tokens. Once that date passes the next request
    /// discovers again — a cheap call — and keeps the attested instance.
    #[tokio::test]
    async fn an_expired_batch_is_replaced_by_a_discovery_not_an_attestation() {
        let (relay, provider, route) = spawn(
            vec![one_instance(10, SHORT), one_instance(10, LONG)],
            vec![Answer::Chat, Answer::Chat],
            None,
        )
        .await;
        let evidence = attest(&provider, &route).await;
        provider
            .chat(&route, chat_request(&evidence))
            .await
            .unwrap();
        tokio::time::sleep(WAIT_OUT).await;
        provider
            .chat(&route, chat_request(&evidence))
            .await
            .unwrap();

        assert_eq!(
            relay.count("GET /e2e/instances/"),
            2,
            "discovered again once the batch expired"
        );
        assert_eq!(
            relay.count("GET /instances/"),
            1,
            "the attested instance was kept"
        );
        assert_eq!(relay.count("POST /e2e/invoke"), 2);
        let tokens = relay.tokens_used();
        assert_eq!(tokens.len(), 2);
        assert_ne!(
            tokens[0], tokens[1],
            "the second request needed a new token"
        );

        // A later attestation, as the SDK makes when its evidence ages out,
        // needs neither the model listing nor a fresh batch.
        attest(&provider, &route).await;
        assert_eq!(
            relay.count("GET /v1/models"),
            1,
            "the model listing is downloaded once"
        );
        assert_eq!(
            relay.count("GET /e2e/instances/"),
            2,
            "the live batch is reused"
        );
        assert_eq!(relay.count("GET /instances/"), 2);
    }

    /// A token is good for the instance it was attested with. The same id
    /// under a new key is a new attestation, not a new token.
    #[tokio::test]
    async fn an_instance_no_longer_listed_with_the_same_key_is_a_rotation() {
        let (relay, provider, route) = spawn(
            vec![
                one_instance(10, SHORT),
                Listing::Dated(vec![("i-1", "other", 10)], LONG),
            ],
            vec![Answer::Chat],
            None,
        )
        .await;
        let evidence = attest(&provider, &route).await;
        provider
            .chat(&route, chat_request(&evidence))
            .await
            .unwrap();
        tokio::time::sleep(WAIT_OUT).await;

        let error = provider
            .chat(&route, chat_request(&evidence))
            .await
            .expect_err("the attested instance is gone");
        assert!(error.is_key_rotation(), "{error}");
        assert_eq!(
            relay.count("GET /instances/"),
            1,
            "the adapter attests nothing itself"
        );
        assert_eq!(
            relay.count("POST /e2e/invoke"),
            1,
            "nothing was sent to a rekeyed instance"
        );
    }

    /// The relay checks a token before it forwards anything. Its refusal ends
    /// the batch, reads as a rotation, and says what the relay answered. A
    /// 403 about access and a fault are neither.
    #[tokio::test]
    async fn a_refused_token_ends_its_batch_and_reads_as_a_rotation() {
        // (status, body, whether the token was refused, what the relay said)
        let cases: [(u16, &'static str, bool, &str); 6] = [
            (403, EXPIRED_TOKEN, true, "already-used nonce"),
            (410, GONE, true, "instance gone"),
            (426, UPGRADE, true, "upgrade required"),
            (404, NOT_FOUND, true, "instance not found"),
            (403, NO_ACCESS, false, "do not have access"),
            (500, FAULT, false, "upstream fault"),
        ];
        for (status, body, refused, said) in cases {
            let (relay, provider, route) = spawn(
                vec![one_instance(10, LONG), one_instance(10, LONG)],
                vec![Answer::Refused(status, body), Answer::Chat],
                None,
            )
            .await;
            let evidence = attest(&provider, &route).await;
            let error = provider
                .chat(&route, chat_request(&evidence))
                .await
                .expect_err("the relay did not answer a completion");
            assert!(error.to_string().contains(said), "{status}: {error}");
            assert_eq!(error.is_key_rotation(), refused, "{status}: {error}");
            if refused {
                let status = format!("({status}: ");
                assert!(
                    error.to_string().contains(&status),
                    "the rotation does not say what the relay answered: {error}"
                );
            }
            provider
                .chat(&route, chat_request(&evidence))
                .await
                .unwrap();
            assert_eq!(
                relay.count("GET /e2e/instances/"),
                if refused { 2 } else { 1 },
                "{status}: the batch is discarded only when the token was refused"
            );
        }
    }

    /// A refusal that arrives after the batch was replaced must not end the
    /// replacement.
    #[tokio::test]
    async fn a_late_refusal_leaves_a_newer_batch_alone() {
        let (relay, provider, route) = spawn(
            vec![
                one_instance(10, LONG),
                one_instance(10, LONG),
                one_instance(10, LONG),
            ],
            vec![],
            None,
        )
        .await;
        let chute = provider.chute_id(&route).await.unwrap();
        let cell = provider.discoveries.cell(&route.route_id).unwrap();
        let first = provider.discovery_batch(&route, &chute).await.unwrap();
        end_stored_batch(&cell).await;
        let second = provider.discovery_batch(&route, &chute).await.unwrap();
        assert_ne!(first.generation, second.generation);

        provider
            .discoveries
            .expire(&route.route_id, first.generation)
            .await;
        assert!(
            provider
                .discovery_batch(&route, &chute)
                .await
                .unwrap()
                .is_live(),
            "a refusal of an older batch ended the newer one"
        );
        assert_eq!(relay.count("GET /e2e/instances/"), 2);

        provider
            .discoveries
            .expire(&route.route_id, second.generation)
            .await;
        provider.discovery_batch(&route, &chute).await.unwrap();
        assert_eq!(
            relay.count("GET /e2e/instances/"),
            3,
            "its own refusal ends it"
        );
    }

    /// Several requests that meet one expired batch wait for one discovery.
    #[tokio::test]
    async fn concurrent_requests_refresh_an_expired_batch_once() {
        let (relay, provider, route) = spawn(
            vec![one_instance(40, SHORT), one_instance(40, LONG)],
            (0..9).map(|_| Answer::Chat).collect(),
            Some(Duration::from_millis(100)),
        )
        .await;
        let evidence = Arc::new(attest(&provider, &route).await);
        tokio::time::sleep(WAIT_OUT).await;

        let (provider, route) = (Arc::new(provider), Arc::new(route));
        let mut requests = Vec::new();
        for _ in 0..8 {
            let (provider, route, evidence) = (provider.clone(), route.clone(), evidence.clone());
            requests.push(tokio::spawn(async move {
                provider
                    .chat(&route, chat_request(&evidence))
                    .await
                    .map(|_| ())
            }));
        }
        for request in requests {
            request.await.unwrap().unwrap();
        }

        assert_eq!(
            relay.count("GET /e2e/instances/"),
            2,
            "one discovery for all of them"
        );
        assert_eq!(
            relay.count("GET /instances/"),
            1,
            "no attestation among them"
        );
        // A token is gone from the stored batch once handed out: a request
        // that comes after the burst cannot be given one of theirs.
        provider
            .chat(&route, chat_request(&evidence))
            .await
            .unwrap();
        let tokens = relay.tokens_used();
        assert_eq!(tokens.len(), 9);
        for (used, token) in tokens.iter().enumerate() {
            assert!(!tokens[..used].contains(token), "handed out twice: {token}");
        }
    }

    /// The stream takes its token the same way a single response does.
    #[tokio::test]
    async fn a_stream_takes_its_token_the_same_way() {
        let (relay, provider, route) = spawn(
            vec![one_instance(10, SHORT), one_instance(10, LONG)],
            vec![Answer::Stream(&[CHUNK])],
            None,
        )
        .await;
        let evidence = attest(&provider, &route).await;
        tokio::time::sleep(WAIT_OUT).await;

        let mut stream = provider
            .chat_stream(&route, chat_request(&evidence))
            .await
            .unwrap();
        let mut events = Vec::new();
        while let Some(event) = stream.next().await {
            events.push(String::from_utf8_lossy(&event.unwrap()).into_owned());
        }

        assert_eq!(
            relay.count("GET /e2e/instances/"),
            2,
            "the expired batch was replaced first"
        );
        assert_eq!(
            relay.count("GET /instances/"),
            1,
            "the attested instance was kept"
        );
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events[0].contains("\"content\":\"ok\""), "{}", events[0]);
        assert_eq!(events[1], "data: [DONE]\n\n");
    }

    /// A chute that is gone has the model's name resolved again.
    #[tokio::test]
    async fn a_discovery_for_a_gone_chute_has_the_name_resolved_again() {
        let (relay, provider, route) =
            spawn(vec![Listing::Gone, one_instance(1, LONG)], vec![], None).await;

        let error = provider
            .fetch_evidence(&route, &evidence_request())
            .await
            .expect_err("no chute to attest");
        assert!(matches!(error, ProviderError::Unavailable(_)), "{error}");
        attest(&provider, &route).await;
        assert_eq!(relay.count("GET /v1/models"), 2);
    }

    /// One batch serves several proofs — a pin takes three per model seconds
    /// apart — so they take its usable instances in turn, and skip the ones
    /// with no token or no valid key.
    #[tokio::test]
    async fn repeated_proofs_over_one_batch_take_the_instances_in_turn() {
        let (relay, provider, route) = spawn(
            vec![Listing::Dated(
                vec![
                    ("i-0", "other", 0),
                    ("i-1", "instance", 10),
                    ("i-2", "other", 10),
                    ("i-3", "other", 10),
                ],
                LONG,
            )],
            vec![],
            None,
        )
        .await;
        let mut proved = Vec::new();
        for _ in 0..4 {
            let evidence: ChutesLiveEvidence =
                serde_json::from_slice(&attest(&provider, &route).await).unwrap();
            proved.push(evidence.instance_id);
        }
        assert_eq!(
            proved,
            ["i-1", "i-2", "i-3", "i-1"],
            "usable instances in turn, never the one with no token"
        );
        assert_eq!(relay.count("GET /e2e/instances/"), 1, "one discovery");
        assert_eq!(relay.count("GET /instances/"), 4);
    }

    #[test]
    fn a_declared_token_lifetime_is_bounded_and_never_overflows_the_clock() {
        assert_eq!(token_lifetime(None), DEFAULT_TOKEN_LIFETIME);
        assert_eq!(token_lifetime(Some(0)), DEFAULT_TOKEN_LIFETIME);
        assert_eq!(token_lifetime(Some(60)), Duration::from_secs(60));
        assert_eq!(token_lifetime(Some(u64::MAX)), MAX_TOKEN_LIFETIME);
        // The addition panics on overflow: the cap keeps it finite.
        assert!(Instant::now() + token_lifetime(Some(u64::MAX)) > Instant::now());
    }

    /// A declaration no provider should make is cut to the cap, not fatal.
    #[tokio::test]
    async fn an_absurd_declared_lifetime_is_capped_not_fatal() {
        let (relay, provider, route) =
            spawn(vec![one_instance(10, u64::MAX)], vec![Answer::Chat], None).await;
        let evidence = attest(&provider, &route).await;
        provider
            .chat(&route, chat_request(&evidence))
            .await
            .unwrap();
        assert_eq!(relay.count("GET /e2e/instances/"), 1);
    }

    /// An attested instance with no token left is reported as a rotation, and
    /// the report says that is what happened.
    #[tokio::test]
    async fn an_instance_out_of_tokens_is_a_rotation_without_an_attestation() {
        let (relay, provider, route) = spawn(
            vec![one_instance(2, LONG)],
            vec![Answer::Chat, Answer::Chat],
            None,
        )
        .await;
        let evidence = attest(&provider, &route).await;
        for _ in 0..2 {
            provider
                .chat(&route, chat_request(&evidence))
                .await
                .unwrap();
        }
        let error = provider
            .chat(&route, chat_request(&evidence))
            .await
            .expect_err("no token left");
        assert!(error.is_key_rotation(), "{error}");
        assert!(error.to_string().contains("spent"), "{error}");
        assert_eq!(relay.count("POST /e2e/invoke"), 2);
        assert_eq!(
            relay.count("GET /e2e/instances/"),
            1,
            "the live batch is kept"
        );
        assert_eq!(
            relay.count("GET /instances/"),
            1,
            "the adapter attests nothing itself"
        );
    }

    /// A listing whose every instance lacks a token or a valid key has
    /// nothing to prove.
    #[tokio::test]
    async fn a_listing_with_nothing_usable_has_nothing_to_attest() {
        let (relay, provider, route) = spawn(
            vec![Listing::Dated(vec![("i-0", "other", 0)], LONG)],
            vec![],
            None,
        )
        .await;
        let error = provider
            .fetch_evidence(&route, &evidence_request())
            .await
            .expect_err("no usable instance");
        assert!(matches!(error, ProviderError::Unavailable(_)), "{error}");
        assert_eq!(relay.count("GET /instances/"), 0);
    }

    /// What a client asks when it may be back for evidence it already has.
    fn accepting_kept() -> EvidenceRequest {
        EvidenceRequest {
            accept_kept_evidence: true,
            ..evidence_request()
        }
    }

    fn proved_instance(evidence: &[u8]) -> String {
        serde_json::from_slice::<ChutesLiveEvidence>(evidence)
            .unwrap()
            .instance_id
    }

    /// A request that accepts no kept evidence — a pin's — gets the instance
    /// attested for it and keeps nothing.
    async fn kept_entries(route: &RouteDefinition, provider: &ChutesHttpProvider) -> usize {
        provider
            .attested_instances
            .lock()
            .unwrap()
            .entries_for_route(&route.route_id)
            .filter(|(_, attested)| attested.evidence.is_some())
            .count()
    }

    /// Kept evidence proves its instance again with no attestation: one call
    /// to see whether the instance is still listed under its key, and the
    /// bytes the adapter already has.
    #[tokio::test]
    async fn a_live_instance_is_proved_again_from_kept_evidence_without_an_attestation() {
        let (relay, provider, route) = spawn(
            vec![one_instance(10, LONG), one_instance(10, LONG)],
            vec![Answer::Chat],
            None,
        )
        .await;
        let fetched = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();

        let kept = provider
            .remembered_evidence(&route, &accepting_kept())
            .await
            .unwrap()
            .expect("the instance is listed under the same key");

        assert_eq!(kept.bytes, fetched);
        assert_eq!(
            kept.request.nonce,
            evidence_request().nonce,
            "it comes with the request it answered, whose nonce it quotes"
        );
        assert_eq!(relay.count("GET /instances/"), 1, "no second attestation");
        assert_eq!(
            relay.count("GET /e2e/instances/"),
            1,
            "the live batch says whether the instance is still listed"
        );
        // The kept bytes are the attested instance's: a request goes out on
        // them, and a dispatch that succeeded costs the kept copy nothing.
        provider
            .chat(&route, chat_request(&kept.bytes))
            .await
            .unwrap();
        assert_eq!(relay.count("POST /e2e/invoke"), 1);
        assert!(
            provider
                .remembered_evidence(&route, &accepting_kept())
                .await
                .unwrap()
                .is_some(),
            "still kept after a dispatch that succeeded"
        );
    }

    /// Two instances under one key are two instances: a refusal of one is
    /// not a refusal of the other.
    #[tokio::test]
    async fn two_instances_under_one_key_are_two_instances() {
        let (_relay, provider, route) = spawn(
            vec![Listing::Dated(
                vec![("i-1", "instance", 10), ("i-2", "instance", 10)],
                LONG,
            )],
            vec![],
            None,
        )
        .await;
        let first = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        let second = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert_eq!(proved_instance(&first), "i-1");
        assert_eq!(proved_instance(&second), "i-2");

        assert!(provider
            .reject_evidence(&route, &sha256_digest(&first))
            .await
            .unwrap());
        let kept = provider
            .remembered_evidence(&route, &accepting_kept())
            .await
            .unwrap()
            .expect("the other instance, under the same key");
        assert_eq!(kept.bytes, second);
    }

    /// A request that accepts no kept evidence is offered none, and the
    /// evidence fetched for it is kept for nobody.
    #[tokio::test]
    async fn evidence_fetched_for_a_request_that_accepts_none_is_kept_for_nobody() {
        let (relay, provider, route) = spawn(
            vec![one_instance(10, LONG), one_instance(10, LONG)],
            vec![],
            None,
        )
        .await;
        provider
            .fetch_evidence(&route, &evidence_request())
            .await
            .unwrap();
        assert_eq!(kept_entries(&route, &provider).await, 0, "nothing is kept");

        let fetched = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert_eq!(
            kept_entries(&route, &provider).await,
            1,
            "kept for a client that may be back"
        );
        assert!(
            provider
                .remembered_evidence(&route, &evidence_request())
                .await
                .unwrap()
                .is_none(),
            "and offered to nobody who did not accept it"
        );
        let again = provider
            .remembered_evidence(&route, &accepting_kept())
            .await
            .unwrap()
            .expect("offered to one who does");
        assert_eq!(again.bytes, fetched);
        assert_eq!(relay.count("GET /instances/"), 2);
    }

    /// Kept evidence answers for one model under one policy: what was fetched
    /// for another is not offered.
    #[tokio::test]
    async fn kept_evidence_of_another_model_or_policy_is_not_offered() {
        let (_relay, provider, route) = spawn(
            vec![one_instance(10, LONG), one_instance(10, LONG)],
            vec![],
            None,
        )
        .await;
        provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        for (model, policy) in [("other-model", "sha256:test"), ("m", "sha256:other-policy")] {
            let asked = EvidenceRequest {
                requested_model: model.into(),
                policy_digest: policy.into(),
                ..accepting_kept()
            };
            assert!(
                provider
                    .remembered_evidence(&route, &asked)
                    .await
                    .unwrap()
                    .is_none(),
                "{model} / {policy}"
            );
        }
    }

    /// Kept evidence proves an instance and a key. Once the instance is
    /// listed under another key, it is another launch: nothing the client
    /// verified is offered.
    #[tokio::test]
    async fn an_instance_no_longer_listed_with_the_same_key_is_not_offered_again() {
        let (relay, provider, route) = spawn(
            vec![
                one_instance(10, SHORT),
                Listing::Dated(vec![("i-1", "other", 10)], LONG),
            ],
            vec![],
            None,
        )
        .await;
        provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert!(
            provider
                .remembered_evidence(&route, &accepting_kept())
                .await
                .unwrap()
                .is_some(),
            "while the batch that listed it lives"
        );
        tokio::time::sleep(WAIT_OUT).await;

        assert!(
            provider
                .remembered_evidence(&route, &accepting_kept())
                .await
                .unwrap()
                .is_none(),
            "the instance was rekeyed: the kept evidence is not offered"
        );
        assert_eq!(
            relay.count("GET /e2e/instances/"),
            2,
            "seen through a fresh batch"
        );
        assert_eq!(
            relay.count("GET /instances/"),
            1,
            "the adapter attests nothing itself"
        );
    }

    /// A refusal is final for that evidence, and the adapter says whether
    /// another instance can be proved. Once none is left it proves one all
    /// the same, so a route the policy covers no instance of still ends in a
    /// refusal the client can report.
    #[tokio::test]
    async fn refused_evidence_is_not_offered_again_and_another_instance_is_proved() {
        let listed = || {
            vec![
                Listing::Dated(vec![("i-1", "instance", 10), ("i-2", "other", 10)], LONG),
                Listing::Dated(vec![("i-1", "instance", 10), ("i-2", "other", 10)], LONG),
            ]
        };
        let (relay, provider, route) = spawn(listed(), vec![], None).await;
        let first = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        let second = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert_ne!(proved_instance(&first), proved_instance(&second));

        assert!(
            !provider
                .reject_evidence(&route, "sha256:evidence-this-adapter-never-fetched")
                .await
                .unwrap(),
            "evidence the adapter did not fetch says nothing about what else it could prove"
        );
        assert!(
            provider
                .reject_evidence(&route, &sha256_digest(&first))
                .await
                .unwrap(),
            "another instance is listed"
        );
        assert_eq!(
            kept_entries(&route, &provider).await,
            1,
            "the refused evidence is no longer kept"
        );
        let kept = provider
            .remembered_evidence(&route, &accepting_kept())
            .await
            .unwrap()
            .expect("the other instance's evidence");
        assert_eq!(
            kept.bytes, second,
            "the refused evidence is not offered again"
        );
        assert!(
            !provider
                .reject_evidence(&route, &sha256_digest(&second))
                .await
                .unwrap(),
            "nothing is left to prove"
        );
        assert!(provider
            .remembered_evidence(&route, &accepting_kept())
            .await
            .unwrap()
            .is_none());

        provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert_eq!(
            relay.count("GET /instances/"),
            3,
            "an instance is proved all the same"
        );
    }

    /// A refusal is the instance's, not one evidence's: other evidence of the
    /// same instance, kept from an earlier proof, is not offered either.
    #[tokio::test]
    async fn other_evidence_of_a_refused_instance_is_not_offered_either() {
        let (_relay, provider, route) = spawn(
            vec![Listing::Dated(
                vec![("i-1", "instance", 10), ("i-2", "other", 10)],
                LONG,
            )],
            vec![],
            None,
        )
        .await;
        let mut proofs = Vec::new();
        for _ in 0..4 {
            proofs.push(
                provider
                    .fetch_evidence(&route, &accepting_kept())
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(
            proofs
                .iter()
                .map(|p| proved_instance(p))
                .collect::<Vec<_>>(),
            ["i-1", "i-2", "i-1", "i-2"]
        );

        provider
            .reject_evidence(&route, &sha256_digest(&proofs[0]))
            .await
            .unwrap();
        let kept = provider
            .remembered_evidence(&route, &accepting_kept())
            .await
            .unwrap()
            .expect("the other instance's evidence");
        assert_eq!(
            kept.bytes, proofs[1],
            "neither the refused evidence nor the same instance's other proof is offered"
        );
        assert_eq!(kept_entries(&route, &provider).await, 1);
    }

    /// An instance replaced by another under the same key is gone: its kept
    /// evidence is not offered for the new one.
    #[tokio::test]
    async fn an_instance_replaced_by_another_under_the_same_key_is_not_proved_again() {
        let (_relay, provider, route) = spawn(
            vec![
                Listing::Dated(vec![("i-1", "instance", 10)], SHORT),
                Listing::Dated(vec![("i-2", "instance", 10)], LONG),
            ],
            vec![],
            None,
        )
        .await;
        provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        tokio::time::sleep(WAIT_OUT).await;

        assert!(
            provider
                .remembered_evidence(&route, &accepting_kept())
                .await
                .unwrap()
                .is_none(),
            "the instance the kept evidence proves is no longer listed, whatever key the new one holds"
        );
    }

    /// With a single instance a refusal leaves nothing to prove.
    #[tokio::test]
    async fn a_refused_only_instance_leaves_the_refusal_final() {
        let (_relay, provider, route) = spawn(vec![one_instance(10, LONG)], vec![], None).await;
        let only = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert!(!provider
            .reject_evidence(&route, &sha256_digest(&only))
            .await
            .unwrap());
    }

    /// A refused instance is passed over while another is listed, for every
    /// later request through the adapter. A tool that must see every instance
    /// there is proves with an adapter of its own.
    #[tokio::test]
    async fn a_refused_instance_is_passed_over_while_another_is_listed() {
        let (relay, provider, route) = spawn(
            vec![Listing::Dated(
                vec![
                    ("i-1", "instance", 10),
                    ("i-2", "other", 10),
                    ("i-3", "other", 10),
                ],
                LONG,
            )],
            vec![],
            None,
        )
        .await;
        let first = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        let _second = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert_eq!(proved_instance(&first), "i-1");
        provider
            .reject_evidence(&route, &sha256_digest(&first))
            .await
            .unwrap();

        let third = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert_ne!(
            proved_instance(&third),
            "i-1",
            "the refused instance is passed over"
        );

        let pin = provider
            .fetch_evidence(&route, &evidence_request())
            .await
            .unwrap();
        assert_ne!(
            proved_instance(&pin),
            "i-1",
            "a request that accepts no kept evidence is shown the others too"
        );
        assert_eq!(relay.count("GET /instances/"), 4);
        assert_eq!(relay.count("GET /e2e/instances/"), 1);
    }

    /// An entry that reports a rotation is no longer good to dispatch on, so
    /// its evidence is not offered in place of an attestation either: the
    /// client would be sent straight back to the instance that just failed.
    #[tokio::test]
    async fn the_evidence_of_an_entry_that_reported_a_rotation_is_not_offered_again() {
        let (_relay, provider, route) = spawn(
            vec![one_instance(2, LONG)],
            vec![Answer::Chat, Answer::Chat],
            None,
        )
        .await;
        let evidence = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        for _ in 0..2 {
            provider
                .chat(&route, chat_request(&evidence))
                .await
                .unwrap();
        }

        let error = provider
            .chat(&route, chat_request(&evidence))
            .await
            .expect_err("out of tokens");
        assert!(error.is_key_rotation(), "{error}");
        assert!(
            provider
                .remembered_evidence(&route, &accepting_kept())
                .await
                .unwrap()
                .is_none(),
            "the evidence whose entry reported a rotation is not offered"
        );
        assert_eq!(kept_entries(&route, &provider).await, 0);
    }

    /// Only that entry's: another instance's evidence is kept, and offered.
    #[tokio::test]
    async fn only_the_entry_that_reported_a_rotation_loses_its_kept_evidence() {
        let (_relay, provider, route) = spawn(
            vec![Listing::Dated(
                vec![("i-1", "instance", 1), ("i-2", "other", 10)],
                LONG,
            )],
            vec![Answer::Chat],
            None,
        )
        .await;
        let first = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        let second = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        assert_eq!(proved_instance(&first), "i-1");
        provider.chat(&route, chat_request(&first)).await.unwrap();
        let error = provider
            .chat(&route, chat_request(&first))
            .await
            .expect_err("its one token is spent");
        assert!(error.is_key_rotation(), "{error}");

        let kept = provider
            .remembered_evidence(&route, &accepting_kept())
            .await
            .unwrap()
            .expect("the other instance's evidence");
        assert_eq!(kept.bytes, second);
    }

    /// A token the relay refuses is a rotation too, and drops the same.
    #[tokio::test]
    async fn a_refused_token_drops_the_kept_evidence_too() {
        let (_relay, provider, route) = spawn(
            vec![one_instance(10, LONG)],
            vec![Answer::Refused(410, GONE)],
            None,
        )
        .await;
        let evidence = provider
            .fetch_evidence(&route, &accepting_kept())
            .await
            .unwrap();
        let error = provider
            .chat(&route, chat_request(&evidence))
            .await
            .expect_err("the relay refused the token");
        assert!(error.is_key_rotation(), "{error}");
        assert_eq!(kept_entries(&route, &provider).await, 0);
    }
}
