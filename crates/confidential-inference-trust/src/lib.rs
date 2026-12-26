pub mod ppq;
pub mod redpill;

use redpill::SkippedModel;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use confidential_inference_attestation::{
    canonical_json, certificate_spki_sha256_hex, chutes_live_tee_measurement,
    format_utc_timestamp_millis, parse_tinfoil_live_capture, snp_platform_protections,
    tinfoil_launch_config_accepted, verify_chutes_live_report_data_binding,
    verify_tinfoil_quote_with_vcek_and_crl, verify_tinfoil_release_measurement,
    verify_tinfoil_sigstore_release, AliasConfidence, ArtifactSignature, BoundDataRequirement,
    ChannelBindingKind, ChutesLiveEvidence, ChutesLiveReportDataBinding, FreshnessClass,
    FreshnessPolicy, GpuAttestationVerifier, GpuTeeKind, ModelBindingRequirement,
    NvidiaGpuAttestationVerificationRequest, ReferenceValuesEnvelope, ReferenceValuesPayload,
    ResponseIntegrityRequirement, TinfoilQuoteVerificationRequest, TinfoilQuoteVerifier,
    TinfoilSignedRelease, TrustTier, TrustedSigningKey, VerificationPolicy, VerifiedTinfoilQuote,
};
use confidential_inference_providers::{
    generate_chutes_live_reference_values_for_routes,
    generate_tinfoil_live_reference_values_for_routes, AmdKdsSevSnpVcekResolver,
    ChutesHttpProvider, ChutesLiveReferenceValuesInput, CredentialKind, DcapTdxCollateralResolver,
    EncryptionRequirement, EvidenceRequest, ModelBindingSupport, NvidiaNrasRemoteClient,
    ProviderAdapter, ProviderCompatibilityMatrix, ProviderCompatibilityMatrixEnvelope,
    ProviderError, ProviderRegistry, ProviderRegistryEnvelope, RegistryModel, RouteDefinition,
    RouteExecutionStatus, RouteLifecycle, SevSnpVcekResolver, SourceSyncRun, StreamingSupport,
    TinfoilHttpProvider, TinfoilLiveReferenceValuesInput,
};
use confidential_inference_sdk::ConfidentialInference;
use ed25519_compact::{KeyPair, Seed};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const ISSUER: &str = "operator-pinned-observed";
const PRIVATE_KEY_FILE: &str = "operator-ed25519.key";
const PUBLIC_KEY_FILE: &str = "trusted-ed25519-signing-key.json";
const CHUTES_API_BASE_URL: &str = "https://llm.chutes.ai/v1";
const CHUTES_EVIDENCE_ENDPOINT: &str = "https://api.chutes.ai";
const TINFOIL_API_BASE_URL: &str = "https://inference.tinfoil.sh/v1";
const TINFOIL_EVIDENCE_ENDPOINT: &str =
    "https://inference.tinfoil.sh/.well-known/tinfoil-attestation";
const TINFOIL_SIGSTORE_REPO: &str = "tinfoilsh/confidential-model-router";

fn release_provenance(digest: &str) -> String {
    format!("sigstore-verified-release:{TINFOIL_SIGSTORE_REPO}:sha256:{digest}")
}

fn append_response_chunk(
    buffer: &mut Vec<u8>,
    chunk: &[u8],
    limit: usize,
) -> Result<(), Box<dyn Error>> {
    if chunk.len() > limit.saturating_sub(buffer.len()) {
        return Err(format!("GitHub response exceeds {limit} bytes").into());
    }
    buffer.extend_from_slice(chunk);
    Ok(())
}

async fn bounded_response(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, Box<dyn Error>> {
    response = response.error_for_status()?;
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(format!("GitHub response exceeds {limit} bytes").into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        append_response_chunk(&mut bytes, &chunk, limit)?;
    }
    Ok(bytes)
}

async fn tinfoil_release() -> Result<(String, TinfoilSignedRelease), Box<dyn Error>> {
    let client = confidential_inference_providers::reqwest_client_builder()
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("confidential-inference-trust")
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let base = format!("https://api.github.com/repos/{TINFOIL_SIGSTORE_REPO}");
    let release: serde_json::Value = serde_json::from_slice(
        &bounded_response(
            client.get(format!("{base}/releases/latest")).send().await?,
            1024 * 1024,
        )
        .await?,
    )?;
    let tag = release["tag_name"].as_str().ok_or("release tag missing")?;
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid Tinfoil release tag".into());
    }
    let hash_bytes = bounded_response(
        client
            .get(format!(
                "https://github.com/{TINFOIL_SIGSTORE_REPO}/releases/download/{tag}/tinfoil.hash"
            ))
            .send()
            .await?,
        1024 * 1024,
    )
    .await?;
    let digest = std::str::from_utf8(&hash_bytes)?
        .trim()
        .to_ascii_lowercase();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid Tinfoil release digest".into());
    }
    let attestations: serde_json::Value = serde_json::from_slice(
        &bounded_response(
            client
                .get(format!("{base}/attestations/sha256:{digest}"))
                .send()
                .await?,
            8 * 1024 * 1024,
        )
        .await?,
    )?;
    let bundle = attestations["attestations"]
        .as_array()
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.get("bundle"))
        .ok_or("Tinfoil release attestation missing")?;
    let release = verify_tinfoil_sigstore_release(bundle, TINFOIL_SIGSTORE_REPO, &digest)?;
    Ok((digest, release))
}

/// Refuse to pin an enclave whose host-committed launch field names a
/// deployment config other than the signed release's.
pub(crate) fn require_release_launch_config(
    quote: &VerifiedTinfoilQuote,
    release_config_sha256: &str,
) -> Result<(), Box<dyn Error>> {
    if tinfoil_launch_config_accepted(
        quote.launch_config_id.as_deref(),
        Some(release_config_sha256),
    ) {
        Ok(())
    } else {
        Err(
            "enclave HOST_DATA/MRCONFIGID is neither zero nor the signed release's config hash"
                .into(),
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicKeyEntry {
    pub signer: String,
    pub key_id: String,
    pub public_key_base64url: String,
}

pub fn keygen(out: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(out)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)?;
    let signer = ArtifactSigner::from_seed(*seed);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    tracing::warn!(
        file = PRIVATE_KEY_FILE,
        directory = %out.display(),
        "the operator signing key is not access-restricted on Windows; protect it manually"
    );
    use std::io::Write;
    let mut private_file = options.open(out.join(PRIVATE_KEY_FILE))?;
    private_file.write_all(&*seed)?;
    private_file.sync_all()?;
    let public_path = out.join(PUBLIC_KEY_FILE);
    fs::write(&public_path, serde_json::to_vec_pretty(&signer.entry)?)?;
    tracing::info!(path = %public_path.display(), "wrote public key entry");
    Ok(())
}

fn chutes_route(canonical_model: &str, provider_model: &str) -> RouteDefinition {
    RouteDefinition {
        route_id: format!("chutes:{canonical_model}:live"),
        route_status: RouteLifecycle::Active,
        provider: "chutes".into(),
        provider_model: provider_model.into(),
        evidence_family: "chutes_live_e2ee".into(),
        api_base_url: CHUTES_API_BASE_URL.into(),
        evidence_endpoint: CHUTES_EVIDENCE_ENDPOINT.into(),
        adapter_version: "chutes-live-v1".into(),
        // Evidence reuse is bounded by the client-wide verdict TTL and the
        // evidence expiry; dispatch stays bound to the verified instance key
        // and state (a rotation or nonce exhaustion forces fresh evidence
        // before retry). Fetching per request made every chat wait on cold
        // enclave evidence generation (live-measured 5-32s).
        freshness_class: FreshnessClass::PerSession,
        channel_binding_kind: ChannelBindingKind::AttestedAppE2ee,
        trust_tier: TrustTier::AppE2ee,
        request_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_integrity_requirement: ResponseIntegrityRequirement::ChannelBound,
        accepted_gpu_tees: vec![GpuTeeKind::NvidiaCc],
        request_encryption: EncryptionRequirement::Required,
        response_decryption: EncryptionRequirement::Required,
        // Streams through the E2EE layer: per-frame AEAD and a sealed
        // terminator, no ordering/completeness binding across frames.
        streaming: StreamingSupport::SupportedIfEncryptionSupportsStreaming,
        alias_confidence: AliasConfidence::ProviderDeclared,
    }
}

fn random_nonce_hex() -> Result<String, Box<dyn Error>> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Captures one Chutes live evidence bundle and returns its measurement only
/// if every check the live verifier performs on the quote and GPU token passes.
/// Why a failed Chutes capture may be skipped instead of aborting the pin:
/// only the provider's factual "no running instance" state. A quote,
/// measurement, nonce-binding or transport failure returns `None` and must
/// abort — skipping one of those would hide an enclave that failed to verify.
fn capture_skip_reason(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    error
        .downcast_ref::<ProviderError>()
        .filter(|error| error.is_unavailable())
        .map(|_| "no active instance")
}

/// What one Chutes model's captures came to.
#[derive(Debug)]
enum ChutesCaptures {
    /// Every capture verified; the model is pinned on these measurements.
    Verified(Vec<String>),
    /// A capture reported the provider's "no active instance": the model is
    /// left out of this pin — no route, so never dispatched — and reported.
    /// `detail` is what the provider said.
    LeftOut {
        reason: &'static str,
        detail: String,
    },
}

fn chutes_captures(
    measurements: Vec<String>,
    failure: Option<Box<dyn Error>>,
) -> Result<ChutesCaptures, Box<dyn Error>> {
    match failure {
        None => Ok(ChutesCaptures::Verified(measurements)),
        Some(error) => match capture_skip_reason(error.as_ref()) {
            Some(reason) => Ok(ChutesCaptures::LeftOut {
                reason,
                detail: error.to_string(),
            }),
            // Anything but that factual state would hide an enclave that
            // failed to verify: it aborts the pin.
            None => Err(error),
        },
    }
}

/// Retry an async operation with backoff (each delay precedes one retry;
/// every attempt is independent — a capture attempt generates fresh
/// evidence and its own nonce). Live need (2026-12-08): sequential capture
/// pressure makes providers stall or reset evidence fetches that answer in
/// ~20-30s when called singly — one dropped call must not abort a whole pin.
async fn retry_with_backoff<
    T,
    E: std::fmt::Display,
    F: std::future::Future<Output = Result<T, E>>,
>(
    what: &str,
    delays_ms: &[u64],
    mut op: impl FnMut() -> F,
) -> Result<T, E> {
    let mut attempt = 1u32;
    let mut delays = delays_ms.iter();
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(error) => match delays.next() {
                None => return Err(error),
                Some(delay_ms) => {
                    tracing::warn!(
                        what,
                        attempt,
                        %error,
                        retry_in_ms = delay_ms,
                        "attempt failed; retrying"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(*delay_ms)).await;
                    attempt += 1;
                }
            },
        }
    }
}

async fn verified_chutes_measurement(
    provider: &ChutesHttpProvider,
    route: &RouteDefinition,
    nras: &NvidiaNrasRemoteClient,
) -> Result<String, Box<dyn Error>> {
    let raw = provider
        .fetch_evidence(
            route,
            &EvidenceRequest {
                requested_model: route.provider_model.clone(),
                policy_digest: "sha256:operator-pin-capture".into(),
                nonce: Some(random_nonce_hex()?),
                accept_kept_evidence: false,
            },
        )
        .await?;
    let evidence: ChutesLiveEvidence = serde_json::from_slice(&raw)?;
    if evidence.schema != ChutesLiveEvidence::SCHEMA || evidence.route_id != route.route_id {
        return Err("captured evidence does not match the pinned route".into());
    }

    let gpu = evidence
        .gpu_attestation
        .as_ref()
        .ok_or("capture has no NVIDIA GPU attestation")?;
    nras.fetch_jwt_verifier()
        .await?
        .verify_nvidia_gpu_attestation(&NvidiaGpuAttestationVerificationRequest {
            evidence: gpu,
            expected_nonce: &gpu.nonce,
            expected_tee: GpuTeeKind::NvidiaCc,
            provider: &route.provider,
            route_id: &route.route_id,
        })?;

    let quote = STANDARD.decode(&evidence.quote_base64)?;
    let verified_quote = DcapTdxCollateralResolver::with_phala_pccs()?
        .verifier_for_quote(&quote)
        .await?
        .verify_tdx_quote(&quote)?;
    let certificate = STANDARD.decode(&evidence.certificate_der_base64)?;
    let certificate_spki = certificate_spki_sha256_hex(&certificate)?;
    let attested = evidence.attested_binding();
    if verify_chutes_live_report_data_binding(
        &verified_quote.report_data,
        &evidence.request_nonce,
        &evidence.e2e_public_key_base64,
        &certificate_spki,
        attested.as_ref(),
    ) != ChutesLiveReportDataBinding::Verified
    {
        return Err("quote report data is not bound to the nonce, E2EE key and certificate".into());
    }
    Ok(chutes_live_tee_measurement(&verified_quote))
}

/// Ed25519 identity used to sign a node's or an operator's trust artifacts.
pub struct ArtifactSigner {
    pair: KeyPair,
    entry: PublicKeyEntry,
}

impl ArtifactSigner {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let pair = KeyPair::from_seed(Seed::new(seed));
        let entry = PublicKeyEntry {
            signer: ISSUER.into(),
            key_id: format!(
                "operator-ed25519-{}",
                &URL_SAFE_NO_PAD.encode(pair.pk.as_ref())[..12]
            ),
            public_key_base64url: URL_SAFE_NO_PAD.encode(pair.pk.as_ref()),
        };
        Self { pair, entry }
    }

    pub fn public_entry(&self) -> &PublicKeyEntry {
        &self.entry
    }

    fn trusted_signing_key(&self) -> TrustedSigningKey {
        TrustedSigningKey::new(
            self.entry.signer.clone(),
            self.entry.key_id.clone(),
            self.entry.public_key_base64url.clone(),
        )
    }
}

/// Load a signing identity from the CLI's 32-byte seed and public-key files.
pub fn load_signing_key(key_dir: &Path) -> Result<ArtifactSigner, Box<dyn Error>> {
    // Reads the seed straight into zeroing memory; KeyPair's SecretKey wipes
    // itself on Drop (ed25519-compact), so no un-wiped secret copy remains.
    use std::io::Read;
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut file = fs::File::open(key_dir.join(PRIVATE_KEY_FILE))?;
    file.read_exact(&mut *seed)?;
    let mut trailing = Zeroizing::new([0u8; 1]);
    if file.read(&mut *trailing)? != 0 {
        return Err("operator signing seed must contain exactly 32 bytes".into());
    }
    let signer = ArtifactSigner::from_seed(*seed);
    let entry: PublicKeyEntry = serde_json::from_slice(&fs::read(key_dir.join(PUBLIC_KEY_FILE))?)?;
    if entry != signer.entry {
        return Err("public key entry does not match the operator private key".into());
    }
    Ok(signer)
}

fn sign<T: Serialize>(
    pair: &KeyPair,
    entry: &PublicKeyEntry,
    payload: &T,
) -> Result<ArtifactSignature, Box<dyn Error>> {
    let message = canonical_json(payload)?;
    let signature = pair.sk.sign(message.as_bytes(), None);
    Ok(ArtifactSignature {
        signer: entry.signer.clone(),
        key_id: entry.key_id.clone(),
        alg: "ed25519".into(),
        value: format!("base64url:{}", URL_SAFE_NO_PAD.encode(signature.as_ref())),
    })
}

fn now_epoch_ms() -> Result<u64, Box<dyn Error>> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), Box<dyn Error>> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    fs::write(&tmp_path, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&tmp_path, path)?;
    tracing::info!(path = %path.display(), "wrote trust artifact");
    Ok(())
}

/// Signed artifacts and the exact policy/API-key reference they were validated under.
#[derive(Clone)]
pub struct TrustBundle {
    pub provider: String,
    pub registry: ProviderRegistryEnvelope,
    pub reference_values: ReferenceValuesEnvelope,
    pub compatibility_matrix: ProviderCompatibilityMatrixEnvelope,
    pub policy: VerificationPolicy,
    pub public_key: PublicKeyEntry,
    pub api_key_env: String,
}

impl TrustBundle {
    pub fn operator_config(&self) -> serde_json::Value {
        serde_json::json!({
            "demo_provider": false,
            "trusted_ed25519_signing_keys": [&self.public_key],
            "registry": &self.registry,
            "reference_values": &self.reference_values,
            "compatibility_matrix": &self.compatibility_matrix,
            "api_keys": {&self.provider: {"env": &self.api_key_env}},
            "policy": &self.policy,
        })
    }

    /// Write the CLI's established four-file artifact layout.
    pub fn write_to(&self, out: &Path) -> Result<(), Box<dyn Error>> {
        fs::create_dir_all(out)?;
        write_json(&out.join("registry.envelope.json"), &self.registry)?;
        write_json(
            &out.join("reference-values.envelope.json"),
            &self.reference_values,
        )?;
        write_json(
            &out.join("compatibility-matrix.envelope.json"),
            &self.compatibility_matrix,
        )?;
        write_json(&out.join("operator-config.json"), &self.operator_config())?;
        Ok(())
    }
}

/// An in-memory trust bundle plus the client that proved it loads successfully.
pub struct PinnedProvider {
    pub bundle: TrustBundle,
    pub client: ConfidentialInference,
}

struct PinParts {
    provider: &'static str,
    api_key: String,
    api_key_env: &'static str,
    registry: ProviderRegistry,
    reference_values: ReferenceValuesPayload,
    matrix: ProviderCompatibilityMatrix,
    policy: VerificationPolicy,
    snp_resolver: Option<AmdKdsSevSnpVcekResolver>,
}

async fn finish_pin(
    signer: &ArtifactSigner,
    parts: PinParts,
) -> Result<PinnedProvider, Box<dyn Error>> {
    let registry = ProviderRegistryEnvelope {
        schema: ProviderRegistryEnvelope::SCHEMA.into(),
        signature: sign(&signer.pair, &signer.entry, &parts.registry)?,
        payload: parts.registry,
    };
    let reference_values = ReferenceValuesEnvelope {
        schema: ReferenceValuesEnvelope::SCHEMA.into(),
        signature: sign(&signer.pair, &signer.entry, &parts.reference_values)?,
        payload: parts.reference_values,
    };
    let matrix = ProviderCompatibilityMatrixEnvelope {
        schema: ProviderCompatibilityMatrixEnvelope::SCHEMA.into(),
        signature: sign(&signer.pair, &signer.entry, &parts.matrix)?,
        payload: parts.matrix,
    };
    let mut builder = ConfidentialInference::builder()
        .exclusive_trusted_artifact_signing_keys(vec![signer.trusted_signing_key()])
        .registry(registry.clone())
        .reference_values(reference_values.clone())
        .compatibility_matrix(matrix.payload.clone())
        .api_key(parts.provider, parts.api_key)
        .policy(parts.policy.clone());
    if let Some(resolver) = parts.snp_resolver {
        builder = builder.tinfoil_sev_snp_vcek_resolver(resolver);
    }
    let client = builder.build().await?;
    let bundle = TrustBundle {
        provider: parts.provider.into(),
        registry,
        reference_values,
        compatibility_matrix: matrix,
        policy: parts.policy,
        public_key: signer.entry.clone(),
        api_key_env: parts.api_key_env.into(),
    };
    Ok(PinnedProvider { bundle, client })
}

/// One verified Chutes enclave measurement, with when it was first and last observed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChutesObservation {
    pub canonical_model: String,
    pub measurement: String,
    pub first_seen_epoch_ms: u64,
    pub last_seen_epoch_ms: u64,
}

/// A measurement no refresh has verified for this long is retired.
pub const CHUTES_OBSERVATION_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Merge a fresh capture into the prior observations at `now_epoch_ms`.
///
/// A fresh measurement updates `last_seen` or starts a new entry; a prior entry
/// last seen before the retention window is dropped. The result is sorted, so
/// equal inputs produce equal bundles.
pub fn merge_chutes_observations(
    prior: Vec<ChutesObservation>,
    fresh: impl IntoIterator<Item = (String, String)>,
    now_epoch_ms: u64,
) -> Vec<ChutesObservation> {
    let mut merged: BTreeMap<(String, String), (u64, u64)> = prior
        .into_iter()
        .filter(|observation| {
            now_epoch_ms.saturating_sub(observation.last_seen_epoch_ms)
                <= CHUTES_OBSERVATION_RETENTION_MS
        })
        .map(|observation| {
            (
                (observation.canonical_model, observation.measurement),
                (
                    observation.first_seen_epoch_ms,
                    observation.last_seen_epoch_ms,
                ),
            )
        })
        .collect();
    for (canonical_model, measurement) in fresh {
        merged
            .entry((canonical_model, measurement))
            .and_modify(|(_, last_seen)| *last_seen = now_epoch_ms)
            .or_insert((now_epoch_ms, now_epoch_ms));
    }
    merged
        .into_iter()
        .map(
            |((canonical_model, measurement), (first_seen_epoch_ms, last_seen_epoch_ms))| {
                ChutesObservation {
                    canonical_model,
                    measurement,
                    first_seen_epoch_ms,
                    last_seen_epoch_ms,
                }
            },
        )
        .collect()
}

/// The freshness a Chutes pin records, by the name the CLI takes for it.
/// `per_session` is the default. `per_instance` lets a node attest an
/// instance once for as long as it keeps its key, instead of once per
/// verdict; see [`FreshnessPolicy::PerInstance`].
pub fn parse_freshness(mode: &str) -> Result<FreshnessPolicy, String> {
    match mode.trim() {
        "per_session" => Ok(FreshnessPolicy::PerSession),
        "per_instance" => Ok(FreshnessPolicy::PerInstance),
        other => Err(format!(
            "unknown freshness {other:?}: expected per_session or per_instance"
        )),
    }
}

/// How long a pin's artifacts stay valid: `valid_days` from `now_ms`. One
/// operator policy for every provider — a node serves a bundle until this
/// expiry and fails closed at it.
fn validity_window(now_ms: u64, valid_days: u64) -> Result<u64, Box<dyn Error>> {
    if valid_days == 0 {
        return Err("a pin requires a positive validity window in days".into());
    }
    const OVERFLOW: &str = "reference expiry overflow";
    let days_ms = valid_days
        .checked_mul(24 * 60 * 60 * 1000)
        .ok_or(OVERFLOW)?;
    now_ms.checked_add(days_ms).ok_or_else(|| OVERFLOW.into())
}

/// Bound a payload's validity — its own and every route's — by `window_ms`.
/// Only ever shortens: an expiry the evidence itself reported sooner stays.
fn bound_validity(payload: &mut ReferenceValuesPayload, window_ms: u64) {
    let until_ms = payload.valid_until_epoch_ms.min(window_ms);
    let valid_until = format_utc_timestamp_millis(until_ms);
    payload.valid_until = valid_until.clone();
    payload.valid_until_epoch_ms = until_ms;
    for route in payload
        .providers
        .values_mut()
        .flat_map(|provider| provider.routes.values_mut())
    {
        if route.valid_until_epoch_ms > until_ms {
            route.valid_until = valid_until.clone();
            route.valid_until_epoch_ms = until_ms;
        }
    }
}

/// Capture, verify and sign Chutes artifacts without touching the filesystem.
///
/// Chutes rotates the enclaves behind a model, so one refresh does not meet every
/// measurement. The verified captures are merged into `prior` (see
/// `merge_chutes_observations`) and the signed reference values trust the merged set.
/// Persist the returned observations and pass them back as `prior` next time.
/// Models left out of the pin (no running instance) come back last, with the
/// reason (see [`SkippedModel`]).
pub async fn pin_chutes(
    models: &[(String, String)],
    api_key: String,
    captures: u64,
    valid_days: u64,
    prior: &[ChutesObservation],
    signer: &ArtifactSigner,
    freshness: FreshnessPolicy,
) -> Result<(PinnedProvider, Vec<ChutesObservation>, Vec<SkippedModel>), Box<dyn Error>> {
    if models.is_empty() || captures == 0 || valid_days == 0 {
        return Err("Chutes pin requires models and positive capture/validity values".into());
    }
    let routes: Vec<_> = models
        .iter()
        .map(|(provider, canonical)| chutes_route(canonical, provider))
        .collect();
    let provider = ChutesHttpProvider::new("chutes", routes.clone(), api_key.clone())?;
    let nras = NvidiaNrasRemoteClient::with_default_http()?;
    let mut fresh = Vec::new();
    // A model with no running instance has nothing to attest. It is left out
    // of this pin entirely (no route, no reference entry, so it can never be
    // dispatched) rather than voiding every other model's verified captures —
    // Chutes scales models to zero routinely (live-proven 2026-12-08: a pin
    // 40 minutes in died on one idle model). Only that factual state is
    // skippable; a quote, measurement, nonce-binding or transport failure
    // still aborts the pin.
    let mut pinned = Vec::new();
    let mut skipped = Vec::new();
    for (model, route) in models.iter().zip(&routes) {
        let mut measurements = Vec::new();
        let mut failure = None;
        for capture in 1..=captures {
            match retry_with_backoff("chutes evidence capture", &[3_000, 8_000], || {
                verified_chutes_measurement(&provider, route, &nras)
            })
            .await
            {
                Ok(measurement) => {
                    tracing::info!(
                        provider_model = %route.provider_model,
                        capture,
                        of = captures,
                        "capture verified"
                    );
                    measurements.push(measurement);
                }
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        match chutes_captures(measurements, failure)? {
            ChutesCaptures::Verified(measurements) => {
                fresh.extend(
                    measurements
                        .into_iter()
                        .map(|measurement| (model.1.clone(), measurement)),
                );
                pinned.push((model, route));
            }
            ChutesCaptures::LeftOut { reason, detail } => {
                tracing::warn!(
                    provider_model = %route.provider_model,
                    %detail,
                    "chutes model has no active instance; left out of this pin"
                );
                skipped.push(SkippedModel {
                    provider_model: route.provider_model.clone(),
                    reason: reason.into(),
                });
            }
        }
    }
    if pinned.is_empty() {
        return Err("Chutes pin found no model with an active instance".into());
    }

    let now_ms = now_epoch_ms()?;
    let observations = merge_chutes_observations(prior.to_vec(), fresh, now_ms);
    let now = format_utc_timestamp_millis(now_ms);
    let valid_until_epoch_ms = validity_window(now_ms, valid_days)?;
    let version = format!("operator-pin-{now_ms}");

    let registry = ProviderRegistry {
        schema: ProviderRegistry::SCHEMA.into(),
        version: version.clone(),
        generated_at: now.clone(),
        source_sync_run: SourceSyncRun {
            completed_at: now.clone(),
            status: "success".into(),
            source: format!("{ISSUER}: confidential-inference-trust pin chutes"),
        },
        models: pinned
            .iter()
            .map(|((_, canonical), route)| {
                (
                    canonical.clone(),
                    RegistryModel {
                        canonical_model: canonical.clone(),
                        display_name: canonical.clone(),
                        family: "chutes".into(),
                        aliases: vec![canonical.clone()],
                        routes: vec![(**route).clone()],
                    },
                )
            })
            .collect(),
    };
    let matrix = chutes_compatibility_matrix()?;
    matrix.validate_registry_routes(&registry)?;
    let reference_values = generate_chutes_live_reference_values_for_routes(
        pinned
            .iter()
            .map(|((_, canonical), route)| ChutesLiveReferenceValuesInput {
                version: version.clone(),
                issuer: ISSUER.into(),
                valid_from: now.clone(),
                revocation_epoch: 0,
                minimum_acceptable_version: version.clone(),
                valid_until: format_utc_timestamp_millis(valid_until_epoch_ms),
                valid_until_epoch_ms,
                canonical_model: canonical.clone(),
                route: (*route).clone(),
                verified_measurements: observations
                    .iter()
                    .filter(|observation| observation.canonical_model == *canonical)
                    .map(|observation| observation.measurement.clone())
                    .collect(),
            })
            .collect(),
    )?;

    // The policy this pin records, and its bundles are served under: the
    // builder default the self-check ran under, with the freshness the
    // operator chose. The captures above verify their measurements directly,
    // and attest every time, whatever this says.
    let mut policy = VerificationPolicy::require_attested_e2ee();
    policy.freshness = freshness;
    let pinned = finish_pin(
        signer,
        PinParts {
            provider: "chutes",
            api_key,
            api_key_env: "CHUTES_API_KEY",
            registry,
            reference_values,
            matrix,
            policy,
            snp_resolver: None,
        },
    )
    .await?;
    Ok((pinned, observations, skipped))
}

fn tinfoil_route(canonical_model: &str, provider_model: &str) -> RouteDefinition {
    RouteDefinition {
        route_id: format!("tinfoil:{canonical_model}:live"),
        route_status: RouteLifecycle::Active,
        provider: "tinfoil".into(),
        provider_model: provider_model.into(),
        evidence_family: "tinfoil_hw_verified_tls".into(),
        api_base_url: TINFOIL_API_BASE_URL.into(),
        evidence_endpoint: TINFOIL_EVIDENCE_ENDPOINT.into(),
        adapter_version: "tinfoil-live-v1".into(),
        freshness_class: FreshnessClass::PerSession,
        channel_binding_kind: ChannelBindingKind::TeeTerminatedTls,
        trust_tier: TrustTier::HwVerifiedTls,
        request_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_integrity_requirement: ResponseIntegrityRequirement::ChannelBound,
        accepted_gpu_tees: Vec::new(),
        request_encryption: EncryptionRequirement::NotRequired,
        response_decryption: EncryptionRequirement::NotRequired,
        streaming: StreamingSupport::Supported,
        alias_confidence: AliasConfidence::ProviderDeclared,
    }
}

/// The compatibility profile the Chutes pin ships: the bundled fixture
/// profile, adapted to the pinned reality — the routes stream through the
/// E2EE layer (per-frame AEAD and a sealed terminator, no ordering or
/// completeness binding across frames).
fn chutes_compatibility_matrix() -> Result<ProviderCompatibilityMatrix, Box<dyn Error>> {
    let mut matrix = ProviderCompatibilityMatrix::bundled()?;
    let mut profile = matrix
        .providers
        .remove("chutes")
        .ok_or("bundled compatibility matrix has no Chutes profile")?;
    matrix.providers.clear();
    profile.streaming = StreamingSupport::SupportedIfEncryptionSupportsStreaming;
    profile.freshness_class = FreshnessClass::PerSession;
    profile
        .known_unsupported_modes
        .retain(|mode| mode != "streaming");
    matrix.providers.insert("chutes".into(), profile);
    matrix.validate()?;
    Ok(matrix)
}

fn tinfoil_compatibility_matrix(
    model_binding_support: Option<ModelBindingSupport>,
) -> Result<ProviderCompatibilityMatrix, Box<dyn Error>> {
    let mut matrix = ProviderCompatibilityMatrix::bundled()?;
    let mut profile = matrix
        .providers
        .remove("tinfoil-fixture")
        .ok_or("bundled compatibility matrix has no Tinfoil profile")?;
    matrix.providers.clear();
    profile.provider = "tinfoil".into();
    profile.api_base_url = TINFOIL_API_BASE_URL.into();
    profile.required_credentials = vec![CredentialKind::BearerToken];
    profile
        .known_unsupported_modes
        .retain(|mode| mode != "live_tdx_quote" && mode != "streaming");
    profile.route_execution_status = RouteExecutionStatus::Executable;
    profile.streaming = StreamingSupport::Supported;
    if let Some(support) = model_binding_support {
        profile.model_binding_support = support;
    }
    matrix.providers.insert("tinfoil".into(), profile);
    matrix.validate()?;
    Ok(matrix)
}

fn tinfoil_profile_matches(
    first: &confidential_inference_attestation::VerifiedTinfoilQuote,
    second: &confidential_inference_attestation::VerifiedTinfoilQuote,
    first_spki: &str,
    second_spki: &str,
) -> bool {
    first.attestation_format == second.attestation_format
        && first.hardware == second.hardware
        && first.tee_measurement == second.tee_measurement
        && first.attested_model == second.attested_model
        && first.workload_image_digest == second.workload_image_digest
        && first.model_artifacts == second.model_artifacts
        && first.snp_platform_info.map(snp_platform_protections)
            == second.snp_platform_info.map(snp_platform_protections)
        && first_spki.eq_ignore_ascii_case(second_spki)
}

async fn verified_tinfoil_capture(
    provider: &TinfoilHttpProvider,
    route: &RouteDefinition,
    tdx_resolver: &DcapTdxCollateralResolver,
    snp_resolver: &AmdKdsSevSnpVcekResolver,
) -> Result<
    (
        confidential_inference_attestation::VerifiedTinfoilQuote,
        String,
    ),
    Box<dyn Error>,
> {
    let raw = provider
        .fetch_evidence(
            route,
            &EvidenceRequest {
                requested_model: route.provider_model.clone(),
                policy_digest: "sha256:operator-pin-capture".into(),
                nonce: None,
                accept_kept_evidence: false,
            },
        )
        .await?;
    let parsed = parse_tinfoil_live_capture(&raw)?;
    if parsed.capture.provider != route.provider
        || parsed.capture.route_id != route.route_id
        || parsed.capture.evidence_family != route.evidence_family
        || parsed.capture.requested_model != route.provider_model
        || parsed.capture.evidence_endpoint != route.evidence_endpoint
    {
        return Err("captured Tinfoil evidence does not match the pinned route".into());
    }
    let request = TinfoilQuoteVerificationRequest {
        capture: &parsed.capture,
        attestation_format: parsed.attestation_format,
        quote_bytes: &parsed.quote_bytes,
        live_tls_leaf_certificate_der: &parsed.live_tls_leaf_certificate_der,
        live_tls_spki_sha256: &parsed.capture.live_tls_spki_sha256,
    };
    let quote = match parsed.attestation_format {
        confidential_inference_attestation::TinfoilAttestationFormat::TdxGuestV2 => tdx_resolver
            .verifier_for_quote(&parsed.quote_bytes)
            .await?
            .verify_tinfoil_quote(&request)?,
        confidential_inference_attestation::TinfoilAttestationFormat::SevSnpGuestV2 => {
            let report = &parsed.quote_bytes;
            if report.len() != 1184 {
                return Err("SEV-SNP report has wrong size".into());
            }
            let chip_id: [u8; 64] = report[416..480].try_into()?;
            let reported_tcb = u64::from_le_bytes(report[384..392].try_into()?);
            let tcb = [
                reported_tcb as u8,
                (reported_tcb >> 8) as u8,
                (reported_tcb >> 48) as u8,
                (reported_tcb >> 56) as u8,
            ];
            if chip_id.iter().all(|byte| *byte == 0) || reported_tcb == 0 {
                return Err("SEV-SNP report chip_id or TCB is empty".into());
            }
            let vcek = snp_resolver.resolve_vcek("Genoa", &chip_id, tcb).await?;
            let crl = snp_resolver.resolve_crl("Genoa").await?;
            verify_tinfoil_quote_with_vcek_and_crl(&request, &vcek, &crl)?
        }
    };
    Ok((quote, parsed.capture.live_tls_spki_sha256))
}

/// Capture Tinfoil's signed release and live evidence, then sign and validate
/// a complete in-memory provider bundle, valid for `valid_days`.
pub async fn pin_tinfoil(
    models: &[(String, String)],
    api_key: String,
    valid_days: u64,
    signer: &ArtifactSigner,
) -> Result<PinnedProvider, Box<dyn Error>> {
    if models.is_empty() {
        return Err("at least one Tinfoil model is required".into());
    }
    let (digest, release) = tinfoil_release().await?;
    let release_measurement = release.snp_measurement;
    let release_config_sha256 = release.config_sha256;
    let provenance = release_provenance(&digest);
    tracing::info!(
        repo = TINFOIL_SIGSTORE_REPO,
        digest = %digest,
        measurement = %release_measurement,
        "Sigstore release verified"
    );
    let routes: Vec<_> = models
        .iter()
        .map(|(provider, canonical)| tinfoil_route(canonical, provider))
        .collect();
    let provider = TinfoilHttpProvider::new(routes.clone(), Some(api_key.clone()))?;
    let resolver = DcapTdxCollateralResolver::with_phala_pccs()?;
    let snp_resolver = AmdKdsSevSnpVcekResolver::new()?;
    // Tinfoil attests its router, not a model: one document for every model
    // (live 2026-12-10: byte-identical with any `?model=`, a model that does
    // not exist, or none). The deployment is captured twice — through the
    // first and the last requested model, so a provider that starts issuing
    // per-model documents fails the agreement check instead of having one
    // model's evidence stand in for the rest — and every model is pinned to it.
    let (first_route, last_route) = (
        &routes[0],
        routes.last().expect("at least one model is required"),
    );
    let (first_quote, first_spki) =
        verified_tinfoil_capture(&provider, first_route, &resolver, &snp_resolver).await?;
    tracing::info!(
        provider_model = %first_route.provider_model,
        capture = 1,
        of = 2,
        "capture verified"
    );
    let (second_quote, second_spki) =
        verified_tinfoil_capture(&provider, last_route, &resolver, &snp_resolver).await?;
    tracing::info!(
        provider_model = %last_route.provider_model,
        capture = 2,
        of = 2,
        "capture verified"
    );
    verify_tinfoil_release_measurement(&release_measurement, &first_quote)?;
    verify_tinfoil_release_measurement(&release_measurement, &second_quote)?;
    for quote in [&first_quote, &second_quote] {
        require_release_launch_config(quote, &release_config_sha256)?;
    }
    if !tinfoil_profile_matches(&first_quote, &second_quote, &first_spki, &second_spki) {
        return Err("the two verified Tinfoil captures disagree on pinned profile values".into());
    }
    let snp_router_mode = first_quote.attestation_format
        == confidential_inference_attestation::TINFOIL_SEV_SNP_GUEST_V2_FORMAT;

    let now_ms = now_epoch_ms()?;
    let now = format_utc_timestamp_millis(now_ms);
    let version = format!("operator-pin-{now_ms}");
    let mut reference_values = generate_tinfoil_live_reference_values_for_routes(
        models
            .iter()
            .zip(&routes)
            .map(|((_, canonical), route)| TinfoilLiveReferenceValuesInput {
                version: version.clone(),
                issuer: provenance.clone(),
                valid_from: now.clone(),
                revocation_epoch: 0,
                minimum_acceptable_version: version.clone(),
                canonical_model: canonical.clone(),
                route: route.clone(),
                verified_quote: first_quote.clone(),
                live_tls_spki_sha256: first_spki.clone(),
                release_config_sha256: Some(release_config_sha256.clone()),
            })
            .collect(),
    )?;
    // The evidence's own expiry (a VCEK's lifetime, years out) is no
    // statement about how long these facts were last checked.
    bound_validity(&mut reference_values, validity_window(now_ms, valid_days)?);
    let registry = ProviderRegistry {
        schema: ProviderRegistry::SCHEMA.into(),
        version: version.clone(),
        generated_at: now.clone(),
        source_sync_run: SourceSyncRun {
            completed_at: now,
            status: "success".into(),
            source: format!("{provenance}: confidential-inference-trust pin tinfoil"),
        },
        models: models
            .iter()
            .zip(routes)
            .map(|((_, canonical), route)| {
                (
                    canonical.clone(),
                    RegistryModel {
                        canonical_model: canonical.clone(),
                        display_name: canonical.clone(),
                        family: "tinfoil".into(),
                        aliases: vec![canonical.clone()],
                        routes: vec![route],
                    },
                )
            })
            .collect(),
    };
    let matrix =
        tinfoil_compatibility_matrix(snp_router_mode.then_some(ModelBindingSupport::Unsupported))?;
    let mut policy = VerificationPolicy::require_hw_verified_tls();
    if snp_router_mode {
        policy.model_binding_requirement = ModelBindingRequirement::IfProviderSupports;
    }
    matrix.validate_registry_routes(&registry)?;
    finish_pin(
        signer,
        PinParts {
            provider: "tinfoil",
            api_key,
            api_key_env: "TINFOIL_API_KEY",
            registry,
            reference_values,
            matrix,
            policy,
            snp_resolver: Some(snp_resolver),
        },
    )
    .await
}

#[cfg(test)]
mod finish_pin_tests;

#[cfg(test)]
mod pin_policy_tests;

#[cfg(test)]
mod chutes_pin_tests {
    use super::*;

    /// The two freshness modes a pin can record, by name, and nothing else.
    #[test]
    fn freshness_modes_parse_by_name() {
        assert_eq!(
            parse_freshness("per_session").unwrap(),
            FreshnessPolicy::PerSession
        );
        assert_eq!(
            parse_freshness(" per_instance ").unwrap(),
            FreshnessPolicy::PerInstance
        );
        let error = parse_freshness("per_request").unwrap_err();
        assert!(error.contains("per_request"), "{error}");
    }

    /// The pin's route and compatibility profile must agree on freshness:
    /// route loading refuses a mismatch, so a drift here fails every pin.
    #[test]
    fn chutes_route_and_profile_share_bounded_session_freshness() {
        let route = chutes_route("model", "model");
        let matrix = chutes_compatibility_matrix().expect("bundled chutes profile");
        let profile = matrix.providers.get("chutes").expect("chutes profile");
        assert_eq!(route.freshness_class, FreshnessClass::PerSession);
        assert_eq!(profile.freshness_class, route.freshness_class);
    }

    /// The skip is narrow on purpose: an idle model is left out, anything
    /// that looks like a failed verification still aborts the whole pin.
    #[test]
    fn only_a_missing_instance_is_skippable() {
        let unavailable = ProviderError::Unavailable("Chutes has no active instance".into());
        assert_eq!(
            capture_skip_reason(&unavailable),
            Some("no active instance")
        );
        let wrapped: Box<dyn std::error::Error> = Box::new(unavailable);
        assert_eq!(
            capture_skip_reason(wrapped.as_ref()),
            Some("no active instance")
        );

        for aborting in [
            ProviderError::HttpStatus {
                status: 404,
                message: "evidence: not found".into(),
            },
            ProviderError::Http("connection reset".into()),
            ProviderError::Adapter("quote report data is not bound".into()),
            ProviderError::key_rotation("route", "instance changed"),
        ] {
            let wrapped: Box<dyn std::error::Error> = Box::new(aborting);
            assert_eq!(
                capture_skip_reason(wrapped.as_ref()),
                None,
                "a verification or transport failure must abort the pin"
            );
        }
    }

    /// The contract a node relies on: a model whose captures all verified is
    /// pinned on exactly those; a model with no active instance is left out
    /// with the reason — so it gets no route — and reported; anything else
    /// aborts the pin.
    #[test]
    fn a_model_is_pinned_left_out_or_the_pin_aborts() {
        let ChutesCaptures::Verified(measurements) =
            chutes_captures(vec!["tdx:mr_td:a".into(), "tdx:mr_td:b".into()], None).unwrap()
        else {
            panic!("verified captures must pin the model");
        };
        assert_eq!(measurements, ["tdx:mr_td:a", "tdx:mr_td:b"]);

        // One capture verified, then the instance was gone: left out — not
        // pinned on the capture that did succeed.
        let ChutesCaptures::LeftOut { reason, detail } = chutes_captures(
            vec!["tdx:mr_td:a".into()],
            Some(Box::new(ProviderError::Unavailable(
                "Chutes has no active ML-KEM-768 E2EE instance".into(),
            ))),
        )
        .unwrap() else {
            panic!("a missing instance must leave the model out");
        };
        assert_eq!(reason, "no active instance");
        assert!(detail.contains("no active"), "{detail}");

        let error = chutes_captures(
            Vec::new(),
            Some(Box::new(ProviderError::Adapter(
                "quote report data is not bound".into(),
            ))),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("not bound"), "{error}");
    }
}

#[cfg(test)]
mod chutes_observation_tests {
    use super::*;

    const DAY_MS: u64 = 24 * 60 * 60 * 1000;

    fn observation(model: &str, measurement: &str, first: u64, last: u64) -> ChutesObservation {
        ChutesObservation {
            canonical_model: model.into(),
            measurement: measurement.into(),
            first_seen_epoch_ms: first,
            last_seen_epoch_ms: last,
        }
    }

    #[test]
    fn fresh_capture_updates_last_seen_and_adds_new_measurements() {
        let now = 100 * DAY_MS;
        let merged = merge_chutes_observations(
            vec![observation("m", "old", 10 * DAY_MS, 90 * DAY_MS)],
            vec![("m".into(), "old".into()), ("m".into(), "new".into())],
            now,
        );
        assert_eq!(
            merged,
            vec![
                observation("m", "new", now, now),
                observation("m", "old", 10 * DAY_MS, now),
            ]
        );
    }

    #[test]
    fn measurements_unseen_for_the_retention_window_are_retired() {
        let now = 100 * DAY_MS;
        let last_kept = now - CHUTES_OBSERVATION_RETENTION_MS;
        let merged = merge_chutes_observations(
            vec![
                observation("m", "kept", 0, last_kept),
                observation("m", "retired", 0, last_kept - 1),
                // A clock that moved backwards never retires an observation.
                observation("m", "future", 0, now + DAY_MS),
            ],
            [],
            now,
        );
        assert_eq!(
            merged
                .into_iter()
                .map(|observation| observation.measurement)
                .collect::<Vec<_>>(),
            vec!["future".to_string(), "kept".to_string()]
        );
    }

    #[test]
    fn a_retired_measurement_seen_again_starts_a_new_observation() {
        let now = 100 * DAY_MS;
        let merged = merge_chutes_observations(
            vec![observation(
                "m",
                "returned",
                0,
                now - CHUTES_OBSERVATION_RETENTION_MS - 1,
            )],
            vec![("m".into(), "returned".into())],
            now,
        );
        assert_eq!(merged, vec![observation("m", "returned", now, now)]);
    }
}

#[cfg(test)]
mod tinfoil_pin_tests {
    use super::*;
    use confidential_inference_attestation::{CpuTeeKind, EvidenceHardware, VerifiedTinfoilQuote};
    use confidential_inference_openai::ChatMessage;

    #[test]
    fn pinned_tinfoil_streaming_profile_preserves_stream_options() {
        let route = tinfoil_route("canonical", "provider-model");
        let profile = tinfoil_compatibility_matrix(None)
            .unwrap()
            .providers
            .remove("tinfoil")
            .unwrap();
        profile.validate_route(&route).unwrap();
        assert!(
            route
                .to_attested_route("canonical", "canonical")
                .streaming_allowed
        );
        assert!(!profile
            .known_unsupported_modes
            .iter()
            .any(|mode| mode == "streaming"));
        let mut request = confidential_inference_openai::ChatCompletionRequest::new(
            "canonical",
            vec![ChatMessage::user("hi")],
        );
        request.stream = Some(true);
        request.extra.insert(
            "stream_options".into(),
            serde_json::json!({"include_usage": true}),
        );
        let adapted = profile.adapt_chat_request(&route, &request).unwrap();
        assert_eq!(adapted.body()["stream_options"]["include_usage"], true);
        assert_eq!(adapted.body()["model"], "provider-model");
    }

    fn verified(measurement: &str) -> VerifiedTinfoilQuote {
        let mut quote = VerifiedTinfoilQuote::from_verified_quote(
            confidential_inference_attestation::TinfoilAttestationFormat::TdxGuestV2,
            EvidenceHardware {
                cpu: CpuTeeKind::Tdx,
                gpu: None,
            },
            measurement,
            "00",
            "2026-01-01T00:00:00Z",
            "2027-01-01T00:00:00Z",
            1,
        );
        quote.attested_model = Some("model".into());
        quote.workload_image_digest = Some("sha256:image".into());
        quote
    }
    #[test]
    fn snp_tcb_uses_kds_spl_byte_order() {
        let reported_tcb = u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
        let tcb = [
            reported_tcb as u8,
            (reported_tcb >> 8) as u8,
            (reported_tcb >> 48) as u8,
            (reported_tcb >> 56) as u8,
        ];
        assert_eq!(tcb, [1, 2, 7, 8]);
    }

    #[test]
    fn github_response_limit_applies_across_chunks() {
        let mut body = Vec::new();
        append_response_chunk(&mut body, b"123", 5).unwrap();
        append_response_chunk(&mut body, b"45", 5).unwrap();
        assert!(append_response_chunk(&mut body, b"6", 5).is_err());
        assert_eq!(body, b"12345");
    }

    #[test]
    fn tinfoil_profile_requires_two_captures_to_agree() {
        let first = verified("tdx:mr_td:one");
        assert!(tinfoil_profile_matches(&first, &first, "abcd", "ABCD"));
        assert!(!tinfoil_profile_matches(
            &first,
            &verified("tdx:mr_td:two"),
            "abcd",
            "abcd"
        ));
        assert!(!tinfoil_profile_matches(&first, &first, "abcd", "efgh"));
        let mut smt_off = first.clone();
        smt_off.snp_platform_info = Some(0x26);
        let mut smt_on = first.clone();
        smt_on.snp_platform_info = Some(0x27);
        // SMT is a host option, not a protection: the fleet may differ on it.
        assert!(tinfoil_profile_matches(&smt_off, &smt_on, "abcd", "abcd"));
        let mut no_tsme = first.clone();
        no_tsme.snp_platform_info = Some(0x24);
        assert!(!tinfoil_profile_matches(&smt_off, &no_tsme, "abcd", "abcd"));
        assert!(!tinfoil_profile_matches(&first, &smt_off, "abcd", "abcd"));
    }

    #[test]
    fn tinfoil_compatibility_profile_is_executable_for_live_provider() {
        let matrix = tinfoil_compatibility_matrix(None).unwrap();
        let profile = matrix.provider("tinfoil").unwrap();
        assert!(profile.route_execution_status.allows_chat_execution());
        assert_eq!(profile.api_base_url, TINFOIL_API_BASE_URL);
    }

    #[test]
    fn signing_seed_rejects_truncated_and_oversized_files() {
        let dir = std::env::temp_dir().join(format!(
            "trust-cli-seed-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        keygen(&dir).unwrap();
        assert!(load_signing_key(&dir).is_ok());
        let seed = Zeroizing::new(fs::read(dir.join(PRIVATE_KEY_FILE)).unwrap());
        for length in [31, 33, 64] {
            let mut malformed = Zeroizing::new(seed.to_vec());
            malformed.resize(length, 0);
            fs::write(dir.join(PRIVATE_KEY_FILE), &*malformed).unwrap();
            assert!(load_signing_key(&dir).is_err());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn write_json_replaces_existing_artifact_atomically() {
        let dir = std::env::temp_dir().join(format!("trust-cli-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("artifact.json");
        write_json(&path, &serde_json::json!({"v": 1})).unwrap();
        write_json(&path, &serde_json::json!({"v": 2})).unwrap();

        let written: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(written["v"], 2);
        assert!(!dir.join("artifact.json.tmp").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod capture_retry_tests {
    use super::retry_with_backoff;

    #[tokio::test]
    async fn retries_then_succeeds() {
        let calls = std::cell::Cell::new(0);
        let result: Result<u32, String> = retry_with_backoff("t", &[1, 1], || {
            let n = calls.get() + 1;
            calls.set(n);
            async move {
                if n < 3 {
                    Err(format!("attempt {n} failed"))
                } else {
                    Ok(7)
                }
            }
        })
        .await;
        assert_eq!(result, Ok(7));
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn gives_up_after_the_last_delay() {
        let calls = std::cell::Cell::new(0);
        let result: Result<u32, String> = retry_with_backoff("t", &[1, 1], || {
            calls.set(calls.get() + 1);
            async { Err("dead".to_string()) }
        })
        .await;
        assert_eq!(result, Err("dead".to_string()));
        assert_eq!(calls.get(), 3, "initial attempt + two retries");
    }
}
