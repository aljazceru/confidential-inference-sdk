use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use confidential_inference_attestation::{
    format_utc_timestamp_millis, parse_dstack_workload_images, redpill_aci_quote_bytes,
    sha256_digest, verify_redpill_aci_capture, AliasConfidence, BoundDataRequirement,
    ChannelBindingKind, CpuTeeKind, CpuTeeRequirement, FreshnessClass, GpuTeeKind,
    GpuTeeRequirement, ProviderReference, RedpillAciLiveEvidence, ReferenceValuesPayload,
    ResponseIntegrityRequirement, RouteReference, TrustTier, VerificationPolicy,
    VerifiedRedpillAciCapture,
};
use confidential_inference_providers::{
    CredentialKind, DcapTdxCollateralResolver, EncryptionRequirement, EvidenceRequest,
    ModelBindingSupport, NvidiaNrasRemoteClient, ProviderAdapter, ProviderCompatibilityMatrix,
    ProviderError, ProviderRegistry, RedpillHttpProvider, RegistryModel, RouteDefinition,
    RouteExecutionStatus, RouteLifecycle, SourceSyncRun, StreamingSupport,
};
use serde::Serialize;

use crate::{
    finish_pin, now_epoch_ms, random_nonce_hex, validity_window, ArtifactSigner, PinParts,
    PinnedProvider, ISSUER,
};

const API_BASE: &str = "https://tee.redpill.ai/v1";
const EVIDENCE_ENDPOINT: &str = "https://tee.redpill.ai/v1/aci/attestation";
const POLICY_DIGEST: &str = "sha256:operator-pin-capture";

fn route(canonical: &str, model: &str) -> RouteDefinition {
    RouteDefinition {
        route_id: format!("redpill:{canonical}:live"),
        route_status: RouteLifecycle::Active,
        provider: "redpill".into(),
        provider_model: model.into(),
        evidence_family: "redpill_aci_verified_tls".into(),
        api_base_url: API_BASE.into(),
        evidence_endpoint: EVIDENCE_ENDPOINT.into(),
        adapter_version: "redpill-aci-live-v1".into(),
        freshness_class: FreshnessClass::PerRequest,
        channel_binding_kind: ChannelBindingKind::TeeTerminatedTls,
        trust_tier: TrustTier::HwVerifiedTls,
        request_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_integrity_requirement: ResponseIntegrityRequirement::ChannelBound,
        accepted_gpu_tees: vec![GpuTeeKind::NvidiaCc],
        request_encryption: EncryptionRequirement::NotRequired,
        response_decryption: EncryptionRequirement::NotRequired,
        // Plain SSE over the attested, SPKI-pinned TLS channel; the stream
        // succeeds only after the signed receipt over the exact streamed bytes
        // verifies (the after-delivery audit RedPill's own verifier prescribes).
        streaming: StreamingSupport::Supported,
        alias_confidence: AliasConfidence::ProviderDeclared,
    }
}

fn compatibility_matrix() -> Result<ProviderCompatibilityMatrix, Box<dyn Error>> {
    let mut matrix = ProviderCompatibilityMatrix::bundled()?;
    let mut profile = matrix
        .providers
        .remove("redpill-fixture")
        .ok_or("bundled compatibility matrix has no RedPill profile")?;
    matrix.providers.clear();
    profile.provider = "redpill".into();
    profile.api_base_url = API_BASE.into();
    profile.route_execution_status = RouteExecutionStatus::Executable;
    profile.request_encryption = EncryptionRequirement::NotRequired;
    profile.response_decryption = EncryptionRequirement::NotRequired;
    profile.adapter_managed_encryption = false;
    profile.sdk_app_e2ee = None;
    profile.attestation_endpoint_shape = "redpill_aci_verified_tls".into();
    profile.required_credentials = vec![CredentialKind::BearerToken];
    profile.freshness_class = FreshnessClass::PerRequest;
    profile.expected_trust_tier = TrustTier::HwVerifiedTls;
    profile.model_binding_support = ModelBindingSupport::Unsupported;
    profile.streaming = StreamingSupport::Supported;
    profile.known_unsupported_modes.clear();
    matrix.providers.insert("redpill".into(), profile);
    matrix.validate()?;
    Ok(matrix)
}

async fn verified_measurement(
    provider: &RedpillHttpProvider,
    route: &RouteDefinition,
    resolver: &DcapTdxCollateralResolver,
    nras: &NvidiaNrasRemoteClient,
) -> Result<String, Box<dyn Error>> {
    let nonce = random_nonce_hex()?;
    let raw = provider
        .fetch_evidence(
            route,
            &EvidenceRequest {
                requested_model: route.provider_model.clone(),
                policy_digest: POLICY_DIGEST.into(),
                nonce: Some(nonce.clone()),
                accept_kept_evidence: false,
            },
        )
        .await?;
    let capture: RedpillAciLiveEvidence = serde_json::from_slice(&raw)?;
    if capture.schema != RedpillAciLiveEvidence::SCHEMA
        || capture.provider != route.provider
        || capture.route_id != route.route_id
        || capture.evidence_family != route.evidence_family
        || capture.requested_model != route.provider_model
        || capture.policy_digest != POLICY_DIGEST
        || capture.request_nonce != nonce
        || capture.evidence_endpoint != route.evidence_endpoint
    {
        return Err(
            "captured RedPill evidence does not match the requested route and nonce".into(),
        );
    }
    let (gateway_quote, model_quote) = refused(redpill_aci_quote_bytes(&capture))?;
    let gateway_verifier = resolver.verifier_for_quote(&gateway_quote).await?;
    let model_verifier = resolver.verifier_for_quote(&model_quote).await?;
    let gpu_verifier = nras.fetch_jwt_verifier().await?;
    let verified = refused(verify_redpill_aci_capture(
        &capture,
        &gateway_verifier,
        &model_verifier,
        &gpu_verifier,
        &route.api_base_url,
        &route.provider_model,
        now_epoch_ms()?,
    ))?;
    refused(enforce_capture_compose_policy(&capture, &verified))?;
    Ok(verified.tee_measurement)
}

/// A capture that was obtained and does not verify, or fails pin policy:
/// the model's own evidence is at fault, so the model — not the pin — is
/// refused. Distinct from a capture that could not be made at all.
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn refused<T, E: std::fmt::Display>(result: Result<T, E>) -> Result<T, Box<dyn Error>> {
    result.map_err(|error| Box::new(Refused(error.to_string())) as Box<dyn Error>)
}

/// dstack reserves this prefix for its own components' configuration. An
/// app compose passes launch-time environment values — which no measurement
/// covers — into its workload through `allowed_envs`, so none of those names
/// belongs there.
const RESERVED_ENV_PREFIX: &str = "DSTACK_";

/// The variable an `allowed_envs` entry names. Since dstack 0.6.7 an entry
/// may be `NAME: spec`, so the entry itself is not always the name.
fn allowed_env_name(entry: &str) -> &str {
    entry.split_once(':').map_or(entry, |(name, _)| name).trim()
}

/// The scripts one compose field holds: a string, or — for `init_script`
/// since dstack 0.6.0 — an array of up to five.
fn compose_scripts<'a>(
    parsed: &'a serde_json::Value,
    field: &str,
    may_be_array: bool,
) -> Result<Vec<&'a str>, Box<dyn Error>> {
    match parsed.get(field) {
        None => Ok(Vec::new()),
        Some(serde_json::Value::String(script)) => Ok(vec![script.as_str()]),
        Some(serde_json::Value::Array(scripts)) if may_be_array => scripts
            .iter()
            .map(|script| {
                script
                    .as_str()
                    .ok_or_else(|| format!("RedPill {field} entries must be strings").into())
            })
            .collect(),
        Some(_) => Err(format!(
            "RedPill {field} must be a {}",
            if may_be_array {
                "string or an array of strings"
            } else {
                "string"
            }
        )
        .into()),
    }
}

fn as_compose_value(value: &serde_json::Value) -> Result<serde_json::Value, Box<dyn Error>> {
    Ok(match value {
        serde_json::Value::String(raw) => serde_json::from_str(raw)?,
        other => other.clone(),
    })
}

fn capture_app_compose(
    value: &serde_json::Value,
    side: &str,
) -> Result<(String, serde_json::Value), Box<dyn Error>> {
    let raw = value
        .as_str()
        .ok_or_else(|| format!("RedPill {side} app_compose must be a JSON string"))?
        .to_owned();
    let parsed: serde_json::Value = serde_json::from_str(&raw)?;
    if !parsed.is_object() {
        return Err(format!("RedPill {side} app_compose must be a JSON object").into());
    }
    Ok((raw, parsed))
}

fn session_evidence_value(
    capture: &RedpillAciLiveEvidence,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let data = capture
        .session
        .pointer("/evidence/data")
        .and_then(serde_json::Value::as_str)
        .ok_or("RedPill session evidence is missing")?;
    let (_, encoded) = data
        .split_once(',')
        .ok_or("RedPill session evidence data URI is malformed")?;
    Ok(serde_json::from_slice(&STANDARD.decode(encoded)?)?)
}

fn enforce_capture_compose_policy(
    capture: &RedpillAciLiveEvidence,
    verified: &VerifiedRedpillAciCapture,
) -> Result<(), Box<dyn Error>> {
    let gateway = capture
        .gateway_report
        .pointer("/attestation/evidence/app_compose")
        .ok_or("RedPill gateway app_compose is missing")?;
    enforce_compose_policy("gateway", gateway, &verified.gateway_compose_hash)?;
    let model = session_evidence_value(capture)?;
    let tcb_info = model
        .pointer("/info/tcb_info")
        .ok_or("RedPill model tcb_info is missing")?;
    let tcb_info = as_compose_value(tcb_info)?;
    let app_compose = tcb_info
        .get("app_compose")
        .ok_or("RedPill model app_compose is missing")?;
    enforce_compose_policy("model", app_compose, &verified.model_compose_hash)
}

fn enforce_compose_policy(
    side: &str,
    app_compose: &serde_json::Value,
    expected_compose_hash: &str,
) -> Result<(), Box<dyn Error>> {
    let (raw, parsed) = capture_app_compose(app_compose, side)?;
    let computed = sha256_digest(raw.as_bytes());
    let computed = computed.trim_start_matches("sha256:");
    if computed != expected_compose_hash {
        return Err(format!(
            "RedPill {side} app_compose does not match the replay-authenticated compose hash {expected_compose_hash} (computed {computed})"
        )
        .into());
    }
    let mut offenders = Vec::new();
    if let Some(envs) = parsed.get("allowed_envs") {
        let envs = envs
            .as_array()
            .ok_or("RedPill allowed_envs must be an array")?;
        for value in envs {
            let name = value
                .as_str()
                .ok_or("RedPill allowed_envs entries must be strings")?;
            if allowed_env_name(name).starts_with(RESERVED_ENV_PREFIX) {
                offenders.push(format!("allowed_envs permits {name}"));
            }
        }
    }
    // A pinned compose hash fixes the running code only if every service
    // image is itself fixed. The message names services, never values.
    match parse_dstack_workload_images(&raw) {
        Ok(_) if parsed.get("docker_compose_file").is_none() => {
            offenders.push("docker_compose_file is missing".into());
        }
        Ok(images) if images.is_empty() => {
            offenders.push("docker_compose_file declares no services".into());
        }
        Ok(_) => {}
        Err(error) => offenders.push(format!("docker_compose_file: {error}")),
    }
    // Both scripts are measured compose content, and both run as root with
    // access to inputs no measurement covers: launch-time environment values
    // and the KMS user-config files. `init_script` runs before dockerd,
    // `pre_launch_script` after it, so each is held to the same rule.
    for (field, may_be_array) in [("init_script", true), ("pre_launch_script", false)] {
        for script in compose_scripts(&parsed, field, may_be_array)? {
            let script_lc = script.to_ascii_lowercase();
            let touches_authorized_keys =
                script_lc.contains("authorized_keys") || script_lc.contains(".ssh/");
            if !touches_authorized_keys {
                continue;
            }
            let mut reads = Vec::new();
            if script.contains(RESERVED_ENV_PREFIX) {
                reads.push(format!("{RESERVED_ENV_PREFIX}* environment variables"));
            }
            if script_lc.contains("ssh_authorized_keys") {
                reads.push("ssh_authorized_keys".into());
            }
            if script_lc.contains("/dstack/user_config") {
                reads.push("/dstack/user_config".into());
            }
            if reads.is_empty() {
                reads.push("environment variables".into());
            }
            offenders.push(format!(
                "{field} provisions authorized_keys from {}",
                reads.join(", ")
            ));
        }
    }
    if !offenders.is_empty() {
        return Err(format!(
            "RedPill {side} app_compose fails pin policy; offending fields: {}",
            offenders.join("; ")
        )
        .into());
    }
    Ok(())
}

/// Two independent captures that must agree: a pin never rests on one
/// observation.
async fn agreed_measurement(
    provider: &RedpillHttpProvider,
    route: &RouteDefinition,
    resolver: &DcapTdxCollateralResolver,
    nras: &NvidiaNrasRemoteClient,
) -> Result<String, Box<dyn Error>> {
    let first = verified_measurement(provider, route, resolver, nras).await?;
    let second = verified_measurement(provider, route, resolver, nras).await?;
    if first != second {
        return Err(Box::new(Refused(format!(
            "verified RedPill captures disagree for {}",
            route.provider_model
        ))));
    }
    Ok(first)
}

/// A model the pin left out because its own evidence could not be verified,
/// so it gets no route and can never be dispatched until a later pin does.
/// `reason` is what was wrong: the gateway's account of what it lists, or
/// the check the attesting session failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SkippedModel {
    pub provider_model: String,
    pub reason: String,
}

/// Why a model is left out of a RedPill pin instead of aborting it: only
/// when the model's own evidence is at fault — the gateway lists no session
/// attesting it, or the session it lists does not verify. A capture that
/// could not be made (transport, HTTP status, attestation collateral) is not
/// the model's and still aborts the pin, which keeps the previous bundle
/// serving. A refused model is never given a route, so nothing unverified
/// becomes dispatchable; it is reported, not hidden.
fn left_out_reason(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    match error.downcast_ref::<ProviderError>() {
        Some(ProviderError::Unavailable(reason)) => Some(reason.clone()),
        _ => error
            .downcast_ref::<Refused>()
            .map(|refused| refused.0.clone()),
    }
}

/// Pin RedPill over `models` and return the pinned provider together with
/// the models left out (see [`SkippedModel`]), valid for `valid_days`.
pub async fn pin(
    models: &[(String, String)],
    api_key: String,
    valid_days: u64,
    signer: &ArtifactSigner,
) -> Result<(PinnedProvider, Vec<SkippedModel>), Box<dyn Error>> {
    if models.is_empty() {
        return Err("at least one RedPill model is required".into());
    }
    let mut canonical_names = BTreeSet::new();
    for (provider_model, canonical) in models {
        if canonical.trim().is_empty()
            || provider_model.trim().is_empty()
            || !canonical_names.insert(canonical)
        {
            return Err("model names must be nonempty and canonical names must be unique".into());
        }
    }
    let routes: Vec<_> = models
        .iter()
        .map(|(model, canonical)| route(canonical, model))
        .collect();
    let provider = RedpillHttpProvider::new("redpill", routes.clone(), api_key.clone())?;
    let resolver = DcapTdxCollateralResolver::with_phala_pccs()?;
    let nras = NvidiaNrasRemoteClient::with_default_http()?;
    // A model whose own evidence cannot be verified is left out of this pin
    // entirely (no route, no reference entry, so it can never be dispatched)
    // with the reason, rather than voiding every other model's verified
    // captures — live-proven 2026-12-09: of 36 catalog models, 25 had no
    // session attesting them and the first of them aborted the pin. Each
    // RedPill model runs in its own attested CVM, so one deployment's bad
    // evidence says nothing about the others; the gateway's evidence is
    // shared, and a gateway failure refuses every model alike. Only a capture
    // that could not be made aborts the pin.
    let mut kept = Vec::new();
    let mut skipped = Vec::new();
    for (model, route) in models.iter().zip(routes) {
        let mut outcome = agreed_measurement(&provider, &route, &resolver, &nras).await;
        // One fresh attempt covers a session that expired or was superseded
        // between listing and verification; a refusal that repeats is the
        // model's own.
        if matches!(
            outcome.as_ref(),
            Err(error) if error.downcast_ref::<Refused>().is_some()
        ) {
            outcome = agreed_measurement(&provider, &route, &resolver, &nras).await;
        }
        match outcome {
            Ok(measurement) => {
                tracing::info!(
                    provider_model = %route.provider_model,
                    captures = 2,
                    "RedPill captures verified"
                );
                kept.push((model, route, measurement));
            }
            Err(error) => match left_out_reason(error.as_ref()) {
                Some(reason) => {
                    tracing::warn!(
                        provider_model = %route.provider_model,
                        %reason,
                        "redpill model could not be verified; left out of this pin"
                    );
                    skipped.push(SkippedModel {
                        provider_model: route.provider_model.clone(),
                        reason,
                    });
                }
                None => return Err(error),
            },
        }
    }
    if kept.is_empty() {
        return Err(format!(
            "RedPill pin verified none of {} models: {}",
            skipped.len(),
            skipped
                .iter()
                .map(|s| format!("{} — {}", s.provider_model, s.reason))
                .collect::<Vec<_>>()
                .join("; ")
        )
        .into());
    }

    let now_ms = now_epoch_ms()?;
    let now = format_utc_timestamp_millis(now_ms);
    let expires_ms = validity_window(now_ms, valid_days)?;
    let expires = format_utc_timestamp_millis(expires_ms);
    let version = format!("operator-pin-{now_ms}");
    let mut measurements = BTreeSet::new();
    let mut registry_models = BTreeMap::new();
    let mut references = BTreeMap::new();
    for ((_, canonical), route, measurement) in &kept {
        measurements.insert(measurement.clone());
        references.insert(
            route.route_id.clone(),
            RouteReference {
                accepted_snp_platform_info: None,
                accepted_tinfoil_config_sha256: None,
                canonical_model: canonical.clone(),
                provider_model: route.provider_model.clone(),
                evidence_family: route.evidence_family.clone(),
                channel_binding_kind: route.channel_binding_kind.clone(),
                trust_tier: route.trust_tier.clone(),
                accepted_cpu_tees: vec![CpuTeeKind::Tdx],
                e2ee_public_key_digest: "sha256:not-applicable".into(),
                response_signing_key_digest: None,
                tls_spki_sha256: None,
                workload_images: Vec::new(),
                workload_image_digest: "sha256:not-applicable".into(),
                model_artifacts: Vec::new(),
                valid_until: expires.clone(),
                valid_until_epoch_ms: expires_ms,
            },
        );
        registry_models.insert(
            canonical.clone(),
            RegistryModel {
                canonical_model: canonical.clone(),
                display_name: canonical.clone(),
                family: "redpill".into(),
                aliases: vec![canonical.clone()],
                routes: vec![route.clone()],
            },
        );
    }
    let registry = ProviderRegistry {
        schema: ProviderRegistry::SCHEMA.into(),
        version: version.clone(),
        generated_at: now.clone(),
        source_sync_run: SourceSyncRun {
            completed_at: now.clone(),
            status: "success".into(),
            source: format!("{ISSUER}: confidential-inference-trust pin redpill"),
        },
        models: registry_models,
    };
    let reference_values = ReferenceValuesPayload {
        schema: ReferenceValuesPayload::SCHEMA.into(),
        version: version.clone(),
        issuer: ISSUER.into(),
        valid_from: now,
        valid_until: expires,
        valid_until_epoch_ms: expires_ms,
        revocation_epoch: 0,
        minimum_acceptable_version: version,
        providers: BTreeMap::from([(
            "redpill".into(),
            ProviderReference {
                accepted_measurements: measurements.into_iter().collect(),
                routes: references,
            },
        )]),
    };
    let matrix = compatibility_matrix()?;
    matrix.validate_registry_routes(&registry)?;
    let mut policy = VerificationPolicy::require_hw_verified_tls();
    policy.hardware.cpu = CpuTeeRequirement::one_of(vec![CpuTeeKind::Tdx]);
    policy.hardware.gpu = GpuTeeRequirement::one_of(vec![GpuTeeKind::NvidiaCc]);
    let pinned = finish_pin(
        signer,
        PinParts {
            provider: "redpill",
            api_key,
            api_key_env: "REDPILL_API_KEY",
            registry,
            reference_values,
            matrix,
            policy,
            snp_resolver: None,
        },
    )
    .await?;
    for ((_, canonical), _, _) in &kept {
        pinned.client.verify_route("redpill", canonical).await?;
    }
    Ok((pinned, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_matches_live_route() {
        let route = route("canonical", "provider/model");
        let matrix = compatibility_matrix().unwrap();
        let profile = matrix.provider("redpill").unwrap();
        profile.validate_route(&route).unwrap();
        assert!(profile.route_execution_status.allows_chat_execution());
        assert_eq!(
            profile.model_binding_support,
            ModelBindingSupport::Unsupported
        );
        assert_eq!(route.evidence_family, "redpill_aci_verified_tls");
    }

    /// The split is by whose evidence is at fault. No attesting session and
    /// a session that does not verify leave the model out with the reason; a
    /// capture that could not be made aborts the whole pin.
    #[test]
    fn only_the_models_own_evidence_leaves_it_out() {
        let unavailable =
            ProviderError::Unavailable("RedPill has no session attesting model m".into());
        assert_eq!(
            left_out_reason(&unavailable).as_deref(),
            Some("RedPill has no session attesting model m")
        );
        let wrapped: Box<dyn std::error::Error> = Box::new(unavailable);
        assert!(left_out_reason(wrapped.as_ref()).is_some());
        let failed: Box<dyn std::error::Error> =
            refused::<(), _>(Err::<(), _>("RedPill model app_compose fails pin policy"))
                .unwrap_err();
        assert_eq!(
            left_out_reason(failed.as_ref()).as_deref(),
            Some("RedPill model app_compose fails pin policy")
        );
        // Only a check that ran refuses a model; a plain error does not.
        let plain: Box<dyn std::error::Error> = "missing mr-kms".into();
        assert_eq!(left_out_reason(plain.as_ref()), None);

        for aborting in [
            ProviderError::HttpStatus {
                status: 404,
                message: "sessions: not found".into(),
            },
            ProviderError::Http("connection reset".into()),
            ProviderError::Adapter("quote report data is not bound".into()),
            ProviderError::key_rotation("route", "session superseded"),
        ] {
            let wrapped: Box<dyn std::error::Error> = Box::new(aborting);
            assert_eq!(left_out_reason(wrapped.as_ref()), None);
        }
    }

    fn compose_hash(raw: &str) -> String {
        sha256_digest(raw.as_bytes())
            .trim_start_matches("sha256:")
            .to_string()
    }

    fn compose(raw: &str) -> serde_json::Value {
        serde_json::Value::String(raw.into())
    }

    #[test]
    fn compose_policy_accepts_clean_compose() {
        let raw = app_compose(PINNED_SERVICE);
        enforce_compose_policy("model", &compose(&raw), &compose_hash(&raw)).unwrap();
    }

    const PINNED_SERVICE: &str = concat!(
        "services:\n  worker:\n    image: example/worker@sha256:",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    );

    fn app_compose(docker_compose_file: &str) -> String {
        serde_json::json!({
            "allowed_envs": ["MODEL_TOKEN"],
            "pre_launch_script": "#!/bin/sh\ntrue\n",
            "docker_compose_file": docker_compose_file,
        })
        .to_string()
    }

    #[test]
    fn compose_policy_rejects_images_the_compose_hash_does_not_fix() {
        for (docker_compose_file, needle) in [
            (
                "services:\n  worker:\n    image: example/worker:latest\n".to_owned(),
                "not pinned",
            ),
            ("services: {}\n".to_owned(), "declares no services"),
            (
                format!("include: [other.yml]\n{PINNED_SERVICE}"),
                "uses include",
            ),
            (
                format!("{PINNED_SERVICE}    extends: base\n"),
                "uses extends",
            ),
        ] {
            let raw = app_compose(&docker_compose_file);
            let error = enforce_compose_policy("model", &compose(&raw), &compose_hash(&raw))
                .unwrap_err()
                .to_string();
            assert!(error.contains("docker_compose_file"), "{error}");
            assert!(error.contains(needle), "{error}");
        }
        let raw = r#"{"allowed_envs":[]}"#;
        let error = enforce_compose_policy("model", &compose(raw), &compose_hash(raw))
            .unwrap_err()
            .to_string();
        assert!(error.contains("docker_compose_file is missing"), "{error}");
    }

    #[test]
    fn compose_policy_rejects_malformed_security_fields() {
        for raw in [
            r#"{"allowed_envs":"DSTACK_ROOT_PUBLIC_KEY"}"#,
            r#"{"allowed_envs":[null]}"#,
            r#"{"pre_launch_script":{}}"#,
        ] {
            assert!(enforce_compose_policy("gateway", &compose(raw), &compose_hash(raw)).is_err());
        }
    }

    #[test]
    fn compose_policy_rejects_hash_mismatch() {
        let raw = r#"{"allowed_envs":[],"docker_compose_file":"services: {}"}"#;
        let error = enforce_compose_policy("gateway", &compose(raw), &"0".repeat(64))
            .unwrap_err()
            .to_string();
        assert!(error.contains("gateway app_compose"));
        assert!(error.contains("replay-authenticated compose hash"));
    }

    #[test]
    fn compose_policy_rejects_reserved_allowed_envs() {
        // A `NAME: spec` entry (dstack 0.6.7) names its variable before the colon.
        for name in ["DSTACK_ROOT_PUBLIC_KEY", "DSTACK_VMM_TOKEN: str"] {
            let raw =
                format!(r#"{{"allowed_envs":["{name}","MODEL_TOKEN"],"docker_compose_file":"x"}}"#);
            let error = enforce_compose_policy("model", &compose(&raw), &compose_hash(&raw))
                .unwrap_err()
                .to_string();
            assert!(error.contains("offending fields"), "{error}");
            assert!(error.contains("allowed_envs"), "{error}");
            assert!(error.contains(name), "{error}");
        }
    }

    #[test]
    fn compose_policy_accepts_constrained_app_envs() {
        let mut value =
            serde_json::from_str::<serde_json::Value>(&app_compose(PINNED_SERVICE)).unwrap();
        value["allowed_envs"] = serde_json::json!(["PORT: int(1..=65535)", "MY_DSTACK_FLAG"]);
        let raw = value.to_string();
        enforce_compose_policy("model", &compose(&raw), &compose_hash(&raw)).unwrap();
    }

    /// `init_script` runs as root before dockerd, with the same reach as
    /// `pre_launch_script` into inputs the measurement does not cover.
    #[test]
    fn compose_policy_holds_init_script_to_the_pre_launch_rule() {
        for init_script in [
            // One string.
            serde_json::json!(
                "#!/bin/bash\necho \"$DSTACK_VMM_TOKEN\" >> /home/root/.ssh/authorized_keys\ntrue\n"
            ),
            // An array; the offending script need not be the first.
            serde_json::json!([
                "#!/bin/sh\ntrue\n",
                "cp /dstack/user_config/id_rsa.pub /root/.ssh/authorized_keys"
            ]),
        ] {
            let mut value =
                serde_json::from_str::<serde_json::Value>(&app_compose(PINNED_SERVICE)).unwrap();
            value["init_script"] = init_script;
            let raw = value.to_string();
            let error = enforce_compose_policy("gateway", &compose(&raw), &compose_hash(&raw))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("init_script provisions authorized_keys"),
                "{error}"
            );
            assert!(
                error.contains(".ssh/") || error.contains("authorized_keys"),
                "{error}"
            );
            assert!(!error.contains("pre_launch_script"), "{error}");
        }
        // An array that touches nothing is fine, as is a string.
        for init_script in [
            serde_json::json!(["#!/bin/sh\ntrue\n", "#!/bin/sh\ntrue\n"]),
            serde_json::json!("#!/bin/sh\ntrue\n"),
        ] {
            let mut value =
                serde_json::from_str::<serde_json::Value>(&app_compose(PINNED_SERVICE)).unwrap();
            value["init_script"] = init_script;
            let raw = value.to_string();
            enforce_compose_policy("model", &compose(&raw), &compose_hash(&raw)).unwrap();
        }
    }

    #[test]
    fn compose_policy_rejects_malformed_init_script() {
        for init_script in [
            serde_json::json!({}),
            serde_json::json!(5),
            serde_json::json!(["true", null]),
        ] {
            let mut value =
                serde_json::from_str::<serde_json::Value>(&app_compose(PINNED_SERVICE)).unwrap();
            value["init_script"] = init_script;
            let raw = value.to_string();
            let error = enforce_compose_policy("model", &compose(&raw), &compose_hash(&raw))
                .unwrap_err()
                .to_string();
            assert!(error.contains("init_script"), "{error}");
        }
        // An empty array is no scripts, not a malformed one.
        let mut value =
            serde_json::from_str::<serde_json::Value>(&app_compose(PINNED_SERVICE)).unwrap();
        value["init_script"] = serde_json::json!([]);
        let raw = value.to_string();
        enforce_compose_policy("model", &compose(&raw), &compose_hash(&raw)).unwrap();
        // `pre_launch_script` is a string only; an array is not accepted for it.
        let raw = r#"{"allowed_envs":[],"pre_launch_script":["true"],"docker_compose_file":"services: {}"}"#;
        assert!(
            enforce_compose_policy("model", &compose(raw), &compose_hash(raw))
                .unwrap_err()
                .to_string()
                .contains("pre_launch_script must be a string")
        );
    }

    #[test]
    fn compose_policy_rejects_ssh_provisioning_from_env_and_user_config() {
        let raw = concat!(
            r##"{"allowed_envs":[],"pre_launch_script":"#!/bin/bash\n"##,
            r#"echo \"$DSTACK_ROOT_PUBLIC_KEY\" >> /home/root/.ssh/authorized_keys\n"#,
            r#"echo \"$DSTACK_AUTHORIZED_KEYS\" >> /home/root/.ssh/authorized_keys\n"#,
            r#"jq -r .ssh_authorized_keys /dstack/user_config >> /home/root/.ssh/authorized_keys\n"}"#
        );
        let error = enforce_compose_policy("gateway", &compose(raw), &compose_hash(raw))
            .unwrap_err()
            .to_string();
        assert!(error.contains("pre_launch_script"), "{error}");
        assert!(error.contains("DSTACK_* environment variables"), "{error}");
        assert!(error.contains("/dstack/user_config"), "{error}");
    }

    #[test]
    fn allowed_env_name_precedes_the_value_spec() {
        assert_eq!(allowed_env_name("MODEL_TOKEN"), "MODEL_TOKEN");
        assert_eq!(allowed_env_name("PORT: int(1..=65535)"), "PORT");
        assert_eq!(allowed_env_name("DSTACK_VMM_TOKEN:str"), "DSTACK_VMM_TOKEN");
    }

    #[test]
    fn compose_policy_reports_fields_not_secret_values() {
        let raw = concat!(
            r##"{"allowed_envs":[],"pre_launch_script":"#!/bin/bash\n"##,
            r#"export KEY=supersecretvalue\n"#,
            r#"echo \"$KEY\" >> /home/root/.ssh/authorized_keys\n"}"#
        );
        let error = enforce_compose_policy("model", &compose(raw), &compose_hash(raw))
            .unwrap_err()
            .to_string();
        assert!(error.contains("pre_launch_script"), "{error}");
        assert!(!error.contains("supersecretvalue"), "{error}");
    }

    #[test]
    fn compose_policy_accepts_tcb_info_string_shape() {
        let raw = app_compose(PINNED_SERVICE);
        let tcb_info = serde_json::json!({"app_compose": raw});
        let tcb_info_str = serde_json::Value::String(tcb_info.to_string());
        let parsed = as_compose_value(&tcb_info_str).unwrap();
        let app_compose = parsed.get("app_compose").unwrap();
        enforce_compose_policy("model", app_compose, &compose_hash(&raw)).unwrap();
    }
}
