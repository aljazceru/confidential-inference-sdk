use super::*;
use confidential_inference_attestation::{
    parse_ppq_ehbp_evidence, verify_ppq_ehbp_quote, PpqEhbpLiveEvidence, ProviderReference,
    ReferenceValuesPayload, RouteReference, SevSnpTinfoilQuoteVerifier, TinfoilAttestationFormat,
    VerifiedTinfoilQuote,
};
use confidential_inference_providers::PpqPrivateHttpProvider;

const API_BASE: &str = "https://api.ppq.ai/private/v1";
const EVIDENCE_ENDPOINT: &str = "https://api.ppq.ai/private/attestation";

fn route(canonical_model: &str, provider_model: &str) -> RouteDefinition {
    RouteDefinition {
        route_id: format!("ppq:{canonical_model}:live"),
        route_status: RouteLifecycle::Active,
        provider: "ppq".into(),
        provider_model: provider_model.into(),
        evidence_family: "ppq_ehbp".into(),
        api_base_url: API_BASE.into(),
        evidence_endpoint: EVIDENCE_ENDPOINT.into(),
        adapter_version: "ppq-ehbp-live-v1".into(),
        freshness_class: FreshnessClass::PerSession,
        channel_binding_kind: ChannelBindingKind::AttestedAppE2ee,
        trust_tier: TrustTier::AppE2ee,
        request_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_confidentiality_requirement: BoundDataRequirement::BoundToAttestedWorkload,
        response_integrity_requirement: ResponseIntegrityRequirement::ChannelBound,
        accepted_gpu_tees: Vec::new(),
        request_encryption: EncryptionRequirement::Required,
        response_decryption: EncryptionRequirement::Required,
        // Streams through the E2EE layer: sequenced AEAD chunks (replay,
        // reorder and tampering fail) with the sealed `[DONE]` required before
        // EOF, since EHBP allows truncation at any chunk boundary.
        streaming: StreamingSupport::SupportedIfEncryptionSupportsStreaming,
        alias_confidence: AliasConfidence::ProviderDeclared,
    }
}

fn require_latest_release(observed: &str, latest: &str) -> Result<String, Box<dyn Error>> {
    let observed = observed.to_ascii_lowercase();
    let latest = latest.to_ascii_lowercase();
    if observed != latest {
        return Err(format!("PPQ release digest sha256:{observed} differs from latest Tinfoil release digest sha256:{latest}").into());
    }
    Ok(observed)
}

fn ppq_captures_agree(first: &VerifiedTinfoilQuote, second: &VerifiedTinfoilQuote) -> bool {
    first.attestation_format == second.attestation_format
        && first.hardware == second.hardware
        && first.tee_measurement == second.tee_measurement
        && first.snp_platform_info.map(snp_platform_protections)
            == second.snp_platform_info.map(snp_platform_protections)
}

async fn verified_capture(
    provider: &PpqPrivateHttpProvider,
    route: &RouteDefinition,
    tdx_resolver: &DcapTdxCollateralResolver,
    snp_resolver: &AmdKdsSevSnpVcekResolver,
    latest_digest: &str,
) -> Result<(VerifiedTinfoilQuote, String, String), Box<dyn Error>> {
    let policy_digest = "sha256:operator-pin-capture";
    let raw = provider
        .fetch_evidence(
            route,
            &EvidenceRequest {
                requested_model: route.provider_model.clone(),
                policy_digest: policy_digest.into(),
                nonce: None,
                accept_kept_evidence: false,
            },
        )
        .await?;
    let capture: PpqEhbpLiveEvidence = serde_json::from_slice(&raw)?;
    if capture.schema != PpqEhbpLiveEvidence::SCHEMA
        || capture.provider != route.provider
        || capture.route_id != route.route_id
        || capture.evidence_family != route.evidence_family
        || capture.requested_model != route.provider_model
        || capture.policy_digest != policy_digest
        || capture.evidence_endpoint != route.evidence_endpoint
    {
        return Err("captured PPQ evidence does not match the pinned route".into());
    }
    let raw_bundle = STANDARD.decode(&capture.raw_bundle_base64)?;
    let bundle: serde_json::Value = serde_json::from_slice(&raw_bundle)?;
    let digest = require_latest_release(
        bundle["digest"]
            .as_str()
            .ok_or("PPQ bundle digest missing")?,
        latest_digest,
    )?;
    let sigstore = bundle
        .get("sigstoreBundle")
        .ok_or("PPQ Sigstore bundle missing")?;
    let release = verify_tinfoil_sigstore_release(sigstore, TINFOIL_SIGSTORE_REPO, &digest)?;
    let release_measurement = release.snp_measurement;
    let parsed = parse_ppq_ehbp_evidence(&capture)?;
    let quote = match parsed.format {
        TinfoilAttestationFormat::SevSnpGuestV2 => {
            // The bundle supplies its own VCEK; revocation comes from AMD.
            let crl = snp_resolver.resolve_crl("Genoa").await?;
            let verifier = SevSnpTinfoilQuoteVerifier::with_crl(parsed.vcek.clone(), crl);
            verify_ppq_ehbp_quote(&capture, &parsed, &verifier)?
        }
        TinfoilAttestationFormat::TdxGuestV2 => {
            let verifier = tdx_resolver.verifier_for_quote(&parsed.quote).await?;
            verify_ppq_ehbp_quote(&capture, &parsed, &verifier)?
        }
    };
    verify_tinfoil_release_measurement(&release_measurement, &quote)?;
    crate::require_release_launch_config(&quote, &release.config_sha256)?;
    tracing::info!(
        repo = TINFOIL_SIGSTORE_REPO,
        provider_model = %route.provider_model,
        digest = %digest,
        measurement = %release_measurement,
        "Sigstore release verified"
    );
    Ok((quote, digest, release.config_sha256))
}

/// Capture PPQ's attestation and the signed router release it names, then
/// sign and validate a complete in-memory provider bundle, valid for
/// `valid_days`.
pub async fn pin(
    models: &[(String, String)],
    api_key: String,
    valid_days: u64,
    signer: &ArtifactSigner,
) -> Result<PinnedProvider, Box<dyn Error>> {
    if models.is_empty() {
        return Err("at least one PPQ model is required".into());
    }
    let (latest_digest, _) = tinfoil_release().await?;
    let mut routes = Vec::with_capacity(models.len());
    let mut canonical_names = BTreeSet::new();
    let mut provider_names = BTreeSet::new();
    for (provider_model, canonical_model) in models {
        if provider_model.trim() != provider_model
            || canonical_model.trim() != canonical_model
            || !provider_model.starts_with("private/")
            || provider_model.len() == "private/".len()
            || canonical_model.is_empty()
            || !canonical_names.insert(canonical_model)
            || !provider_names.insert(provider_model)
        {
            return Err("PPQ models must have unique nonempty canonical names and unique private/ provider model IDs".into());
        }
        routes.push(route(canonical_model, provider_model));
    }
    let provider = PpqPrivateHttpProvider::new(routes.clone(), api_key.clone())?;
    let tdx_resolver = DcapTdxCollateralResolver::with_phala_pccs()?;
    let snp_resolver = AmdKdsSevSnpVcekResolver::new()?;
    let now_ms = now_epoch_ms()?;
    let now = format_utc_timestamp_millis(now_ms);
    let version = format!("operator-pin-{now_ms}");
    // PPQ attests its deployment, not a model: `fetch_bundle` reads one fixed
    // endpoint with no model in the request, and the document is byte-identical
    // for every model (live 2026-12-10, including a model that does not exist).
    // The deployment is captured twice — through the first and the last
    // requested model, so a provider that starts issuing per-model documents
    // fails the agreement check — and every model is pinned to it.
    let (first_route, last_route) = (
        &routes[0],
        routes.last().expect("at least one model is required"),
    );
    let (first, first_digest, release_config_sha256) = verified_capture(
        &provider,
        first_route,
        &tdx_resolver,
        &snp_resolver,
        &latest_digest,
    )
    .await?;
    let (second, second_digest, _) = verified_capture(
        &provider,
        last_route,
        &tdx_resolver,
        &snp_resolver,
        &latest_digest,
    )
    .await?;
    if first_digest != second_digest {
        return Err("PPQ captures have different release digests".into());
    }
    if !ppq_captures_agree(&first, &second) {
        return Err("the two verified PPQ captures disagree".into());
    }
    tracing::info!(models = models.len(), captures = 2, "PPQ captures verified");
    let expires = first.expires_at_epoch_ms.min(second.expires_at_epoch_ms);

    let mut registry_models = BTreeMap::new();
    let mut route_references = BTreeMap::new();
    for ((_, canonical_model), route) in models.iter().zip(&routes) {
        route_references.insert(
            route.route_id.clone(),
            RouteReference {
                accepted_snp_platform_info: first.snp_platform_info,
                // Equal digests mean both captures name the same release.
                accepted_tinfoil_config_sha256: Some(release_config_sha256.clone()),
                canonical_model: canonical_model.clone(),
                provider_model: route.provider_model.clone(),
                evidence_family: route.evidence_family.clone(),
                channel_binding_kind: route.channel_binding_kind.clone(),
                trust_tier: route.trust_tier.clone(),
                accepted_cpu_tees: vec![first.hardware.cpu.clone()],
                e2ee_public_key_digest: "sha256:not-applicable".into(),
                response_signing_key_digest: None,
                tls_spki_sha256: None,
                workload_images: Vec::new(),
                workload_image_digest: "sha256:not-applicable".into(),
                model_artifacts: Vec::new(),
                valid_until: format_utc_timestamp_millis(expires),
                valid_until_epoch_ms: expires,
            },
        );
        registry_models.insert(
            canonical_model.clone(),
            RegistryModel {
                canonical_model: canonical_model.clone(),
                display_name: canonical_model.clone(),
                family: "ppq".into(),
                aliases: vec![canonical_model.clone()],
                routes: vec![route.clone()],
            },
        );
    }
    let provenance = release_provenance(&first_digest);
    let registry = ProviderRegistry {
        schema: ProviderRegistry::SCHEMA.into(),
        version: version.clone(),
        generated_at: now.clone(),
        source_sync_run: SourceSyncRun {
            completed_at: now.clone(),
            status: "success".into(),
            source: format!("{provenance}: confidential-inference-trust pin ppq"),
        },
        models: registry_models,
    };
    let mut reference_values = ReferenceValuesPayload {
        schema: ReferenceValuesPayload::SCHEMA.into(),
        version: version.clone(),
        issuer: provenance,
        valid_from: now,
        valid_until: format_utc_timestamp_millis(expires),
        valid_until_epoch_ms: expires,
        revocation_epoch: 0,
        minimum_acceptable_version: version,
        providers: BTreeMap::from([(
            "ppq".into(),
            ProviderReference {
                accepted_measurements: vec![first.tee_measurement.clone()],
                routes: route_references,
            },
        )]),
    };
    // The evidence's own expiry (a VCEK's lifetime, years out) is no
    // statement about how long these facts were last checked.
    bound_validity(&mut reference_values, validity_window(now_ms, valid_days)?);
    reference_values.validate_for_activation()?;
    let mut matrix = ProviderCompatibilityMatrix::bundled()?;
    let mut profile = matrix
        .providers
        .remove("ppq-private-fixture")
        .ok_or("bundled compatibility matrix has no PPQ profile")?;
    matrix.providers.clear();
    profile.provider = "ppq".into();
    profile.api_base_url = API_BASE.into();
    profile.attestation_endpoint_shape = "ppq_ehbp".into();
    profile.required_credentials = vec![CredentialKind::BearerToken];
    profile
        .known_unsupported_modes
        .retain(|mode| mode != "live_execution" && mode != "streaming");
    profile.route_execution_status = RouteExecutionStatus::Executable;
    profile.adapter_managed_encryption = true;
    profile.model_binding_support = ModelBindingSupport::Unsupported;
    profile.streaming = StreamingSupport::SupportedIfEncryptionSupportsStreaming;
    matrix.providers.insert("ppq".into(), profile);
    matrix.validate()?;
    matrix.validate_registry_routes(&registry)?;
    let policy = VerificationPolicy::require_attested_e2ee();
    finish_pin(
        signer,
        PinParts {
            provider: "ppq",
            api_key,
            api_key_env: "PPQ_API_KEY",
            registry,
            reference_values,
            matrix,
            policy,
            snp_resolver: None,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppq_digest_must_equal_latest_release() {
        assert_eq!(require_latest_release("ABCD", "abcd").unwrap(), "abcd");
        let error = require_latest_release("old", "new")
            .unwrap_err()
            .to_string();
        assert!(error.contains("old") && error.contains("new"));
    }

    fn verified(measurement: &str) -> VerifiedTinfoilQuote {
        VerifiedTinfoilQuote::from_verified_quote(
            TinfoilAttestationFormat::TdxGuestV2,
            confidential_inference_attestation::EvidenceHardware {
                cpu: confidential_inference_attestation::CpuTeeKind::Tdx,
                gpu: None,
            },
            measurement,
            "00",
            "2026-01-01T00:00:00Z",
            "2027-01-01T00:00:00Z",
            1,
        )
    }

    #[test]
    fn ppq_captures_must_agree_on_measurement_and_platform_protections() {
        let first = verified("sev-snp:measurement:one");
        assert!(ppq_captures_agree(&first, &first));
        assert!(!ppq_captures_agree(
            &first,
            &verified("sev-snp:measurement:two")
        ));
        let mut smt_off = first.clone();
        smt_off.snp_platform_info = Some(0x26);
        let mut smt_on = first.clone();
        smt_on.snp_platform_info = Some(0x27);
        // SMT is a host option, not a protection: the fleet may differ on it.
        assert!(ppq_captures_agree(&smt_off, &smt_on));
        let mut no_tsme = first.clone();
        no_tsme.snp_platform_info = Some(0x24);
        assert!(!ppq_captures_agree(&smt_off, &no_tsme));
        assert!(!ppq_captures_agree(&first, &smt_off));
    }
}
