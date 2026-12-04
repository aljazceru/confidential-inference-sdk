use confidential_inference_attestation::{
    format_utc_timestamp_millis, TrustedSigningKey, VerificationPolicy,
};
use confidential_inference_providers::{
    generate_chutes_live_reference_values_for_routes, ChutesLiveReferenceValuesInput,
    ProviderRegistry, RegistryModel, SourceSyncRun,
};
use confidential_inference_sdk::ConfidentialInference;

use super::*;

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trust-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn finish_pin_signs_a_bundle_the_sdk_loads_and_files_round_trip() {
    let signer = ArtifactSigner::from_seed([7u8; 32]);
    let route = chutes_route("canonical", "provider-model");
    let now = now_epoch_ms().unwrap();
    let registry = ProviderRegistry {
        schema: ProviderRegistry::SCHEMA.into(),
        version: "operator-pin-1".into(),
        generated_at: format_utc_timestamp_millis(now),
        source_sync_run: SourceSyncRun {
            completed_at: format_utc_timestamp_millis(now),
            status: "success".into(),
            source: "test".into(),
        },
        models: BTreeMap::from([(
            "canonical".into(),
            RegistryModel {
                canonical_model: "canonical".into(),
                display_name: "canonical".into(),
                family: "chutes".into(),
                aliases: vec!["canonical".into()],
                routes: vec![route.clone()],
            },
        )]),
    };
    let mut matrix = ProviderCompatibilityMatrix::bundled().unwrap();
    matrix.providers.retain(|provider, _| provider == "chutes");
    matrix.validate_registry_routes(&registry).unwrap();
    let valid_until_epoch_ms = now + 24 * 60 * 60 * 1000;
    let reference_values =
        generate_chutes_live_reference_values_for_routes(vec![ChutesLiveReferenceValuesInput {
            version: "operator-pin-1".into(),
            issuer: ISSUER.into(),
            valid_from: format_utc_timestamp_millis(now),
            revocation_epoch: 0,
            minimum_acceptable_version: "operator-pin-1".into(),
            valid_until: format_utc_timestamp_millis(valid_until_epoch_ms),
            valid_until_epoch_ms,
            canonical_model: "canonical".into(),
            route: route.clone(),
            verified_measurements: vec!["tdx:mr_td:fixture:rtmr0:a".into()],
        }])
        .unwrap();
    let pinned = finish_pin(
        &signer,
        PinParts {
            provider: "chutes",
            api_key: "secret-api-key".into(),
            api_key_env: "CHUTES_API_KEY",
            registry,
            reference_values,
            matrix,
            policy: VerificationPolicy::require_attested_e2ee(),
            snp_resolver: None,
        },
    )
    .await
    .unwrap();

    let dir = scratch_dir("finish-pin");
    pinned.bundle.write_to(&dir).unwrap();
    let operator_config: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("operator-config.json")).unwrap()).unwrap();
    for file in [
        "registry.envelope.json",
        "reference-values.envelope.json",
        "compatibility-matrix.envelope.json",
        "operator-config.json",
    ] {
        assert!(dir.join(file).is_file(), "missing {file}");
    }
    for key in [
        "demo_provider",
        "trusted_ed25519_signing_keys",
        "registry",
        "reference_values",
        "compatibility_matrix",
        "api_keys",
        "policy",
    ] {
        assert!(operator_config.get(key).is_some(), "missing {key}");
    }
    assert_eq!(
        operator_config["api_keys"]["chutes"]["env"],
        "CHUTES_API_KEY"
    );
    assert_eq!(operator_config["demo_provider"], false);
    assert_eq!(
        operator_config["trusted_ed25519_signing_keys"][0]["key_id"],
        signer.public_entry().key_id
    );
    assert_eq!(
        operator_config["policy"],
        serde_json::to_value(VerificationPolicy::require_attested_e2ee()).unwrap()
    );

    // A consumer rebuilds the client from the written files alone, with the
    // signer's public key as the exclusive trust root.
    let registry_file: ProviderRegistryEnvelope =
        serde_json::from_slice(&fs::read(dir.join("registry.envelope.json")).unwrap()).unwrap();
    let reference_values_file: ReferenceValuesEnvelope =
        serde_json::from_slice(&fs::read(dir.join("reference-values.envelope.json")).unwrap())
            .unwrap();
    let matrix_file: ProviderCompatibilityMatrixEnvelope =
        serde_json::from_slice(&fs::read(dir.join("compatibility-matrix.envelope.json")).unwrap())
            .unwrap();
    ConfidentialInference::builder()
        .exclusive_trusted_artifact_signing_keys(vec![TrustedSigningKey::new(
            signer.public_entry().signer.clone(),
            signer.public_entry().key_id.clone(),
            signer.public_entry().public_key_base64url.clone(),
        )])
        .registry(registry_file)
        .reference_values(reference_values_file)
        .compatibility_matrix(matrix_file.payload)
        .api_key("chutes", "secret-api-key")
        .policy(VerificationPolicy::require_attested_e2ee())
        .build()
        .await
        .unwrap();

    // The same files under a different trust root must fail closed.
    let other = ArtifactSigner::from_seed([8u8; 32]);
    let registry_file: ProviderRegistryEnvelope =
        serde_json::from_slice(&fs::read(dir.join("registry.envelope.json")).unwrap()).unwrap();
    assert!(ConfidentialInference::builder()
        .exclusive_trusted_artifact_signing_keys(vec![TrustedSigningKey::new(
            other.public_entry().signer.clone(),
            other.public_entry().key_id.clone(),
            other.public_entry().public_key_base64url.clone(),
        )])
        .registry(registry_file)
        .build()
        .await
        .is_err());
    fs::remove_dir_all(dir).unwrap();
}
