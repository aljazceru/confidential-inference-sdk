use super::*;
use confidential_inference_attestation::{ProviderReference, RouteReference};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const NOW_MS: u64 = 1_700_000_000_000;

fn route(valid_until_epoch_ms: u64) -> RouteReference {
    RouteReference {
        canonical_model: "m".into(),
        provider_model: "m".into(),
        evidence_family: "f".into(),
        channel_binding_kind: ChannelBindingKind::TeeTerminatedTls,
        trust_tier: TrustTier::HwVerifiedTls,
        accepted_cpu_tees: Vec::new(),
        accepted_snp_platform_info: None,
        accepted_tinfoil_config_sha256: None,
        e2ee_public_key_digest: "sha256:not-applicable".into(),
        response_signing_key_digest: None,
        tls_spki_sha256: None,
        workload_images: Vec::new(),
        workload_image_digest: "sha256:not-applicable".into(),
        model_artifacts: Vec::new(),
        valid_until: format_utc_timestamp_millis(valid_until_epoch_ms),
        valid_until_epoch_ms,
    }
}

/// A payload expiring at `valid_until_epoch_ms` with two routes expiring as
/// given.
fn payload(valid_until_epoch_ms: u64, route_expiries: [u64; 2]) -> ReferenceValuesPayload {
    ReferenceValuesPayload {
        schema: ReferenceValuesPayload::SCHEMA.into(),
        version: "operator-pin-1".into(),
        issuer: ISSUER.into(),
        valid_from: format_utc_timestamp_millis(NOW_MS - DAY_MS),
        valid_until: format_utc_timestamp_millis(valid_until_epoch_ms),
        valid_until_epoch_ms,
        revocation_epoch: 0,
        minimum_acceptable_version: "operator-pin-1".into(),
        providers: BTreeMap::from([(
            "p".into(),
            ProviderReference {
                accepted_measurements: vec!["sev-snp:measurement:aa".into()],
                routes: route_expiries
                    .iter()
                    .enumerate()
                    .map(|(index, until)| (format!("r{index}"), route(*until)))
                    .collect(),
            },
        )]),
    }
}

fn route_expiries(payload: &ReferenceValuesPayload) -> Vec<(u64, String)> {
    payload.providers["p"]
        .routes
        .values()
        .map(|route| (route.valid_until_epoch_ms, route.valid_until.clone()))
        .collect()
}

#[test]
fn validity_window_is_days_from_now_and_refuses_zero() {
    assert_eq!(validity_window(NOW_MS, 7).unwrap(), NOW_MS + 7 * DAY_MS);
    assert!(validity_window(NOW_MS, 0)
        .unwrap_err()
        .to_string()
        .contains("positive"));
    assert!(validity_window(u64::MAX, 1).is_err());
    // A window that wraps the millisecond product must not pass as a small one.
    assert!(validity_window(NOW_MS, u64::MAX).is_err());
}

/// A pin's artifacts are valid for the operator's window. The evidence's own
/// expiry is not a statement about how long the facts were last checked (a
/// VCEK's lifetime runs for years), so it never extends the window — but an
/// expiry sooner than the window is kept: the bound only ever shortens.
#[test]
fn bound_validity_never_extends_and_only_shortens() {
    let week = NOW_MS + 7 * DAY_MS;
    let years = NOW_MS + 3000 * DAY_MS;

    let mut far = payload(years, [years, years]);
    bound_validity(&mut far, week);
    assert_eq!(far.valid_until_epoch_ms, week);
    assert_eq!(far.valid_until, format_utc_timestamp_millis(week));
    assert_eq!(
        route_expiries(&far),
        vec![(week, far.valid_until.clone()); 2]
    );
    far.validate_for_activation().unwrap();

    let sooner = NOW_MS + 2 * DAY_MS;
    let mut near = payload(sooner, [sooner, years]);
    bound_validity(&mut near, week);
    assert_eq!(near.valid_until_epoch_ms, sooner);
    // Nothing outlives the payload that carries it.
    assert_eq!(
        route_expiries(&near),
        vec![(sooner, near.valid_until.clone()); 2]
    );
    near.validate_for_activation().unwrap();
}
