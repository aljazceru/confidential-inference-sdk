use crate::evidence::ChutesAttestedBinding;
use crate::sha256_digest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChutesE2eeReportDataBinding {
    Verified,
    InvalidNonce,
    MissingPublicKey,
    ReportDataMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChutesLiveReportDataBinding {
    Verified,
    InvalidNonce,
    MissingPublicKey,
    InvalidCertificateDigest,
    ReportDataMismatch,
}

pub fn chutes_expected_report_data_prefix(nonce_hex: &str, e2e_public_key: &str) -> Option<String> {
    if !is_canonical_nonce_hex(nonce_hex) {
        return None;
    }
    if e2e_public_key.is_empty() {
        return None;
    }

    Some(
        sha256_digest(format!("{nonce_hex}{e2e_public_key}").as_bytes())
            .trim_start_matches("sha256:")
            .to_owned(),
    )
}

pub fn chutes_provider_nonce(request_nonce: &str) -> String {
    if is_canonical_nonce_hex(request_nonce) {
        return request_nonce.to_ascii_lowercase();
    }

    sha256_digest(format!("confidential-inference.chutes.nonce.v1:{request_nonce}").as_bytes())
        .trim_start_matches("sha256:")
        .to_owned()
}

pub fn verify_chutes_e2ee_report_data_binding(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_public_key: &str,
) -> ChutesE2eeReportDataBinding {
    if !is_canonical_nonce_hex(nonce_hex) {
        return ChutesE2eeReportDataBinding::InvalidNonce;
    }
    if e2e_public_key.is_empty() {
        return ChutesE2eeReportDataBinding::MissingPublicKey;
    }

    let expected = chutes_expected_report_data_prefix(nonce_hex, e2e_public_key)
        .expect("nonce and public key were prevalidated");
    if report_data_hex
        .get(..expected.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&expected))
    {
        ChutesE2eeReportDataBinding::Verified
    } else {
        ChutesE2eeReportDataBinding::ReportDataMismatch
    }
}

/// The report-data prefix an enclave carries when its quote binds the GPU and
/// switch evidence and, for a pod caller, the workload it runs — not only the
/// challenge and the E2EE key. `sek8s` computes `sha256(nonce ‖ [digest ‖
/// sha256(chute_id) ‖ sha256(config_id) ‖] sha256(gpu) ‖ sha256(switch))` over
/// raw bytes, where `nonce` is the value the challenge and the key were folded
/// into.
pub fn chutes_bound_report_data_prefix(
    nonce_hex: &str,
    e2e_public_key_base64: &str,
    attested: &ChutesAttestedBinding,
) -> Option<String> {
    let folded = chutes_expected_report_data_prefix(nonce_hex, e2e_public_key_base64)?;
    let mut data = Vec::with_capacity(192);
    data.extend_from_slice(&hex_32(&folded)?);
    if let Some(workload) = &attested.workload {
        data.extend_from_slice(&hex_32(workload.image_digest.strip_prefix("sha256:")?)?);
        data.extend_from_slice(&Sha256::digest(workload.chute_id.as_bytes()));
        data.extend_from_slice(&Sha256::digest(workload.config_id.as_bytes()));
    }
    data.extend_from_slice(&Sha256::digest(attested.gpu_evidence.as_bytes()));
    data.extend_from_slice(&Sha256::digest(attested.nvswitch_evidence.as_bytes()));
    Some(
        sha256_digest(&data)
            .trim_start_matches("sha256:")
            .to_owned(),
    )
}

pub fn verify_chutes_live_report_data_binding(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_public_key_base64: &str,
    certificate_spki_sha256_hex: &str,
    attested: Option<&ChutesAttestedBinding>,
) -> ChutesLiveReportDataBinding {
    if !is_canonical_nonce_hex(nonce_hex) {
        return ChutesLiveReportDataBinding::InvalidNonce;
    }
    if e2e_public_key_base64.is_empty() {
        return ChutesLiveReportDataBinding::MissingPublicKey;
    }
    if certificate_spki_sha256_hex.len() != 64
        || !certificate_spki_sha256_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return ChutesLiveReportDataBinding::InvalidCertificateDigest;
    }

    let certificate = certificate_spki_sha256_hex.to_ascii_lowercase();
    let plain = chutes_expected_report_data_prefix(nonce_hex, e2e_public_key_base64)
        .expect("nonce and public key were prevalidated");
    let bound = attested.and_then(|attested| {
        chutes_bound_report_data_prefix(nonce_hex, e2e_public_key_base64, attested)
    });
    let bound_matches = bound.as_deref().is_some_and(|prefix| {
        report_data_hex.eq_ignore_ascii_case(&format!("{prefix}{certificate}"))
    });
    if bound_matches {
        tracing::debug!("chutes quote report data binds the GPU and switch evidence");
    }
    let plain_matches = report_data_hex.eq_ignore_ascii_case(&format!("{plain}{certificate}"));
    if plain_matches || bound_matches {
        ChutesLiveReportDataBinding::Verified
    } else {
        ChutesLiveReportDataBinding::ReportDataMismatch
    }
}

/// The 32 bytes a 64-character lowercase hex string states, or `None`.
fn hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = [0_u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (hex_nibble(bytes[index * 2])? << 4) | hex_nibble(bytes[index * 2 + 1])?;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn is_canonical_nonce_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chutes_e2ee_report_data_binding_matches_nonce_and_key() {
        let nonce = "11".repeat(32);
        let public_key = "test-public-key";
        let expected = chutes_expected_report_data_prefix(&nonce, public_key).unwrap();
        let report_data = format!("{}{}", expected, "00".repeat(32));

        assert_eq!(
            verify_chutes_e2ee_report_data_binding(&report_data, &nonce, public_key),
            ChutesE2eeReportDataBinding::Verified
        );
    }

    #[test]
    fn chutes_e2ee_report_data_binding_rejects_wrong_key() {
        let nonce = "11".repeat(32);
        let public_key = "test-public-key";
        let expected = chutes_expected_report_data_prefix(&nonce, public_key).unwrap();
        let report_data = format!("{}{}", expected, "00".repeat(32));

        assert_eq!(
            verify_chutes_e2ee_report_data_binding(&report_data, &nonce, "wrong-public-key"),
            ChutesE2eeReportDataBinding::ReportDataMismatch
        );
    }

    #[test]
    fn chutes_e2ee_report_data_binding_rejects_wrong_nonce() {
        let nonce = "11".repeat(32);
        let public_key = "test-public-key";
        let expected = chutes_expected_report_data_prefix(&nonce, public_key).unwrap();
        let report_data = format!("{}{}", expected, "00".repeat(32));

        assert_eq!(
            verify_chutes_e2ee_report_data_binding(&report_data, &"22".repeat(32), public_key),
            ChutesE2eeReportDataBinding::ReportDataMismatch
        );
    }

    #[test]
    fn chutes_e2ee_report_data_binding_rejects_invalid_inputs() {
        assert_eq!(
            verify_chutes_e2ee_report_data_binding("", "not-hex", "public-key"),
            ChutesE2eeReportDataBinding::InvalidNonce
        );
        assert_eq!(
            verify_chutes_e2ee_report_data_binding("", &"11".repeat(32), ""),
            ChutesE2eeReportDataBinding::MissingPublicKey
        );
    }

    #[test]
    fn chutes_provider_nonce_preserves_canonical_nonce_or_derives_one() {
        let canonical = "AB".repeat(32);
        assert_eq!(chutes_provider_nonce(&canonical), "ab".repeat(32));

        let derived = chutes_provider_nonce(&"11".repeat(16));
        assert_eq!(derived.len(), 64);
        assert!(derived.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(derived, derived.to_ascii_lowercase());
    }

    #[test]
    fn chutes_live_binding_covers_dynamic_key_and_certificate() {
        let nonce = "11".repeat(32);
        let public_key = "base64-ml-kem-public-key";
        let cert_digest = "22".repeat(32);
        let report_data = format!(
            "{}{}",
            chutes_expected_report_data_prefix(&nonce, public_key).unwrap(),
            cert_digest
        );

        assert_eq!(
            verify_chutes_live_report_data_binding(
                &report_data,
                &nonce,
                public_key,
                &"22".repeat(32),
                None
            ),
            ChutesLiveReportDataBinding::Verified
        );
        assert_eq!(
            verify_chutes_live_report_data_binding(
                &report_data,
                &nonce,
                public_key,
                &"33".repeat(32),
                None
            ),
            ChutesLiveReportDataBinding::ReportDataMismatch
        );
    }

    #[test]
    fn chutes_e2ee_report_data_binding_does_not_panic_on_multibyte_prefix() {
        // Byte-slicing at expected.len() could split a UTF-8 char; .get()
        // returns None instead and the binding fails closed.
        let nonce = "11".repeat(32);
        let public_key = "test-public-key";
        let report_data = format!("{}é{}", "a".repeat(63), "0".repeat(63));

        assert_eq!(
            verify_chutes_e2ee_report_data_binding(&report_data, &nonce, public_key),
            ChutesE2eeReportDataBinding::ReportDataMismatch
        );
    }

    fn attested_binding() -> ChutesAttestedBinding {
        ChutesAttestedBinding {
            gpu_evidence: r#"{"arch":"HOPPER","nonce":"x"}"#.into(),
            nvswitch_evidence: "switch-evidence".into(),
            workload: Some(crate::evidence::ChutesAttestedWorkload {
                image_digest: format!("sha256:{}", "ab".repeat(32)),
                chute_id: "chute-1".into(),
                config_id: "config-1".into(),
            }),
        }
    }

    #[test]
    fn chutes_bound_report_data_prefix_matches_an_independent_derivation() {
        // Expected values computed outside this crate, from sek8s' bind_nonce.
        assert_eq!(
            chutes_bound_report_data_prefix(
                &"11".repeat(32),
                "base64-ml-kem-public-key",
                &attested_binding()
            )
            .unwrap(),
            "f75fe8a6d3bde8ec19edbbc155215fd06fd2bfa90b109970ebb7034ea18f73c8"
        );

        let mut without_workload = attested_binding();
        without_workload.workload = None;
        assert_eq!(
            chutes_bound_report_data_prefix(
                &"11".repeat(32),
                "base64-ml-kem-public-key",
                &without_workload
            )
            .unwrap(),
            "1f658aae1e943140990729775610ead2cc746ec3eb6aa0eeadb5df47c3b92460"
        );
    }

    #[test]
    fn chutes_live_binding_accepts_a_quote_that_binds_gpu_evidence_and_workload() {
        let nonce = "11".repeat(32);
        let public_key = "base64-ml-kem-public-key";
        let certificate = "22".repeat(32);
        let prefix =
            chutes_bound_report_data_prefix(&nonce, public_key, &attested_binding()).unwrap();
        let report_data = format!("{prefix}{certificate}");

        assert_eq!(
            verify_chutes_live_report_data_binding(
                &report_data,
                &nonce,
                public_key,
                &certificate,
                Some(&attested_binding())
            ),
            ChutesLiveReportDataBinding::Verified
        );
        // Without the body the same quote is refused: the plain derivation is
        // not a fallback for evidence that binds more.
        assert_eq!(
            verify_chutes_live_report_data_binding(
                &report_data,
                &nonce,
                public_key,
                &certificate,
                None
            ),
            ChutesLiveReportDataBinding::ReportDataMismatch
        );
    }

    #[test]
    fn chutes_live_binding_rejects_tampered_bound_inputs() {
        let nonce = "11".repeat(32);
        let public_key = "base64-ml-kem-public-key";
        let certificate = "22".repeat(32);
        let prefix =
            chutes_bound_report_data_prefix(&nonce, public_key, &attested_binding()).unwrap();
        let report_data = format!("{prefix}{certificate}");

        let mut tampered_gpu = attested_binding();
        tampered_gpu.gpu_evidence = r#"{"arch":"HOPPER","nonce":"y"}"#.into();
        let mut tampered_chute = attested_binding();
        tampered_chute.workload.as_mut().unwrap().chute_id = "chute-2".into();
        let mut malformed_digest = attested_binding();
        malformed_digest.workload.as_mut().unwrap().image_digest = "sha256:zz".into();

        for attested in [tampered_gpu, tampered_chute, malformed_digest] {
            assert_eq!(
                verify_chutes_live_report_data_binding(
                    &report_data,
                    &nonce,
                    public_key,
                    &certificate,
                    Some(&attested)
                ),
                ChutesLiveReportDataBinding::ReportDataMismatch
            );
        }
    }
}
