//! Morse AWS Nitro proxy attestation.
//!
//! `GET /v1/attestation` returns one COSE_Sign1 document per enclave.
//! Each document must chain to the AWS Nitro root, carry non-debug PCRs
//! accepted by signed reference values, and bind the HPKE key in `user_data`.

use crate::nitro::{verify_nitro_document, VerifiedNitroDocument};
use crate::{sha256_digest, AttestationError, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};

pub const MORSE_EVIDENCE_FAMILY: &str = "morse_nitro_hpke";
pub const MORSE_USER_DATA_V1: &str = "morse-proxy-hpke-v1|";
pub const MORSE_USER_DATA_V2: &str = "morse-proxy-hpke-v2|";
pub const MORSE_MAX_AGE_MS: u64 = 30 * 60_000;
pub const MORSE_MAX_AHEAD_MS: u64 = 5 * 60_000;
const X25519_KEY_BYTES: usize = 32;
const XWING_PUBLIC_KEY_BYTES: usize = 1_216;
const MAX_INSTANCES: usize = 16;

/// Session evidence captured from Morse's attestation endpoint. Documents
/// carry no verifier nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MorseNitroLiveEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub requested_model: String,
    pub policy_digest: String,
    pub evidence_endpoint: String,
    pub raw_attestation_base64: String,
}

impl MorseNitroLiveEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.morse-nitro-live-evidence.v1";
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorseHpkeKeys {
    pub x25519_public_key: [u8; 32],
    pub xwing_sha256: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMorseInstance {
    pub document: VerifiedNitroDocument,
    pub keys: MorseHpkeKeys,
    pub xwing_public_key: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMorseAttestation {
    pub instances: Vec<VerifiedMorseInstance>,
    pub measurement: String,
    pub issued_at_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
}

#[derive(Debug, Deserialize)]
struct ProxyAttestation {
    object: String,
    instances: Vec<String>,
    #[serde(default)]
    xwing_public_keys: Vec<String>,
}

pub fn parse_morse_attestation_bundle(raw: &[u8]) -> Result<ProxyAttestationView> {
    if raw.len() > 1024 * 1024 {
        return Err(invalid("Morse attestation bundle is too large"));
    }
    let parsed: ProxyAttestation = serde_json::from_slice(raw)?;
    if parsed.object != "proxy_attestation" {
        return Err(invalid("Morse attestation object is not proxy_attestation"));
    }
    if parsed.instances.is_empty() {
        return Err(invalid("Morse attestation lists no enclave"));
    }
    if parsed.instances.len() > MAX_INSTANCES {
        return Err(invalid("Morse attestation lists too many enclaves"));
    }
    Ok(ProxyAttestationView {
        instances: parsed.instances,
        xwing_public_keys: parsed.xwing_public_keys,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyAttestationView {
    pub instances: Vec<String>,
    pub xwing_public_keys: Vec<String>,
}

pub fn verify_morse_live_evidence(
    capture: &MorseNitroLiveEvidence,
    accepted_measurements: &[String],
    now_epoch_ms: u64,
) -> Result<VerifiedMorseAttestation> {
    if capture.schema != MorseNitroLiveEvidence::SCHEMA {
        return Err(invalid("unsupported Morse evidence schema"));
    }
    if capture.evidence_family != MORSE_EVIDENCE_FAMILY {
        return Err(invalid("Morse evidence family mismatch"));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&capture.raw_attestation_base64)
        .map_err(|error| invalid(format!("Morse attestation is not base64: {error}")))?;
    verify_morse_attestation_bundle(&raw, accepted_measurements, now_epoch_ms)
}

/// Verify Nitro signatures, freshness, debug PCRs, and HPKE binding without
/// applying operator measurement pins. The SDK applies those pins next.
pub fn verify_morse_attestation_bundle_unpinned(
    raw: &[u8],
    now_epoch_ms: u64,
) -> Result<VerifiedMorseAttestation> {
    let bundle = parse_morse_attestation_bundle(raw)?;
    let first = bundle
        .instances
        .first()
        .ok_or_else(|| invalid("Morse attestation lists no enclave"))?;
    let document = base64::engine::general_purpose::STANDARD
        .decode(first)
        .map_err(|error| invalid(format!("Morse instance document is not base64: {error}")))?;
    let verified = crate::verify_nitro_document(&document)?;
    verify_morse_attestation_bundle(raw, &[verified.pcrs.measurement()], now_epoch_ms)
}

pub fn verify_morse_attestation_bundle(
    raw: &[u8],
    accepted_measurements: &[String],
    now_epoch_ms: u64,
) -> Result<VerifiedMorseAttestation> {
    if accepted_measurements.is_empty() {
        return Err(invalid(
            "Morse verification requires at least one accepted PCR measurement",
        ));
    }
    let bundle = parse_morse_attestation_bundle(raw)?;
    let xwing_keys = decode_xwing_keys(&bundle.xwing_public_keys)?;
    let mut verified = Vec::new();
    let mut refusals = Vec::new();
    for (index, instance) in bundle.instances.iter().enumerate() {
        match verify_morse_instance(instance, &xwing_keys, accepted_measurements, now_epoch_ms) {
            Ok(instance) => verified.push(instance),
            Err(error) => refusals.push(format!("instance {index}: {error}")),
        }
    }
    if verified.is_empty() {
        return Err(invalid(format!(
            "no Morse enclave is attested: {}",
            refusals.join("; ")
        )));
    }
    let measurement = verified[0].document.pcrs.measurement();
    if verified
        .iter()
        .any(|instance| instance.document.pcrs.measurement() != measurement)
    {
        return Err(invalid(
            "Morse enclaves report mixed PCR measurements; refusing the fleet",
        ));
    }
    let issued_at_epoch_ms = verified
        .iter()
        .map(|instance| instance.document.issued_at_epoch_ms)
        .min()
        .expect("verified is non-empty");
    Ok(VerifiedMorseAttestation {
        instances: verified,
        measurement,
        issued_at_epoch_ms,
        expires_at_epoch_ms: issued_at_epoch_ms.saturating_add(MORSE_MAX_AGE_MS),
    })
}

pub fn verify_morse_instance(
    instance_base64: &str,
    xwing_keys: &[Vec<u8>],
    accepted_measurements: &[String],
    now_epoch_ms: u64,
) -> Result<VerifiedMorseInstance> {
    let document_bytes = base64::engine::general_purpose::STANDARD
        .decode(instance_base64)
        .map_err(|error| invalid(format!("Morse instance document is not base64: {error}")))?;
    if document_bytes.first() == Some(&b'{') {
        return Err(invalid(
            "Morse stand-in attestation documents are refused outside an enclave",
        ));
    }
    let document = verify_nitro_document(&document_bytes)?;
    check_fresh(document.issued_at_epoch_ms, now_epoch_ms)?;
    let measurement = document.pcrs.measurement();
    if !accepted_measurements
        .iter()
        .any(|accepted| accepted == &measurement)
    {
        return Err(invalid(format!(
            "Morse PCR measurement {measurement} is not pinned in reference values"
        )));
    }
    let keys = parse_morse_user_data(&document.user_data, "prod")?;
    let xwing_public_key = match keys.xwing_sha256 {
        Some(expected) => Some(match_xwing_key(xwing_keys, &expected)?),
        None => None,
    };
    Ok(VerifiedMorseInstance {
        document,
        keys,
        xwing_public_key,
    })
}

pub fn parse_morse_user_data(user_data: &[u8], environment: &str) -> Result<MorseHpkeKeys> {
    let v1 = format!("{MORSE_USER_DATA_V1}{environment}|");
    if user_data.len() == v1.len() + X25519_KEY_BYTES && user_data.starts_with(v1.as_bytes()) {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&user_data[v1.len()..]);
        return Ok(MorseHpkeKeys {
            x25519_public_key: key,
            xwing_sha256: None,
        });
    }
    let v2 = format!("{MORSE_USER_DATA_V2}{environment}|");
    if user_data.len() == v2.len() + 2 * X25519_KEY_BYTES && user_data.starts_with(v2.as_bytes()) {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&user_data[v2.len()..v2.len() + 32]);
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&user_data[v2.len() + 32..]);
        return Ok(MorseHpkeKeys {
            x25519_public_key: key,
            xwing_sha256: Some(digest),
        });
    }
    Err(invalid(format!(
        "Morse user_data does not name a {environment} HPKE key"
    )))
}

pub fn morse_hpke_key_digest(keys: &MorseHpkeKeys, xwing: Option<&[u8]>) -> String {
    if let Some(xwing) = xwing {
        sha256_digest(xwing)
    } else {
        sha256_digest(&keys.x25519_public_key)
    }
}

pub fn check_fresh(issued_at_epoch_ms: u64, now_epoch_ms: u64) -> Result<()> {
    if now_epoch_ms.saturating_sub(issued_at_epoch_ms) > MORSE_MAX_AGE_MS
        && now_epoch_ms > issued_at_epoch_ms
    {
        return Err(invalid(
            "Morse attestation document is older than 30 minutes",
        ));
    }
    if issued_at_epoch_ms > now_epoch_ms && issued_at_epoch_ms - now_epoch_ms > MORSE_MAX_AHEAD_MS {
        return Err(invalid(
            "Morse attestation document is more than 5 minutes ahead of the verifier clock",
        ));
    }
    Ok(())
}

fn decode_xwing_keys(listed: &[String]) -> Result<Vec<Vec<u8>>> {
    listed
        .iter()
        .map(|item| {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(item)
                .map_err(|error| invalid(format!("Morse X-Wing key is not base64: {error}")))?;
            if bytes.len() != XWING_PUBLIC_KEY_BYTES {
                return Err(invalid("Morse X-Wing public key is not 1216 bytes"));
            }
            Ok(bytes)
        })
        .collect()
}

fn match_xwing_key(listed: &[Vec<u8>], expected_sha256: &[u8; 32]) -> Result<Vec<u8>> {
    for key in listed {
        let digest = sha256_digest(key);
        let hex = digest.trim_start_matches("sha256:");
        if hex_to_bytes(hex)? == *expected_sha256 {
            return Ok(key.clone());
        }
    }
    Err(invalid(
        "Morse listing has no X-Wing key matching the attested SHA-256",
    ))
}

fn hex_to_bytes(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 {
        return Err(invalid("SHA-256 hex digest is not 32 bytes"));
    }
    let mut out = [0_u8; 32];
    for (index, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk).unwrap_or("");
        out[index] =
            u8::from_str_radix(text, 16).map_err(|_| invalid("SHA-256 hex digest is malformed"))?;
    }
    Ok(out)
}

fn invalid(message: impl Into<String>) -> AttestationError {
    AttestationError::InvalidEvidence(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nitro::verify_nitro_document;
    use base64::Engine;

    fn live_bundle() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../fixtures/evidence/morse/live-attestation.json"
        ))
        .unwrap()
    }

    fn first_document() -> Vec<u8> {
        let bundle = live_bundle();
        base64::engine::general_purpose::STANDARD
            .decode(bundle["instances"][0].as_str().unwrap())
            .unwrap()
    }

    #[test]
    fn live_nitro_document_chains_to_aws_root_and_binds_hpke_keys() {
        let document = verify_nitro_document(&first_document()).unwrap();
        assert!(!document.pcrs.all_zero());
        assert_eq!(document.pcrs.pcr0.len(), 96);
        let keys = parse_morse_user_data(&document.user_data, "prod").unwrap();
        assert_eq!(keys.x25519_public_key.len(), 32);
        assert!(keys.xwing_sha256.is_some());
        let bundle = live_bundle();
        let raw = serde_json::to_vec(&bundle).unwrap();
        let verified = verify_morse_attestation_bundle(
            &raw,
            &[document.pcrs.measurement()],
            document.issued_at_epoch_ms,
        )
        .unwrap();
        assert_eq!(verified.instances.len(), 2);
        assert_eq!(verified.measurement, document.pcrs.measurement());
        assert!(verified.instances.iter().all(|instance| instance
            .xwing_public_key
            .as_ref()
            .is_some_and(|key| key.len() == 1216)));
    }

    #[test]
    fn stale_wrong_measurement_and_stand_in_fail_closed() {
        let document = verify_nitro_document(&first_document()).unwrap();
        let bundle = live_bundle();
        let raw = serde_json::to_vec(&bundle).unwrap();
        let stale = verify_morse_attestation_bundle(
            &raw,
            &[document.pcrs.measurement()],
            document.issued_at_epoch_ms + MORSE_MAX_AGE_MS + 1,
        );
        assert!(stale.unwrap_err().to_string().contains("30 minutes"));
        let unpinned = verify_morse_attestation_bundle(
            &raw,
            &["nitro:unpinned".into()],
            document.issued_at_epoch_ms,
        );
        assert!(unpinned.unwrap_err().to_string().contains("not pinned"));
        let stand_in = verify_morse_instance(
            &base64::engine::general_purpose::STANDARD
                .encode(br#"{"object":"proxy_attestation_stand_in"}"#),
            &[],
            &[document.pcrs.measurement()],
            document.issued_at_epoch_ms,
        );
        assert!(stand_in.unwrap_err().to_string().contains("stand-in"));
    }

    #[test]
    fn tampered_signature_and_user_data_fail_closed() {
        let mut document = first_document();
        let last = document.len() - 1;
        document[last] ^= 0x01;
        assert!(verify_nitro_document(&document).is_err());
        assert!(parse_morse_user_data(
            b"morse-proxy-hpke-v1|dev|xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "prod"
        )
        .is_err());
        assert!(parse_morse_user_data(b"not-a-morse-key", "prod").is_err());
    }
}
