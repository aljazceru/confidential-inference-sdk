//! AWS Nitro Enclave attestation document verification.
//!
//! A document is a COSE_Sign1 signed with ES384. The payload carries the
//! enclave certificate, the CA bundle, PCR measurements, and optional
//! `user_data`. Verification pins the AWS Nitro root by SHA-256 fingerprint
//! and fails closed on debug-mode PCRs, a broken chain, or a bad signature.

use crate::cbor::{decode_cbor, encode_cbor_signature1, CborValue};
use crate::{certificate_validity_epoch_millis, sha256_digest, AttestationError, Result};
use base64::Engine;
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::Certificate;

/// SHA-256 of the AWS Nitro Enclaves G1 root certificate, published by AWS.
pub const AWS_NITRO_ROOT_SHA256: &str =
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

const AWS_NITRO_ROOT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYD
VQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4
MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQL
DANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEG
BSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL//Zy2YlES1BR5TSksfbb
48C8WBoyt7F2Bw7eEtaaP+ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZE
h8l5YoQwTcU/9KNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUkCW1DdkF
R+eWw5b6cp3PmanfS5YwDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYC
MQCjfy+Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPW
rfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o/gBh1qUxl/nNr12UO8Yfwr6wPLb+6N
IwLz3/Y=
-----END CERTIFICATE-----
";

const COSE_SIGN1_TAG: u64 = 18;
const ES384: i64 = -35;
const PCR_LEN: usize = 48;
const MAX_CABUNDLE: usize = 8;
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NitroPcrs {
    pub pcr0: String,
    pub pcr1: String,
    pub pcr2: String,
}

impl NitroPcrs {
    pub fn all_zero(&self) -> bool {
        [&self.pcr0, &self.pcr1, &self.pcr2]
            .iter()
            .all(|pcr| pcr.bytes().all(|byte| byte == b'0'))
    }

    pub fn measurement(&self) -> String {
        format!("nitro:{}:{}:{}", self.pcr0, self.pcr1, self.pcr2)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedNitroDocument {
    pub module_id: String,
    pub issued_at_epoch_ms: u64,
    pub pcrs: NitroPcrs,
    pub user_data: Vec<u8>,
    pub public_key: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub leaf_certificate_der: Vec<u8>,
}

pub fn aws_nitro_root_der() -> Result<Vec<u8>> {
    pem_to_der(AWS_NITRO_ROOT_PEM)
}

pub fn verify_nitro_document(document: &[u8]) -> Result<VerifiedNitroDocument> {
    verify_nitro_document_with_root(document, &aws_nitro_root_der()?)
}

pub fn verify_nitro_document_with_root(
    document: &[u8],
    root_der: &[u8],
) -> Result<VerifiedNitroDocument> {
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err(invalid("Nitro attestation document is too large"));
    }
    if sha256_hex(root_der) == AWS_NITRO_ROOT_SHA256 {
        let pinned = aws_nitro_root_der()?;
        if pinned != root_der {
            return Err(invalid(
                "AWS Nitro root bytes do not match the pinned certificate",
            ));
        }
    } else {
        parse_cert(root_der)?;
    }

    let decoded = decode_cbor(document)?.untagged();
    let items = decoded
        .as_array()
        .ok_or_else(|| invalid("Nitro document is not a COSE_Sign1 array"))?;
    if items.len() != 4 {
        return Err(invalid("Nitro COSE_Sign1 must have four elements"));
    }
    let protected = items[0]
        .as_bytes()
        .ok_or_else(|| invalid("Nitro COSE protected header is not bytes"))?;
    let payload = items[2]
        .as_bytes()
        .ok_or_else(|| invalid("Nitro COSE payload is not bytes"))?;
    let signature = items[3]
        .as_bytes()
        .ok_or_else(|| invalid("Nitro COSE signature is not bytes"))?;
    if signature.len() != 96 {
        return Err(invalid("Nitro COSE signature is not a 96-byte ES384 value"));
    }
    let header = decode_cbor(protected)?;
    match header
        .map_get_uint(1)
        .or_else(|| header.map_get(&CborValue::Negative(1)))
    {
        Some(CborValue::Negative(alg)) if *alg == ES384 => {}
        Some(CborValue::Unsigned(_)) | Some(CborValue::Negative(_)) => {
            return Err(invalid("Nitro document is not signed with ES384"));
        }
        _ => return Err(invalid("Nitro COSE protected header is missing alg")),
    }

    let payload_map = decode_cbor(payload)?;
    let digest = payload_map
        .map_get_text("digest")
        .and_then(CborValue::as_text)
        .ok_or_else(|| invalid("Nitro document digest is missing"))?;
    if digest != "SHA384" {
        return Err(invalid("Nitro document digest is not SHA384"));
    }
    let issued_at_epoch_ms = payload_map
        .map_get_text("timestamp")
        .and_then(CborValue::as_unsigned)
        .ok_or_else(|| invalid("Nitro document timestamp is missing"))?;
    let module_id = payload_map
        .map_get_text("module_id")
        .and_then(CborValue::as_text)
        .ok_or_else(|| invalid("Nitro document module_id is missing"))?
        .to_owned();
    let leaf_der = required_bytes(&payload_map, "certificate")?;
    let cabundle = payload_map
        .map_get_text("cabundle")
        .and_then(CborValue::as_array)
        .ok_or_else(|| invalid("Nitro document cabundle is missing"))?;
    if cabundle.is_empty() || cabundle.len() > MAX_CABUNDLE {
        return Err(invalid("Nitro document cabundle length is invalid"));
    }
    let mut chain_ders = Vec::with_capacity(cabundle.len());
    for cert in cabundle {
        chain_ders.push(
            cert.as_bytes()
                .ok_or_else(|| invalid("Nitro cabundle entry is not bytes"))?
                .to_vec(),
        );
    }
    if sha256_hex(&chain_ders[0]) != sha256_hex(root_der) {
        return Err(invalid(
            "Nitro cabundle root does not match the pinned AWS Nitro root",
        ));
    }

    verify_certificate_chain(&leaf_der, &chain_ders, root_der, issued_at_epoch_ms)?;
    let leaf = parse_cert(&leaf_der)?;
    let leaf_key = p384_public_key(&leaf)?;
    let signed = encode_cbor_signature1(protected, payload);
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &leaf_key)
        .verify(&signed, signature)
        .map_err(|_| invalid("Nitro document signature does not verify"))?;

    let pcrs = parse_pcrs(&payload_map)?;
    if pcrs.all_zero() {
        return Err(invalid(
            "Nitro enclave reports all-zero PCRs, so it runs in debug mode",
        ));
    }
    let user_data = optional_bytes(&payload_map, "user_data")?.unwrap_or_default();
    let public_key = optional_bytes(&payload_map, "public_key")?;
    let nonce = optional_bytes(&payload_map, "nonce")?;

    Ok(VerifiedNitroDocument {
        module_id,
        issued_at_epoch_ms,
        pcrs,
        user_data,
        public_key,
        nonce,
        leaf_certificate_der: leaf_der,
    })
}

fn verify_certificate_chain(
    leaf_der: &[u8],
    cabundle: &[Vec<u8>],
    root_der: &[u8],
    issued_at_epoch_ms: u64,
) -> Result<()> {
    let leaf = parse_cert(leaf_der)?;
    if cert_is_ca(&leaf)? {
        return Err(invalid("Nitro signing certificate must not be a CA"));
    }
    ensure_cert_valid(&leaf, issued_at_epoch_ms, "Nitro leaf certificate")?;
    ensure_p384_leaf(&leaf)?;

    let root = parse_cert(root_der)?;
    ensure_cert_valid(&root, issued_at_epoch_ms, "AWS Nitro root")?;
    if !cert_is_ca(&root)? {
        return Err(invalid("AWS Nitro root is not a CA"));
    }

    // cabundle[0] is the root; remaining entries are intermediates from root
    // toward the leaf. Walk leaf -> intermediates reversed -> root.
    let mut intermediates: Vec<Certificate> = cabundle
        .iter()
        .skip(1)
        .map(|der| parse_cert(der))
        .collect::<Result<Vec<_>>>()?;
    intermediates.reverse();

    let mut child = leaf;
    for (index, issuer) in intermediates.iter().enumerate() {
        ensure_cert_valid(issuer, issued_at_epoch_ms, "Nitro intermediate certificate")?;
        if !cert_is_ca(issuer)? {
            return Err(invalid("Nitro intermediate certificate is not a CA"));
        }
        verify_cert_signature(&child, issuer)?;
        child = issuer.clone();
        let _ = index;
    }
    verify_cert_signature(&child, &root)?;
    Ok(())
}

fn verify_cert_signature(child: &Certificate, issuer: &Certificate) -> Result<()> {
    if child.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
        return Err(invalid(
            "Nitro certificate issuer does not match parent subject",
        ));
    }
    let key = p384_public_key(issuer)?;
    let signature = child
        .signature()
        .as_bytes()
        .ok_or_else(|| invalid("Nitro certificate signature is not octet-aligned"))?;
    let tbs = child
        .tbs_certificate()
        .to_der()
        .map_err(|error| invalid(format!("Nitro certificate TBS encoding failed: {error}")))?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key)
        .verify(&tbs, signature)
        .map_err(|_| invalid("Nitro certificate signature does not verify"))
}

fn parse_pcrs(payload: &CborValue) -> Result<NitroPcrs> {
    let pcrs = payload
        .map_get_text("pcrs")
        .ok_or_else(|| invalid("Nitro document PCRs are missing"))?;
    Ok(NitroPcrs {
        pcr0: pcr_hex(pcrs, 0)?,
        pcr1: pcr_hex(pcrs, 1)?,
        pcr2: pcr_hex(pcrs, 2)?,
    })
}

fn pcr_hex(pcrs: &CborValue, index: u64) -> Result<String> {
    let bytes = pcrs
        .map_get_uint(index)
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| invalid(format!("Nitro PCR{index} is missing")))?;
    if bytes.len() != PCR_LEN {
        return Err(invalid(format!("Nitro PCR{index} is not 48 bytes")));
    }
    Ok(hex(bytes))
}

fn required_bytes(map: &CborValue, key: &str) -> Result<Vec<u8>> {
    optional_bytes(map, key)?.ok_or_else(|| invalid(format!("Nitro document {key} is missing")))
}

fn optional_bytes(map: &CborValue, key: &str) -> Result<Option<Vec<u8>>> {
    match map.map_get_text(key) {
        None | Some(CborValue::Null) => Ok(None),
        Some(value) => value
            .as_bytes()
            .map(|bytes| Some(bytes.to_vec()))
            .ok_or_else(|| invalid(format!("Nitro document {key} is not bytes"))),
    }
}

fn parse_cert(der: &[u8]) -> Result<Certificate> {
    Certificate::from_der(der)
        .map_err(|error| AttestationError::InvalidCertificate(error.to_string()))
}

fn p384_public_key(cert: &Certificate) -> Result<Vec<u8>> {
    let key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| invalid("Nitro certificate public key is not octet-aligned"))?;
    if key.len() != 97 || key[0] != 0x04 {
        return Err(invalid(
            "Nitro certificate public key is not uncompressed P-384",
        ));
    }
    Ok(key.to_vec())
}

fn ensure_p384_leaf(cert: &Certificate) -> Result<()> {
    p384_public_key(cert).map(|_| ())
}

fn cert_is_ca(cert: &Certificate) -> Result<bool> {
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return Ok(false);
    };
    for ext in extensions {
        if ext.extn_id.to_string() == "2.5.29.19" {
            let constraints = BasicConstraints::from_der(ext.extn_value.as_bytes())
                .map_err(|error| invalid(format!("invalid basic constraints: {error}")))?;
            return Ok(constraints.ca);
        }
    }
    Ok(false)
}

fn ensure_cert_valid(cert: &Certificate, at_epoch_ms: u64, name: &str) -> Result<()> {
    let der = cert
        .to_der()
        .map_err(|error| invalid(format!("{name} encoding failed: {error}")))?;
    let (not_before, not_after) = certificate_validity_epoch_millis(&der)?;
    if at_epoch_ms < not_before || at_epoch_ms >= not_after {
        return Err(invalid(format!(
            "{name} is not valid at the document timestamp"
        )));
    }
    Ok(())
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|error| invalid(format!("AWS Nitro root PEM is invalid: {error}")))
}

fn sha256_hex(bytes: &[u8]) -> String {
    sha256_digest(bytes)
        .trim_start_matches("sha256:")
        .to_owned()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn invalid(message: impl Into<String>) -> AttestationError {
    AttestationError::InvalidEvidence(message.into())
}

const _: u64 = COSE_SIGN1_TAG;
