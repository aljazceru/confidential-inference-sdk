use crate::{AttestationError, GpuTeeKind, NvidiaGpuAttestationEvidence, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

pub const NVIDIA_NRAS_ISSUER: &str = "https://nras.attestation.nvidia.com";
pub const NVIDIA_NRAS_CLAIMS_VERSION: &str = "3.0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaGpuAttestationVerificationRequest<'a> {
    pub evidence: &'a NvidiaGpuAttestationEvidence,
    pub expected_nonce: &'a str,
    pub expected_tee: GpuTeeKind,
    pub provider: &'a str,
    pub route_id: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGpuAttestation {
    pub tee: GpuTeeKind,
    pub nonce: String,
    pub attestation_format: String,
    pub verifier: String,
}

impl VerifiedGpuAttestation {
    pub fn nvidia_cc(
        nonce: impl Into<String>,
        attestation_format: impl Into<String>,
        verifier: impl Into<String>,
    ) -> Self {
        Self {
            tee: GpuTeeKind::NvidiaCc,
            nonce: nonce.into(),
            attestation_format: attestation_format.into(),
            verifier: verifier.into(),
        }
    }
}

pub trait GpuAttestationVerifier: Send + Sync {
    fn verify_nvidia_gpu_attestation(
        &self,
        request: &NvidiaGpuAttestationVerificationRequest<'_>,
    ) -> Result<VerifiedGpuAttestation>;
}

#[derive(Clone, Debug, Default)]
pub struct FailClosedGpuAttestationVerifier;

impl GpuAttestationVerifier for FailClosedGpuAttestationVerifier {
    fn verify_nvidia_gpu_attestation(
        &self,
        _request: &NvidiaGpuAttestationVerificationRequest<'_>,
    ) -> Result<VerifiedGpuAttestation> {
        Err(AttestationError::InvalidEvidence(
            "NVIDIA GPU attestation verification backend is not configured".into(),
        ))
    }
}

#[derive(Clone, Debug)]
pub struct NvidiaNrasJwtVerifier {
    jwks: Value,
    issuer: String,
    required_claims_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedNvidiaNrasJwt {
    pub nonce: String,
    pub issuer: String,
    /// The `kid` of the JWKS key that verified the token.
    pub key_id: String,
    pub claims_version: Option<String>,
}

/// One GPU whose detached NRAS token passed every appraisal check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedNvidiaGpu {
    /// Submodule name NRAS assigned, e.g. `GPU-0`.
    pub module: String,
    /// Device identity; unique within one attestation.
    pub ueid: String,
    pub hardware_model: Option<String>,
    pub driver_version: Option<String>,
    pub vbios_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Boolean per-GPU claims NRAS must report as `true`.
const REQUIRED_GPU_CLAIMS: [&str; 16] = [
    "x-nvidia-gpu-arch-check",
    "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
    "x-nvidia-gpu-attestation-report-parsed",
    "x-nvidia-gpu-attestation-report-nonce-match",
    "x-nvidia-gpu-attestation-report-signature-verified",
    "x-nvidia-gpu-driver-rim-fetched",
    "x-nvidia-gpu-driver-rim-schema-validated",
    "x-nvidia-gpu-driver-rim-signature-verified",
    "x-nvidia-gpu-driver-rim-version-match",
    "x-nvidia-gpu-driver-rim-measurements-available",
    "x-nvidia-gpu-vbios-rim-fetched",
    "x-nvidia-gpu-vbios-rim-schema-validated",
    "x-nvidia-gpu-vbios-rim-signature-verified",
    "x-nvidia-gpu-vbios-rim-version-match",
    "x-nvidia-gpu-vbios-rim-measurements-available",
    "x-nvidia-gpu-vbios-index-no-conflict",
];

/// Per-GPU certificate chains NRAS must report as valid and unrevoked.
const REQUIRED_GPU_CERT_CHAINS: [&str; 3] = [
    "x-nvidia-gpu-attestation-report-cert-chain",
    "x-nvidia-gpu-driver-rim-cert-chain",
    "x-nvidia-gpu-vbios-rim-cert-chain",
];

impl NvidiaNrasJwtVerifier {
    pub fn from_jwks_json(jwks_json: &str) -> Result<Self> {
        Self::from_jwks_json_with_issuer(jwks_json, NVIDIA_NRAS_ISSUER)
    }

    pub fn from_jwks_json_with_issuer(jwks_json: &str, issuer: impl Into<String>) -> Result<Self> {
        Self::from_jwks_json_with_issuer_and_claims_version(
            jwks_json,
            issuer,
            NVIDIA_NRAS_CLAIMS_VERSION,
        )
    }

    pub fn from_jwks_json_with_issuer_and_claims_version(
        jwks_json: &str,
        issuer: impl Into<String>,
        required_claims_version: impl Into<String>,
    ) -> Result<Self> {
        let jwks: Value = serde_json::from_str(jwks_json)?;
        validate_jwks_shape(&jwks)?;
        let required_claims_version = required_claims_version.into();
        if required_claims_version.trim().is_empty() {
            return Err(AttestationError::InvalidEvidence(
                "required NRAS claims version is empty".into(),
            ));
        }
        Ok(Self {
            jwks,
            issuer: issuer.into(),
            required_claims_version,
        })
    }

    /// Whether the JWKS this verifier holds has a key named `kid`.
    ///
    /// NRAS rotates its signing key; a caller that caches a verifier can use
    /// this to tell a token signed by a newer key from one that is invalid.
    pub fn has_key(&self, kid: &str) -> bool {
        select_jwk(&self.jwks, kid).is_ok()
    }

    /// Verify the overall NRAS token only. This is not GPU attestation.
    ///
    /// The overall token carries NRAS's aggregate result. It does not by
    /// itself show secure boot, debug status or certificate revocation for
    /// any GPU, and a token that names no GPU at all passes; use
    /// [`Self::verify_detached_tokens`] to appraise the GPUs.
    pub fn verify_token(&self, token: &str, expected_nonce: &str) -> Result<VerifiedNvidiaNrasJwt> {
        self.verify_overall(token, expected_nonce, unix_now_secs()?)
            .map(|(verified, _)| verified)
    }

    /// Verify the overall NRAS token and every detached per-GPU token.
    ///
    /// `gpu_tokens` maps each submodule name (`GPU-0`, ...) to its JWT, as
    /// NRAS returns them beside the overall token. The set must equal the
    /// overall token's `submods`, each JWT must hash to the digest the
    /// overall token signs, and every GPU must pass the per-GPU appraisal.
    pub fn verify_detached_tokens(
        &self,
        token: &str,
        gpu_tokens: &BTreeMap<String, String>,
        expected_nonce: &str,
    ) -> Result<(VerifiedNvidiaNrasJwt, Vec<VerifiedNvidiaGpu>)> {
        self.verify_detached_tokens_at(token, gpu_tokens, expected_nonce, unix_now_secs()?)
    }

    fn verify_detached_tokens_at(
        &self,
        token: &str,
        gpu_tokens: &BTreeMap<String, String>,
        expected_nonce: &str,
        now_secs: u64,
    ) -> Result<(VerifiedNvidiaNrasJwt, Vec<VerifiedNvidiaGpu>)> {
        let (verified, claims) = self.verify_overall(token, expected_nonce, now_secs)?;
        let gpus = verify_gpu_tokens(
            &claims,
            gpu_tokens,
            &self.jwks,
            expected_nonce,
            &self.issuer,
            now_secs,
        )?;
        Ok((verified, gpus))
    }

    fn verify_overall(
        &self,
        token: &str,
        expected_nonce: &str,
        now_secs: u64,
    ) -> Result<(VerifiedNvidiaNrasJwt, Value)> {
        verify_nvidia_nras_jwt_with_jwks(
            token,
            &self.jwks,
            expected_nonce,
            &self.issuer,
            &self.required_claims_version,
            now_secs,
        )
    }
}

impl GpuAttestationVerifier for NvidiaNrasJwtVerifier {
    fn verify_nvidia_gpu_attestation(
        &self,
        request: &NvidiaGpuAttestationVerificationRequest<'_>,
    ) -> Result<VerifiedGpuAttestation> {
        if request.expected_tee != GpuTeeKind::NvidiaCc {
            return Err(AttestationError::InvalidEvidence(
                "NVIDIA NRAS verifier can only verify nvidia_cc GPU TEE evidence".into(),
            ));
        }
        let token = request.evidence.nras_token.as_deref().ok_or_else(|| {
            AttestationError::InvalidEvidence(
                "NVIDIA GPU attestation evidence is missing NRAS token".into(),
            )
        })?;
        let gpu_tokens = request.evidence.nras_gpu_tokens.as_ref().ok_or_else(|| {
            AttestationError::InvalidEvidence(
                "NVIDIA GPU attestation evidence is missing the per-GPU NRAS tokens".into(),
            )
        })?;
        let (verified, _gpus) =
            self.verify_detached_tokens(token, gpu_tokens, request.expected_nonce)?;
        Ok(VerifiedGpuAttestation::nvidia_cc(
            verified.nonce,
            request.evidence.attestation_format.clone(),
            format!("nvidia-nras-jwt:{}", verified.key_id),
        ))
    }
}

/// The `kid` a compact NRAS JWT names in its header, without verifying it.
pub fn nras_token_key_id(token: &str) -> Option<String> {
    let header = base64url_decode(token.split('.').next()?, "JWT header").ok()?;
    let header: Value = serde_json::from_slice(&header).ok()?;
    header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|kid| !kid.is_empty())
        .map(str::to_owned)
}

/// Verify an overall NRAS token against a JWKS. This is not GPU attestation:
/// see [`NvidiaNrasJwtVerifier::verify_token`].
pub fn verify_nvidia_nras_jwt_with_jwks_json(
    token: &str,
    jwks_json: &str,
    expected_nonce: &str,
) -> Result<VerifiedNvidiaNrasJwt> {
    let verifier = NvidiaNrasJwtVerifier::from_jwks_json(jwks_json)?;
    verifier.verify_token(token, expected_nonce)
}

fn verify_nvidia_nras_jwt_with_jwks(
    token: &str,
    jwks: &Value,
    expected_nonce: &str,
    expected_issuer: &str,
    expected_claims_version: &str,
    now_secs: u64,
) -> Result<(VerifiedNvidiaNrasJwt, Value)> {
    let (key_id, claims) = verify_jwt_signature(token, jwks)?;
    let issuer = string_claim(&claims, "iss")?;
    if issuer != expected_issuer {
        return Err(AttestationError::InvalidEvidence(format!(
            "NRAS JWT issuer {issuer} does not match expected issuer {expected_issuer}"
        )));
    }
    let nonce = string_claim(&claims, "eat_nonce")?;
    if nonce != expected_nonce {
        return Err(AttestationError::InvalidEvidence(
            "NRAS JWT nonce does not match expected nonce".into(),
        ));
    }
    let claims_version = string_claim(&claims, "x-nvidia-ver")?;
    if claims_version != expected_claims_version {
        return Err(AttestationError::InvalidEvidence(format!(
            "NRAS JWT claims version {claims_version} does not match requested version {expected_claims_version}"
        )));
    }
    let overall = claims
        .get("x-nvidia-overall-att-result")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            AttestationError::InvalidEvidence(
                "NRAS JWT missing x-nvidia-overall-att-result boolean claim".into(),
            )
        })?;
    if !overall {
        return Err(AttestationError::InvalidEvidence(
            "NRAS JWT overall attestation result is false".into(),
        ));
    }
    validate_time_claims(&claims, now_secs)?;

    let verified = VerifiedNvidiaNrasJwt {
        nonce: nonce.into(),
        issuer: issuer.into(),
        key_id,
        claims_version: Some(claims_version.to_owned()),
    };
    Ok((verified, claims))
}

/// Verify a compact ES384 JWT against the JWKS and return its key id and claims.
fn verify_jwt_signature(token: &str, jwks: &Value) -> Result<(String, Value)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AttestationError::InvalidEvidence(
            "NRAS token is not a compact JWT".into(),
        ));
    }
    let header_bytes = base64url_decode(parts[0], "JWT header")?;
    let claims_bytes = base64url_decode(parts[1], "JWT claims")?;
    let signature = base64url_decode(parts[2], "JWT signature")?;
    if signature.len() != 96 {
        return Err(AttestationError::InvalidEvidence(format!(
            "NRAS ES384 signature has wrong size: {} bytes",
            signature.len()
        )));
    }

    let header: JwtHeader = serde_json::from_slice(&header_bytes)?;
    if header.alg != "ES384" {
        return Err(AttestationError::InvalidEvidence(format!(
            "unsupported NRAS JWT alg {}",
            header.alg
        )));
    }
    let key_id = header.kid.filter(|kid| !kid.is_empty()).ok_or_else(|| {
        AttestationError::InvalidEvidence("NRAS JWT header is missing kid".into())
    })?;
    let jwk = select_jwk(jwks, &key_id)?;
    let public_key = p384_public_key_from_jwk(jwk)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, public_key)
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| AttestationError::InvalidEvidence("NRAS JWT signature is invalid".into()))?;
    Ok((key_id, serde_json::from_slice(&claims_bytes)?))
}

/// Appraise the detached per-GPU tokens against the verified overall claims.
fn verify_gpu_tokens(
    overall_claims: &Value,
    gpu_tokens: &BTreeMap<String, String>,
    jwks: &Value,
    expected_nonce: &str,
    expected_issuer: &str,
    now_secs: u64,
) -> Result<Vec<VerifiedNvidiaGpu>> {
    let submods = overall_claims
        .get("submods")
        .and_then(Value::as_object)
        .filter(|submods| !submods.is_empty())
        .ok_or_else(|| {
            AttestationError::InvalidEvidence("NRAS overall token attests no GPU submodules".into())
        })?;
    let declared: BTreeSet<&str> = submods.keys().map(String::as_str).collect();
    let detached: BTreeSet<&str> = gpu_tokens.keys().map(String::as_str).collect();
    if declared != detached {
        return Err(AttestationError::InvalidEvidence(
            "NRAS per-GPU tokens do not match the submodules the overall token signs".into(),
        ));
    }
    let mut gpus = Vec::with_capacity(gpu_tokens.len());
    let mut identities = BTreeSet::new();
    for (module, token) in gpu_tokens {
        let fail = |reason: String| {
            AttestationError::InvalidEvidence(format!("NRAS {module} token: {reason}"))
        };
        let expected_digest = submodule_sha256(&submods[module])
            .ok_or_else(|| fail("overall token carries no SHA-256 digest for it".into()))?;
        let actual_digest = crate::sha256_digest(token.as_bytes());
        if !actual_digest
            .trim_start_matches("sha256:")
            .eq_ignore_ascii_case(expected_digest)
        {
            return Err(fail(
                "does not match the digest the overall token signs".into(),
            ));
        }
        let (_, claims) =
            verify_jwt_signature(token, jwks).map_err(|error| fail(error.to_string()))?;
        let ueid = appraise_gpu_claims(&claims, expected_nonce, expected_issuer, now_secs)
            .map_err(&fail)?;
        if !identities.insert(ueid.clone()) {
            return Err(fail("repeats another GPU's device identity".into()));
        }
        gpus.push(VerifiedNvidiaGpu {
            module: module.clone(),
            ueid,
            hardware_model: optional_text(&claims, "hwmodel"),
            driver_version: optional_text(&claims, "x-nvidia-gpu-driver-version"),
            vbios_version: optional_text(&claims, "x-nvidia-gpu-vbios-version"),
        });
    }
    Ok(gpus)
}

/// Check one GPU's signed claims; returns its device identity.
fn appraise_gpu_claims(
    claims: &Value,
    expected_nonce: &str,
    expected_issuer: &str,
    now_secs: u64,
) -> std::result::Result<String, String> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("iss") != Some(expected_issuer) {
        return Err("issuer is not the expected NRAS issuer".into());
    }
    if text("eat_nonce") != Some(expected_nonce) {
        return Err("eat_nonce does not match the expected nonce".into());
    }
    validate_time_claims(claims, now_secs).map_err(|error| error.to_string())?;
    if text("measres") != Some("success") {
        return Err("measres is not success".into());
    }
    for name in REQUIRED_GPU_CLAIMS {
        if claims.get(name).and_then(Value::as_bool) != Some(true) {
            return Err(format!("{name} is not true"));
        }
    }
    for name in REQUIRED_GPU_CERT_CHAINS {
        let chain = claims
            .get(name)
            .filter(|chain| chain.is_object())
            .ok_or_else(|| format!("{name} is missing"))?;
        let flag = |key: &str| chain.get(key).and_then(Value::as_bool) == Some(true);
        if chain.get("x-nvidia-cert-status").and_then(Value::as_str) != Some("valid")
            || chain
                .get("x-nvidia-cert-ocsp-status")
                .and_then(Value::as_str)
                != Some("good")
            || !flag("x-nvidia-cert-ocsp-nonce-matches")
            || !flag("x-nvidia-cert-ocsp-response-valid")
            || chain
                .get("x-nvidia-cert-revocation-reason")
                .is_some_and(|reason| !reason.is_null())
        {
            return Err(format!("{name} is not valid and unrevoked"));
        }
    }
    if claims.get("secboot").and_then(Value::as_bool) != Some(true) {
        return Err("secure boot is not enabled".into());
    }
    if !text("dbgstat").is_some_and(|status| status.eq_ignore_ascii_case("disabled")) {
        return Err("debug status is not disabled".into());
    }
    if claims
        .get("x-nvidia-attestation-warning")
        .is_some_and(|warning| !warning.is_null())
    {
        return Err("carries an attestation warning".into());
    }
    if claims
        .get("x-nvidia-mismatch-measurement-records")
        .is_some_and(|records| !records.is_null() && !records.as_array().is_some_and(Vec::is_empty))
    {
        return Err("carries mismatched measurement records".into());
    }
    let ueid = text("ueid")
        .filter(|ueid| !ueid.is_empty())
        .ok_or("has no device identity (ueid)")?;
    Ok(ueid.to_owned())
}

fn optional_text(claims: &Value, name: &str) -> Option<String> {
    claims.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// The hex digest of a `["DIGEST", ["SHA-256", <hex>]]` submodule entry.
fn submodule_sha256(entry: &Value) -> Option<&str> {
    let entry = entry.as_array().filter(|entry| entry.len() == 2)?;
    if entry[0].as_str()? != "DIGEST" {
        return None;
    }
    let digest = entry[1].as_array().filter(|digest| digest.len() == 2)?;
    if digest[0].as_str()? != "SHA-256" {
        return None;
    }
    digest[1].as_str().filter(|hex| hex.len() == 64)
}

fn validate_jwks_shape(jwks: &Value) -> Result<()> {
    let keys = jwks.get("keys").and_then(Value::as_array).ok_or_else(|| {
        AttestationError::InvalidEvidence("NRAS JWKS is missing keys array".into())
    })?;
    if keys.is_empty() {
        return Err(AttestationError::InvalidEvidence(
            "NRAS JWKS has no keys".into(),
        ));
    }
    Ok(())
}

fn select_jwk<'a>(jwks: &'a Value, kid: &str) -> Result<&'a Value> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| AttestationError::InvalidEvidence("NRAS JWKS has no keys".into()))?;
    let mut matching = keys
        .iter()
        .filter(|key| key.get("kid").and_then(Value::as_str) == Some(kid));
    match (matching.next(), matching.next()) {
        (Some(key), None) => Ok(key),
        (None, _) => Err(AttestationError::InvalidEvidence(format!(
            "NRAS JWKS has no key for kid {kid}"
        ))),
        (Some(_), Some(_)) => Err(AttestationError::InvalidEvidence(format!(
            "NRAS JWKS has more than one key for kid {kid}"
        ))),
    }
}

fn p384_public_key_from_jwk(jwk: &Value) -> Result<Vec<u8>> {
    if jwk.get("kty").and_then(Value::as_str) != Some("EC") {
        return Err(AttestationError::InvalidEvidence(
            "NRAS JWK is not an EC key".into(),
        ));
    }
    if jwk.get("crv").and_then(Value::as_str) != Some("P-384") {
        return Err(AttestationError::InvalidEvidence(
            "NRAS JWK is not a P-384 key".into(),
        ));
    }
    if let Some(alg) = jwk.get("alg").and_then(Value::as_str) {
        if alg != "ES384" {
            return Err(AttestationError::InvalidEvidence(format!(
                "NRAS JWK alg {alg} is not ES384"
            )));
        }
    }
    if jwk.get("use").is_some_and(|usage| usage != "sig") {
        return Err(AttestationError::InvalidEvidence(
            "NRAS JWK is not a signing key".into(),
        ));
    }
    let x = base64url_decode(string_claim(jwk, "x")?, "JWK x coordinate")?;
    let y = base64url_decode(string_claim(jwk, "y")?, "JWK y coordinate")?;
    if x.len() != 48 || y.len() != 48 {
        return Err(AttestationError::InvalidEvidence(
            "NRAS P-384 JWK coordinates must be 48 bytes".into(),
        ));
    }
    let mut public_key = Vec::with_capacity(97);
    public_key.push(0x04);
    public_key.extend_from_slice(&x);
    public_key.extend_from_slice(&y);
    Ok(public_key)
}

fn string_claim<'a>(claims: &'a Value, name: &str) -> Result<&'a str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AttestationError::InvalidEvidence(format!("NRAS JWT missing {name} claim")))
}

/// How far ahead of the verifier's clock a token's `nbf` or `iat` may lie.
///
/// NRAS stamps both with the second it issued the token, and the SDK verifies
/// it within the same second or two, so a verifier clock that runs slightly
/// behind would otherwise refuse every token. The token is bound to a fresh
/// nonce, so the tolerance does not make one reusable. Expiry gets none.
const NRAS_FUTURE_SKEW_SECS: u64 = 60;

/// Validate `exp` (required), `nbf` and `iat` against `now_secs`.
///
/// A token without an expiry would live forever. `nbf` and `iat` are checked
/// when present, with [`NRAS_FUTURE_SKEW_SECS`] of tolerance.
fn validate_time_claims(claims: &Value, now_secs: u64) -> Result<()> {
    let time_claim = |name: &str| -> Result<Option<u64>> {
        match claims.get(name) {
            None => Ok(None),
            Some(claim) => claim.as_u64().map(Some).ok_or_else(|| {
                AttestationError::InvalidEvidence(format!(
                    "NRAS JWT {name} claim is not an integer"
                ))
            }),
        }
    };
    let exp = time_claim("exp")?
        .ok_or_else(|| AttestationError::InvalidEvidence("NRAS JWT missing exp claim".into()))?;
    for name in ["nbf", "iat"] {
        if let Some(claim) = time_claim(name)? {
            if claim > now_secs.saturating_add(NRAS_FUTURE_SKEW_SECS) {
                return Err(AttestationError::InvalidEvidence(format!(
                    "NRAS JWT {name} claim is not valid at current time"
                )));
            }
        }
    }
    if exp <= now_secs {
        return Err(AttestationError::InvalidEvidence(
            "NRAS JWT exp claim is not valid at current time".into(),
        ));
    }
    Ok(())
}

fn unix_now_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| {
            AttestationError::InvalidEvidence(format!("system time is before UNIX epoch: {error}"))
        })
}

fn base64url_decode(value: &str, field: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).map_err(|error| {
        AttestationError::InvalidEvidence(format!("{field} is not base64url: {error}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
    use serde_json::json;

    #[test]
    fn nvidia_nras_jwt_verifier_accepts_es384_token_with_matching_nonce() {
        let fixture = SignedNrasTokenFixture::new(true);
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();

        let verified = verifier
            .verify_token(&fixture.token, &fixture.nonce)
            .unwrap();

        assert_eq!(verified.nonce, fixture.nonce);
        assert_eq!(verified.issuer, NVIDIA_NRAS_ISSUER);
        assert_eq!(verified.key_id, "nras-test-key");
        assert_eq!(
            verified.claims_version.as_deref(),
            Some(NVIDIA_NRAS_CLAIMS_VERSION)
        );
    }

    #[test]
    fn nvidia_nras_jwt_verifier_rejects_unrequested_claims_version() {
        let fixture = SignedNrasTokenFixture::new_with_claims_version(true, "2.0");
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();

        let error = verifier
            .verify_token(&fixture.token, &fixture.nonce)
            .unwrap_err();

        assert!(error.to_string().contains("claims version"));
    }

    #[test]
    fn nvidia_nras_jwt_verifier_rejects_wrong_nonce() {
        let fixture = SignedNrasTokenFixture::new(true);
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();

        let error = verifier
            .verify_token(&fixture.token, &"44".repeat(32))
            .unwrap_err();

        assert!(error.to_string().contains("nonce"));
    }

    #[test]
    fn nvidia_nras_jwt_verifier_rejects_missing_exp_claim() {
        let fixture = SignedNrasTokenFixture::new_without_exp();
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();

        let error = verifier
            .verify_token(&fixture.token, &fixture.nonce)
            .unwrap_err();

        assert!(error.to_string().contains("exp claim"));
    }

    #[test]
    fn nvidia_nras_jwt_verifier_rejects_failed_overall_result() {
        let fixture = SignedNrasTokenFixture::new(false);
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();

        let error = verifier
            .verify_token(&fixture.token, &fixture.nonce)
            .unwrap_err();

        assert!(error
            .to_string()
            .contains("overall attestation result is false"));
    }

    #[test]
    fn nvidia_nras_jwt_verifier_rejects_tampered_signature() {
        let mut fixture = SignedNrasTokenFixture::new(true);
        fixture.token.push('x');
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();

        let error = verifier
            .verify_token(&fixture.token, &fixture.nonce)
            .unwrap_err();

        assert!(error.to_string().contains("signature"));
    }

    #[test]
    fn nvidia_nras_jwt_verifier_satisfies_gpu_attestation_trait() {
        let fixture = SignedNrasTokenFixture::new(true);
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();
        let evidence = NvidiaGpuAttestationEvidence {
            schema: NvidiaGpuAttestationEvidence::SCHEMA.into(),
            attestation_format: NvidiaGpuAttestationEvidence::NRAS_GPU_EVIDENCE_V3.into(),
            nonce: fixture.nonce.clone(),
            arch: Some("HOPPER".into()),
            payload_sha256: Some("sha256:nvidia-payload".into()),
            raw_payload_base64: Some("e30".into()),
            nras_token: Some(fixture.token),
            nras_gpu_tokens: Some(fixture.gpu_tokens),
        };

        let verified = verifier
            .verify_nvidia_gpu_attestation(&NvidiaGpuAttestationVerificationRequest {
                evidence: &evidence,
                expected_nonce: &fixture.nonce,
                expected_tee: GpuTeeKind::NvidiaCc,
                provider: "redpill-fixture",
                route_id: "redpill-fixture:gpt-oss-120b:private",
            })
            .unwrap();

        assert_eq!(verified.tee, GpuTeeKind::NvidiaCc);
        assert_eq!(verified.nonce, fixture.nonce);
        assert_eq!(
            verified.attestation_format,
            NvidiaGpuAttestationEvidence::NRAS_GPU_EVIDENCE_V3
        );
        assert_eq!(verified.verifier, "nvidia-nras-jwt:nras-test-key");
    }

    #[test]
    fn gpu_attestation_requires_the_per_gpu_tokens() {
        let fixture = SignedNrasTokenFixture::new(true);
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&fixture.jwks.to_string()).unwrap();
        let mut evidence = NvidiaGpuAttestationEvidence {
            schema: NvidiaGpuAttestationEvidence::SCHEMA.into(),
            attestation_format: NvidiaGpuAttestationEvidence::NRAS_GPU_EVIDENCE_V3.into(),
            nonce: fixture.nonce.clone(),
            arch: None,
            payload_sha256: None,
            raw_payload_base64: None,
            nras_token: Some(fixture.token.clone()),
            nras_gpu_tokens: None,
        };
        let verify = |evidence: &NvidiaGpuAttestationEvidence| {
            verifier.verify_nvidia_gpu_attestation(&NvidiaGpuAttestationVerificationRequest {
                evidence,
                expected_nonce: &fixture.nonce,
                expected_tee: GpuTeeKind::NvidiaCc,
                provider: "p",
                route_id: "r",
            })
        };
        let error = verify(&evidence).unwrap_err().to_string();
        assert!(error.contains("per-GPU NRAS tokens"), "{error}");
        evidence.nras_gpu_tokens = Some(BTreeMap::new());
        assert!(verify(&evidence).is_err());
        evidence.nras_gpu_tokens = Some(fixture.gpu_tokens.clone());
        assert!(verify(&evidence).is_ok());
    }

    /// Verify a detached EAT built from `gpus` (module name, claims).
    fn detached(gpus: &[(&str, Value)]) -> Result<Vec<VerifiedNvidiaGpu>> {
        let signer = Signer::new();
        let gpu_tokens: BTreeMap<String, String> = gpus
            .iter()
            .map(|(module, claims)| ((*module).to_owned(), signer.sign(claims)))
            .collect();
        let token = signer.sign(&overall_claims(&gpu_tokens));
        detached_tokens(&signer, &token, &gpu_tokens)
    }

    fn detached_tokens(
        signer: &Signer,
        token: &str,
        gpu_tokens: &BTreeMap<String, String>,
    ) -> Result<Vec<VerifiedNvidiaGpu>> {
        NvidiaNrasJwtVerifier::from_jwks_json(&signer.jwks.to_string())
            .unwrap()
            .verify_detached_tokens_at(token, gpu_tokens, &nonce(), NOW)
            .map(|(_, gpus)| gpus)
    }

    fn gpu_with(change: impl FnOnce(&mut Value)) -> Value {
        let mut claims = good_gpu_claims("ueid-0");
        change(&mut claims);
        claims
    }

    #[test]
    fn accepts_detached_tokens_for_every_gpu() {
        let gpus = detached(&[
            ("GPU-0", good_gpu_claims("ueid-0")),
            ("GPU-1", good_gpu_claims("ueid-1")),
        ])
        .unwrap();
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[1].module, "GPU-1");
        assert_eq!(gpus[1].ueid, "ueid-1");
        assert_eq!(gpus[0].hardware_model.as_deref(), Some("GH100"));
    }

    #[test]
    fn rejects_a_gpu_that_fails_any_appraisal_claim() {
        type Change = Box<dyn FnOnce(&mut Value)>;
        let mut cases: Vec<(&str, Change)> = vec![
            ("measres", Box::new(|c| c["measres"] = json!("fail"))),
            ("secure boot", Box::new(|c| c["secboot"] = json!(false))),
            (
                "secure boot",
                Box::new(|c| drop(c.as_object_mut().unwrap().remove("secboot"))),
            ),
            (
                "debug status",
                Box::new(|c| c["dbgstat"] = json!("enabled")),
            ),
            (
                "debug status",
                Box::new(|c| drop(c.as_object_mut().unwrap().remove("dbgstat"))),
            ),
            (
                "eat_nonce",
                Box::new(|c| c["eat_nonce"] = json!("44".repeat(32))),
            ),
            (
                "issuer",
                Box::new(|c| c["iss"] = json!("https://example.invalid")),
            ),
            (
                "issuer",
                Box::new(|c| drop(c.as_object_mut().unwrap().remove("iss"))),
            ),
            (
                "ueid",
                Box::new(|c| drop(c.as_object_mut().unwrap().remove("ueid"))),
            ),
            (
                "warning",
                Box::new(|c| c["x-nvidia-attestation-warning"] = json!("w")),
            ),
            (
                "mismatched measurement",
                Box::new(|c| c["x-nvidia-mismatch-measurement-records"] = json!([{"index": 1}])),
            ),
            ("exp claim", Box::new(|c| c["exp"] = json!(NOW))),
            (
                "exp claim",
                Box::new(|c| drop(c.as_object_mut().unwrap().remove("exp"))),
            ),
            ("iat claim", Box::new(|c| c["iat"] = json!(NOW + 61))),
            ("nbf claim", Box::new(|c| c["nbf"] = json!(NOW + 61))),
        ];
        for name in REQUIRED_GPU_CLAIMS {
            cases.push((name, Box::new(move |c| c[name] = json!(false))));
            cases.push((
                name,
                Box::new(move |c| drop(c.as_object_mut().unwrap().remove(name))),
            ));
        }
        for name in REQUIRED_GPU_CERT_CHAINS {
            cases.push((
                name,
                Box::new(move |c| drop(c.as_object_mut().unwrap().remove(name))),
            ));
            cases.push((
                name,
                Box::new(move |c| c[name]["x-nvidia-cert-status"] = json!("revoked")),
            ));
            cases.push((
                name,
                Box::new(move |c| c[name]["x-nvidia-cert-ocsp-status"] = json!("unknown")),
            ));
            cases.push((
                name,
                Box::new(move |c| c[name]["x-nvidia-cert-ocsp-nonce-matches"] = json!(false)),
            ));
            cases.push((
                name,
                Box::new(move |c| c[name]["x-nvidia-cert-ocsp-response-valid"] = json!(false)),
            ));
            cases.push((
                name,
                Box::new(move |c| {
                    c[name]["x-nvidia-cert-revocation-reason"] = json!("keyCompromise")
                }),
            ));
        }
        for (needle, change) in cases {
            // The failing GPU sits beside a good one: one bad GPU fails all.
            let error = detached(&[
                ("GPU-0", gpu_with(change)),
                ("GPU-1", good_gpu_claims("ueid-1")),
            ])
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("GPU-0") && error.contains(needle),
                "{needle}: {error}"
            );
        }
        // An empty mismatch list and a null warning are not findings.
        detached(&[(
            "GPU-0",
            gpu_with(|c| {
                c["x-nvidia-mismatch-measurement-records"] = json!([]);
                c["x-nvidia-attestation-warning"] = Value::Null;
            }),
        )])
        .unwrap();
    }

    #[test]
    fn rejects_duplicate_device_identities() {
        let error = detached(&[
            ("GPU-0", good_gpu_claims("same")),
            ("GPU-1", good_gpu_claims("same")),
        ])
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("repeats another GPU's device identity"),
            "{error}"
        );
    }

    #[test]
    fn per_gpu_tokens_must_be_exactly_the_set_the_overall_token_signs() {
        let signer = Signer::new();
        let gpu_tokens: BTreeMap<String, String> = [("GPU-0", "ueid-0"), ("GPU-1", "ueid-1")]
            .into_iter()
            .map(|(module, ueid)| (module.to_owned(), signer.sign(&good_gpu_claims(ueid))))
            .collect();
        let token = signer.sign(&overall_claims(&gpu_tokens));
        assert!(detached_tokens(&signer, &token, &gpu_tokens).is_ok());

        // A dropped, an added, and a renamed GPU token.
        let mut dropped = gpu_tokens.clone();
        dropped.remove("GPU-1");
        assert!(detached_tokens(&signer, &token, &dropped).is_err());
        let mut added = gpu_tokens.clone();
        added.insert("GPU-2".into(), signer.sign(&good_gpu_claims("ueid-2")));
        assert!(detached_tokens(&signer, &token, &added).is_err());
        assert!(detached_tokens(&signer, &token, &BTreeMap::new()).is_err());

        // A validly signed token that is not the one the overall token hashed.
        let mut swapped = gpu_tokens.clone();
        swapped.insert("GPU-1".into(), signer.sign(&good_gpu_claims("ueid-9")));
        let error = detached_tokens(&signer, &token, &swapped)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not match the digest"), "{error}");

        // The right digest over a token signed by another key.
        let other = Signer::new();
        let mut forged = gpu_tokens.clone();
        forged.insert("GPU-1".into(), other.sign(&good_gpu_claims("ueid-1")));
        let token = signer.sign(&overall_claims(&forged));
        let error = detached_tokens(&signer, &token, &forged)
            .unwrap_err()
            .to_string();
        assert!(error.contains("signature is invalid"), "{error}");

        // An overall token with no, empty, or malformed submodules.
        for submods in [Value::Null, json!({}), json!({"GPU-0": "digest"})] {
            let mut claims = overall_claims(&gpu_tokens);
            claims["submods"] = submods;
            let token = signer.sign(&claims);
            let only: BTreeMap<String, String> = gpu_tokens
                .iter()
                .filter(|(module, _)| *module == "GPU-0")
                .map(|(module, token)| (module.clone(), token.clone()))
                .collect();
            assert!(detached_tokens(&signer, &token, &only).is_err());
        }
    }

    #[test]
    fn jwt_key_selection_is_strict() {
        let signer = Signer::new();
        let claims = overall_claims(&BTreeMap::new());
        let verify = |token: &str, jwks: &Value| {
            NvidiaNrasJwtVerifier::from_jwks_json(&jwks.to_string())
                .unwrap()
                .verify_overall(token, &nonce(), NOW)
        };
        let token = signer.sign(&claims);
        assert!(verify(&token, &signer.jwks).is_ok());

        // A token that names no key is refused even when the JWKS has one key.
        let unnamed = signer.sign_with_header(&json!({"alg": "ES384"}), &claims);
        let error = verify(&unnamed, &signer.jwks).unwrap_err().to_string();
        assert!(error.contains("missing kid"), "{error}");

        let mut ambiguous = signer.jwks.clone();
        let key = ambiguous["keys"][0].clone();
        ambiguous["keys"].as_array_mut().unwrap().push(key);
        let error = verify(&token, &ambiguous).unwrap_err().to_string();
        assert!(error.contains("more than one key"), "{error}");

        let mut encryption = signer.jwks.clone();
        encryption["keys"][0]["use"] = json!("enc");
        let error = verify(&token, &encryption).unwrap_err().to_string();
        assert!(error.contains("not a signing key"), "{error}");
        encryption["keys"][0]["use"] = json!("sig");
        assert!(verify(&token, &encryption).is_ok());
    }

    #[test]
    fn overall_token_time_claims_are_checked_against_the_given_time() {
        let signer = Signer::new();
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(&signer.jwks.to_string()).unwrap();
        let token = signer.sign(&overall_claims(&BTreeMap::new()));
        assert!(verifier.verify_overall(&token, &nonce(), NOW).is_ok());
        // The token's iat and nbf are NOW - 60. A verifier clock up to
        // NRAS_FUTURE_SKEW_SECS behind the issuer still accepts it.
        let issued = NOW - 60;
        assert!(verifier
            .verify_overall(&token, &nonce(), issued - NRAS_FUTURE_SKEW_SECS)
            .is_ok());
        assert!(verifier
            .verify_overall(&token, &nonce(), issued - NRAS_FUTURE_SKEW_SECS - 1)
            .is_err());
        // Expiry has no tolerance.
        assert!(verifier
            .verify_overall(&token, &nonce(), NOW + 3599)
            .is_ok());
        assert!(verifier
            .verify_overall(&token, &nonce(), NOW + 3600)
            .is_err());
        for name in ["iat", "nbf"] {
            let mut future = overall_claims(&BTreeMap::new());
            future[name] = json!(NOW + NRAS_FUTURE_SKEW_SECS + 1);
            let token = signer.sign(&future);
            assert!(verifier.verify_overall(&token, &nonce(), NOW).is_err());
        }
        assert!(verifier.has_key("nras-test-key"));
        assert!(!verifier.has_key("another-key"));
        assert_eq!(nras_token_key_id(&token).as_deref(), Some("nras-test-key"));
        assert_eq!(nras_token_key_id("not-a-jwt"), None);
    }

    // A live NRAS v4 detached EAT for eight GPUs with the NVIDIA JWKS key that
    // signed it, captured 2026-10-17. Verified at a time inside its validity.
    const CAPTURED_EAT: &str =
        include_str!("../../../fixtures/evidence/nvidia-nras/detached-eat.json");
    const CAPTURED_JWKS: &str = include_str!("../../../fixtures/evidence/nvidia-nras/jwks.json");
    const CAPTURED_NONCE: &str = "0d97a70c8571e9a3e827b3cb2e2af1f874151da9080aab1d70f773665a3e5406";
    const CAPTURED_AT: u64 = 1_792_253_294 + 60;

    fn captured() -> (String, BTreeMap<String, String>) {
        split_response(CAPTURED_EAT)
    }

    fn split_response(response: &str) -> (String, BTreeMap<String, String>) {
        let eat: Value = serde_json::from_str(response).unwrap();
        let token = eat[0][1].as_str().unwrap().to_owned();
        let gpu_tokens = eat[1]
            .as_object()
            .unwrap()
            .iter()
            .map(|(module, token)| (module.clone(), token.as_str().unwrap().to_owned()))
            .collect();
        (token, gpu_tokens)
    }

    #[test]
    fn captured_nras_response_passes_and_fails_closed_when_altered() {
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(CAPTURED_JWKS).unwrap();
        let (token, gpu_tokens) = captured();
        let (overall, gpus) = verifier
            .verify_detached_tokens_at(&token, &gpu_tokens, CAPTURED_NONCE, CAPTURED_AT)
            .unwrap();
        assert_eq!(overall.claims_version.as_deref(), Some("3.0"));
        assert_eq!(gpus.len(), 8);
        assert!(gpus
            .iter()
            .all(|gpu| gpu.hardware_model.as_deref() == Some("GB100")));
        let identities: BTreeSet<&str> = gpus.iter().map(|gpu| gpu.ueid.as_str()).collect();
        assert_eq!(identities.len(), 8);

        let verify = |gpu_tokens: &BTreeMap<String, String>, nonce: &str, now: u64| {
            verifier.verify_detached_tokens_at(&token, gpu_tokens, nonce, now)
        };
        assert!(verify(&gpu_tokens, &"ee".repeat(32), CAPTURED_AT).is_err());
        assert!(verify(&gpu_tokens, CAPTURED_NONCE, CAPTURED_AT + 7200).is_err());
        let mut dropped = gpu_tokens.clone();
        dropped.remove("GPU-7");
        assert!(verify(&dropped, CAPTURED_NONCE, CAPTURED_AT).is_err());
        let mut swapped = gpu_tokens.clone();
        swapped.insert("GPU-7".into(), gpu_tokens["GPU-6"].clone());
        assert!(verify(&swapped, CAPTURED_NONCE, CAPTURED_AT).is_err());
    }

    // The same for an eight-GPU Hopper (H100) host: NEAR AI's public
    // attestation report submitted to NRAS v4 on 2026-12-02. Hopper tokens
    // carry every claim the appraisal requires, the OCSP flags included.
    const HOPPER_EAT: &str =
        include_str!("../../../fixtures/evidence/nvidia-nras/detached-eat-hopper.json");
    const HOPPER_JWKS: &str =
        include_str!("../../../fixtures/evidence/nvidia-nras/jwks-hopper.json");
    const HOPPER_NONCE: &str = "0743ac688f804c801c43ddab256a50c1855ebb8492586c062a14ef107025492b";
    const HOPPER_AT: u64 = 1_796_239_965 + 60;

    #[test]
    fn captured_hopper_response_passes_the_same_appraisal() {
        let verifier = NvidiaNrasJwtVerifier::from_jwks_json(HOPPER_JWKS).unwrap();
        let (token, gpu_tokens) = split_response(HOPPER_EAT);
        let (overall, gpus) = verifier
            .verify_detached_tokens_at(&token, &gpu_tokens, HOPPER_NONCE, HOPPER_AT)
            .unwrap();
        assert_eq!(overall.claims_version.as_deref(), Some("3.0"));
        assert_eq!(gpus.len(), 8);
        assert!(gpus
            .iter()
            .all(|gpu| gpu.hardware_model.as_deref() == Some("GH100")));
        // The Blackwell capture's key does not verify it, and it expires.
        let other = NvidiaNrasJwtVerifier::from_jwks_json(CAPTURED_JWKS).unwrap();
        assert!(other
            .verify_detached_tokens_at(&token, &gpu_tokens, HOPPER_NONCE, HOPPER_AT)
            .is_err());
        assert!(verifier
            .verify_detached_tokens_at(&token, &gpu_tokens, HOPPER_NONCE, HOPPER_AT + 7200)
            .is_err());
    }

    #[test]
    fn per_gpu_tokens_survive_an_evidence_round_trip() {
        let (token, gpu_tokens) = captured();
        let evidence = crate::NvidiaGpuAttestationEvidence {
            schema: crate::NvidiaGpuAttestationEvidence::SCHEMA.into(),
            attestation_format: crate::NvidiaGpuAttestationEvidence::NRAS_GPU_EVIDENCE_V3.into(),
            nonce: CAPTURED_NONCE.into(),
            arch: None,
            payload_sha256: None,
            raw_payload_base64: None,
            nras_token: Some(token),
            nras_gpu_tokens: Some(gpu_tokens.clone()),
        };
        let json = serde_json::to_string(&evidence).unwrap();
        let decoded: crate::NvidiaGpuAttestationEvidence = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.nras_gpu_tokens, Some(gpu_tokens));
        assert_eq!(serde_json::to_string(&decoded).unwrap(), json);
        // Evidence written before the field existed still reads, without it.
        let mut legacy: Value = serde_json::from_str(&json).unwrap();
        legacy.as_object_mut().unwrap().remove("nras_gpu_tokens");
        let decoded: crate::NvidiaGpuAttestationEvidence =
            serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(decoded.nras_gpu_tokens, None);
        assert_eq!(serde_json::to_value(&decoded).unwrap(), legacy);
    }

    const NOW: u64 = 2_000_000_000;

    fn nonce() -> String {
        "33".repeat(32)
    }

    fn good_gpu_claims(ueid: &str) -> Value {
        let chain = json!({
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-nonce-matches": true,
            "x-nvidia-cert-ocsp-response-valid": true,
            "x-nvidia-cert-revocation-reason": null
        });
        let mut claims = json!({
            "iss": NVIDIA_NRAS_ISSUER,
            "eat_nonce": nonce(),
            "nbf": NOW - 60,
            "iat": NOW - 60,
            "exp": NOW + 3600,
            "measres": "success",
            "secboot": true,
            "dbgstat": "disabled",
            "ueid": ueid,
            "hwmodel": "GH100",
            "x-nvidia-attestation-warning": null
        });
        for name in REQUIRED_GPU_CLAIMS {
            claims[name] = json!(true);
        }
        for name in REQUIRED_GPU_CERT_CHAINS {
            claims[name] = chain.clone();
        }
        claims
    }

    fn overall_claims(gpu_tokens: &BTreeMap<String, String>) -> Value {
        let mut claims = json!({
            "iss": NVIDIA_NRAS_ISSUER,
            "sub": "NVIDIA-PLATFORM-ATTESTATION",
            "x-nvidia-ver": NVIDIA_NRAS_CLAIMS_VERSION,
            "x-nvidia-overall-att-result": true,
            "eat_nonce": nonce(),
            "nbf": NOW - 60,
            "iat": NOW - 60,
            "exp": NOW + 3600
        });
        claims["submods"] = submods(gpu_tokens);
        claims
    }

    fn submods(gpu_tokens: &BTreeMap<String, String>) -> Value {
        gpu_tokens
            .iter()
            .map(|(module, token)| {
                let digest = crate::sha256_digest(token.as_bytes());
                (
                    module.clone(),
                    json!(["DIGEST", ["SHA-256", digest.trim_start_matches("sha256:")]]),
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    struct Signer {
        key_pair: EcdsaKeyPair,
        jwks: Value,
    }

    impl Signer {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
            let key_pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            let public_key = key_pair.public_key().as_ref();
            assert_eq!(public_key[0], 0x04);
            let jwks = json!({
                "keys": [{
                    "kty": "EC",
                    "crv": "P-384",
                    "alg": "ES384",
                    "kid": "nras-test-key",
                    "x": URL_SAFE_NO_PAD.encode(&public_key[1..49]),
                    "y": URL_SAFE_NO_PAD.encode(&public_key[49..97])
                }]
            });
            Self { key_pair, jwks }
        }

        fn sign(&self, claims: &Value) -> String {
            self.sign_with_header(
                &json!({"alg": "ES384", "typ": "JWT", "kid": "nras-test-key"}),
                claims,
            )
        }

        fn sign_with_header(&self, header: &Value, claims: &Value) -> String {
            let signing_input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
            );
            let signature = self
                .key_pair
                .sign(&SystemRandom::new(), signing_input.as_bytes())
                .unwrap();
            format!(
                "{signing_input}.{}",
                URL_SAFE_NO_PAD.encode(signature.as_ref())
            )
        }
    }

    struct SignedNrasTokenFixture {
        nonce: String,
        token: String,
        gpu_tokens: BTreeMap<String, String>,
        jwks: Value,
    }

    impl SignedNrasTokenFixture {
        fn new(overall_result: bool) -> Self {
            Self::new_with_claims_version(overall_result, NVIDIA_NRAS_CLAIMS_VERSION)
        }

        fn new_with_claims_version(overall_result: bool, claims_version: &str) -> Self {
            Self::new_with_claims(json!({
                "iss": NVIDIA_NRAS_ISSUER,
                "sub": "nvidia-gpu",
                "x-nvidia-ver": claims_version,
                "x-nvidia-overall-att-result": overall_result,
                "eat_nonce": "33".repeat(32),
                "nbf": 0u64,
                "exp": 4_070_908_800u64
            }))
        }

        fn new_without_exp() -> Self {
            Self::new_with_claims(json!({
                "iss": NVIDIA_NRAS_ISSUER,
                "sub": "nvidia-gpu",
                "x-nvidia-ver": NVIDIA_NRAS_CLAIMS_VERSION,
                "x-nvidia-overall-att-result": true,
                "eat_nonce": "33".repeat(32),
                "nbf": 0u64
            }))
        }

        /// Sign `claims` as the overall token over one attested GPU.
        fn new_with_claims(mut claims: Value) -> Self {
            let signer = Signer::new();
            let mut gpu = good_gpu_claims("ueid-0");
            gpu["nbf"] = json!(0u64);
            gpu["iat"] = json!(0u64);
            gpu["exp"] = json!(4_070_908_800u64);
            let gpu_tokens = BTreeMap::from([("GPU-0".to_owned(), signer.sign(&gpu))]);
            claims["submods"] = submods(&gpu_tokens);
            Self {
                nonce: nonce(),
                token: signer.sign(&claims),
                gpu_tokens,
                jwks: signer.jwks,
            }
        }
    }
}
