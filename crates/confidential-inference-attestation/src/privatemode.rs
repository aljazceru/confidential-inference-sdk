//! Privatemode (Edgeless Contrast) coordinator attestation verifier.
//!
//! The coordinator answers `POST /privatemode/v1/attest` with a Contrast
//! `AttestationResponse`: an AMD SEV-SNP report (as the go-sev-guest
//! `sevsnp.Attestation` protobuf, with the VCEK/ASK/ARK chain embedded), the
//! manifest history, the policy documents, and the coordinator's root and mesh
//! CA certificates. This module verifies that document offline against a
//! caller-pinned manifest digest, the caller's nonce, and the AMD KDS CRL the
//! caller fetched from AMD. It performs no network access: fetching the
//! document and the CRL, pinning the manifest, and checking the `/secret`
//! channel are the caller's job.

use crate::sev_snp::{
    ensure_vcek_validity, hex, le_u32, tcb_at_least, validate_report_version,
    verify_amd_bulletin_tcb, verify_amd_vcek_extensions, verify_genoa_certificate_chain,
    verify_genoa_crl_at, verify_report_reserved_fields, verify_report_signature, CHIP_ID,
    GENOA_ARK_DER_B64, GENOA_ASK_DER_B64, MEASUREMENT, REPORTED_TCB, REPORT_DATA, REPORT_LEN,
};
use crate::{AttestationError, Result};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_cert::der::Decode;

/// Contrast `internal/oid`: raw SEV-SNP report. The TDX sibling is
/// `[1, 3, 9901, 2, 2]`; it and every other value are refused.
const OID_RAW_SNP_REPORT: [u64; 5] = [1, 3, 9901, 2, 1];

// Size bounds. The real document is ~2 MB (nine policy blobs of 100-350 KB);
// the caps below only exist so a hostile coordinator cannot make the verifier
// allocate without limit.
const MAX_DOCUMENT_BYTES: usize = 64 << 20;
const MAX_RAW_ATTESTATION_BYTES: usize = 64 << 10;
const MAX_MANIFESTS: usize = 64;
const MAX_MANIFEST_BYTES: usize = 1 << 20;
const MAX_POLICIES: usize = 256;
const MAX_CA_PEM_BYTES: usize = 64 << 10;
const MAX_SNP_REFERENCE_VALUES: usize = 64;
const MAX_ALLOWED_CHIP_IDS: usize = 4096;
const NONCE_LEN: usize = 32;

// Offsets into the 1184-byte SNP ABI report that `sev_snp` does not name.
const POLICY_OFFSET: usize = 0x08;
const VMPL_OFFSET: usize = 0x30;
const SIGNATURE_ALGO_OFFSET: usize = 0x34;
const CURRENT_TCB: std::ops::Range<usize> = 0x38..0x40;
const PLATFORM_INFO_OFFSET: usize = 0x40;
const HOST_DATA: std::ops::Range<usize> = 0xC0..0xE0;
const CPUID_FAMILY_OFFSET: usize = 0x188;
const COMMITTED_TCB: std::ops::Range<usize> = 0x1E0..0x1E8;
// Firmware versions are three bytes each: build, minor, major.
const CURRENT_VERSION_OFFSET: usize = 0x1E8;
const COMMITTED_VERSION_OFFSET: usize = 0x1EC;
const LAUNCH_TCB: std::ops::Range<usize> = 0x1F0..0x1F8;
const LAUNCH_MIT_VECTOR_OFFSET: usize = 0x1F8;
const CURRENT_MIT_VECTOR_OFFSET: usize = 0x200;
const SIGNATURE_OFFSET: usize = 0x2A0;

/// Inputs for one coordinator attestation verification.
#[derive(Clone, Copy, Debug)]
pub struct PrivatemodeAttestationRequest<'a> {
    /// The decoded Contrast `AttestationResponse` JSON (the base64-decoded
    /// value of the wire field `AttestationDoc`).
    pub attestation_document: &'a [u8],
    /// The 32-byte nonce the verifier sent.
    pub nonce: &'a [u8],
    /// SHA-256 (hex, optional `sha256:` prefix) of the manifest the caller pinned.
    pub expected_manifest_sha256: &'a str,
    /// AMD's DER-encoded Genoa CRL from
    /// `https://kdsintf.amd.com/vcek/v1/Genoa/crl`, fetched by the caller (in
    /// this SDK, `SevSnpVcekResolver::resolve_crl("Genoa")` in the providers
    /// crate). It must come from AMD, not from the attestation document: the
    /// document embeds a CRL too, but a coordinator could serve an older list
    /// that is still inside its validity window.
    pub amd_crl: &'a [u8],
}

/// The facts established by a successful coordinator attestation.
///
/// Fields are private so that only [`verify_privatemode_attestation_at`] can
/// construct a value. All digests are lowercase hex without a prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPrivatemodeAttestation {
    manifest: Vec<u8>,
    manifest_sha256: String,
    manifest_history_len: usize,
    measurement_hex: String,
    chip_id_hex: String,
    root_ca_pem: Vec<u8>,
    root_ca_sha256: String,
    mesh_ca_pem: Vec<u8>,
    mesh_ca_sha256: String,
    policies: BTreeMap<String, Vec<u8>>,
    active_policy_sha256s: BTreeSet<String>,
    coordinator_policy_sha256: String,
    vcek_expires_at_epoch_ms: u64,
}

impl VerifiedPrivatemodeAttestation {
    /// The active (last) manifest, byte-exact as the coordinator attested it.
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }

    /// SHA-256 of [`Self::manifest`]; equals the caller's pinned digest.
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// Number of manifests in the attested history (the last one is active).
    pub fn manifest_history_len(&self) -> usize {
        self.manifest_history_len
    }

    /// The report's 48-byte SNP launch measurement.
    pub fn measurement_hex(&self) -> &str {
        &self.measurement_hex
    }

    /// The report's 64-byte chip id, a member of the manifest's `AllowedChipIDs`.
    pub fn chip_id_hex(&self) -> &str {
        &self.chip_id_hex
    }

    /// The coordinator root CA exactly as served (PEM); bound into `report_data`.
    pub fn root_ca_pem(&self) -> &[u8] {
        &self.root_ca_pem
    }

    pub fn root_ca_sha256(&self) -> &str {
        &self.root_ca_sha256
    }

    /// The coordinator mesh CA exactly as served (PEM); bound into `report_data`.
    pub fn mesh_ca_pem(&self) -> &[u8] {
        &self.mesh_ca_pem
    }

    pub fn mesh_ca_sha256(&self) -> &str {
        &self.mesh_ca_sha256
    }

    /// The served policy documents, keyed by their SHA-256. Every key is a
    /// key of the `Policies` map of some manifest in the attested history; a
    /// Coordinator serves the policies of superseded manifests too. Use
    /// [`Self::active_policy_sha256s`] to tell which belong to the active
    /// manifest. The coordinator is free to serve any subset, so absence of a
    /// key here proves nothing.
    pub fn policies(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.policies
    }

    /// The keys of the active manifest's `Policies` map: the SHA-256 of every
    /// policy a pod of the current deployment may run under.
    pub fn active_policy_sha256s(&self) -> &BTreeSet<String> {
        &self.active_policy_sha256s
    }

    /// The report's `host_data`: the key in [`Self::policies`] of the policy the
    /// attested coordinator itself runs under.
    pub fn coordinator_policy_sha256(&self) -> &str {
        &self.coordinator_policy_sha256
    }

    /// End of the embedded VCEK's validity; the result must not be cached past it.
    pub fn vcek_expires_at_epoch_ms(&self) -> u64 {
        self.vcek_expires_at_epoch_ms
    }
}

/// Verify a coordinator attestation document against the system clock.
pub fn verify_privatemode_attestation(
    request: &PrivatemodeAttestationRequest<'_>,
) -> Result<VerifiedPrivatemodeAttestation> {
    let now_epoch_ms: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("system clock is before the Unix epoch"))?
        .as_millis()
        .try_into()
        .map_err(|_| invalid("system time exceeds supported range"))?;
    verify_privatemode_attestation_at(request, now_epoch_ms)
}

/// Verify using an explicit Unix timestamp in milliseconds, for reproducible callers and tests.
pub fn verify_privatemode_attestation_at(
    request: &PrivatemodeAttestationRequest<'_>,
    now_epoch_ms: u64,
) -> Result<VerifiedPrivatemodeAttestation> {
    if request.nonce.len() != NONCE_LEN {
        return Err(invalid(format!(
            "Privatemode attestation nonce must be {NONCE_LEN} bytes"
        )));
    }
    let expected_manifest_sha256 = normalize_sha256(request.expected_manifest_sha256)?;
    if request.attestation_document.len() > MAX_DOCUMENT_BYTES {
        return Err(invalid(
            "Privatemode attestation document exceeds the size limit",
        ));
    }
    let document: AttestationDocument = serde_json::from_slice(request.attestation_document)
        .map_err(|err| {
            invalid(format!(
                "Privatemode attestation document is not the expected JSON: {err}"
            ))
        })?;

    // Only the raw-SNP document shape has been observed and can be verified
    // here. A TDX (or unknown) document must not fall through to SNP parsing.
    if document.attestation_type != OID_RAW_SNP_REPORT {
        return Err(invalid(format!(
            "unsupported Privatemode attestation_type {:?}; only raw SEV-SNP is verified",
            document.attestation_type
        )));
    }
    if document.manifests.len() > MAX_MANIFESTS {
        return Err(invalid(
            "Privatemode attestation carries too many manifests",
        ));
    }
    if document.policies.len() > MAX_POLICIES {
        return Err(invalid("Privatemode attestation carries too many policies"));
    }

    // Hardware: rebuild the signed report and authenticate it against the
    // pinned AMD Genoa roots before any of its fields is used.
    let raw_attestation = decode_base64(
        "raw_attestation_doc",
        &document.raw_attestation_doc,
        MAX_RAW_ATTESTATION_BYTES,
    )?;
    let attestation = parse_attestation(&raw_attestation)?;
    let report = attestation.report.as_slice();
    let vcek_expires_at_epoch_ms = verify_hardware(&attestation, request.amd_crl, now_epoch_ms)?;

    // Manifest commitment: the last manifest in the history is the active one
    // and must be the one the caller pinned, byte for byte.
    let manifests = document
        .manifests
        .iter()
        .map(|manifest| decode_base64("manifests[]", manifest, MAX_MANIFEST_BYTES))
        .collect::<Result<Vec<_>>>()?;
    let active_manifest = manifests
        .last()
        .ok_or_else(|| invalid("Privatemode attestation carries no manifests"))?;
    let manifest_sha256 = hex(&sha256(active_manifest));
    if manifest_sha256 != expected_manifest_sha256 {
        return Err(invalid(
            "Privatemode active manifest does not match the pinned manifest digest",
        ));
    }
    let manifest: Manifest = serde_json::from_slice(active_manifest)
        .map_err(|err| invalid(format!("Privatemode manifest is malformed: {err}")))?;
    verify_reference_values(report, &manifest.reference_values.snp)?;
    // Every Contrast pod shares the launch measurement, so the measurement
    // alone does not say which pod answered. host_data is the hash of the
    // policy the pod was launched under: it must be the policy the manifest
    // gives the coordinator role, or a workload pod could pose as one.
    let coordinator_policy = hex(&report[HOST_DATA]);
    let launched_as_coordinator = manifest.policies.iter().any(|(digest, policy)| {
        digest.eq_ignore_ascii_case(&coordinator_policy)
            && policy.role.as_deref() == Some("coordinator")
    });
    if !launched_as_coordinator {
        return Err(invalid(
            "SEV-SNP host_data is not the manifest's coordinator policy",
        ));
    }

    // report_data binds this response to our nonce, to the whole manifest
    // history, and to the CA certificates served alongside it. Coordinator
    // replicas carry different CA certificates, so the PEM bytes hashed here
    // must be the ones from this same response.
    let root_ca_pem = decode_base64("root_ca", &document.root_ca, MAX_CA_PEM_BYTES)?;
    let mesh_ca_pem = decode_base64("mesh_ca", &document.mesh_ca, MAX_CA_PEM_BYTES)?;
    ensure_pem_certificate("root_ca", &root_ca_pem)?;
    ensure_pem_certificate("mesh_ca", &mesh_ca_pem)?;
    let root_ca_sha256 = sha256(&root_ca_pem);
    let mesh_ca_sha256 = sha256(&mesh_ca_pem);
    let expected_report_data = expected_report_data(
        request.nonce,
        &transition_digest(&manifests),
        &root_ca_sha256,
        &mesh_ca_sha256,
    );
    if report[REPORT_DATA] != expected_report_data {
        return Err(invalid(
            "SEV-SNP report_data does not bind the nonce, manifest history and coordinator CAs",
        ));
    }

    // Policies are not covered by report_data; each one authenticates itself
    // by hashing to a Policies key of a manifest in the (now trusted) history.
    // Contrast serves the policies of every manifest in the history, not only
    // the active one, so the keys of all of them are admissible.
    let policy_blobs = document
        .policies
        .iter()
        .map(|policy| decode_base64("policies[]", policy, MAX_DOCUMENT_BYTES))
        .collect::<Result<Vec<_>>>()?;
    let active_policy_sha256s: BTreeSet<String> = manifest
        .policies
        .keys()
        .map(|key| key.to_ascii_lowercase())
        .collect();
    let history_policy_keys = history_policy_keys(&manifests)?;
    let policies = verify_policies(policy_blobs, &history_policy_keys, &report[HOST_DATA])?;

    Ok(VerifiedPrivatemodeAttestation {
        manifest: active_manifest.clone(),
        manifest_sha256,
        manifest_history_len: manifests.len(),
        measurement_hex: hex(&report[MEASUREMENT]),
        chip_id_hex: hex(&report[CHIP_ID]),
        root_ca_pem,
        root_ca_sha256: hex(&root_ca_sha256),
        mesh_ca_pem,
        mesh_ca_sha256: hex(&mesh_ca_sha256),
        policies,
        active_policy_sha256s,
        coordinator_policy_sha256: hex(&report[HOST_DATA]),
        vcek_expires_at_epoch_ms,
    })
}

#[derive(Deserialize)]
struct AttestationDocument {
    raw_attestation_doc: String,
    attestation_type: Vec<u64>,
    manifests: Vec<String>,
    #[serde(default)]
    policies: Vec<String>,
    root_ca: String,
    mesh_ca: String,
}

// ---------------------------------------------------------------------------
// Minimal protobuf wire decoder
// ---------------------------------------------------------------------------

enum WireValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    /// A fixed32/fixed64 field. None of the fields this verifier reads uses
    /// these wire types, so the value is skipped.
    Fixed,
}

type WireFields<'a> = Vec<(u64, WireValue<'a>)>;

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    for shift in (0..64).step_by(7) {
        let byte = *data
            .get(*pos)
            .ok_or_else(|| invalid("truncated protobuf varint"))?;
        *pos += 1;
        // The tenth byte may only contribute the top bit of a u64.
        if shift == 63 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid("protobuf varint overflows u64"))
}

fn skip<'a>(data: &'a [u8], pos: &mut usize, len: usize, what: &str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| invalid(format!("truncated protobuf {what}")))?;
    let bytes = data
        .get(*pos..end)
        .ok_or_else(|| invalid(format!("truncated protobuf {what}")))?;
    *pos = end;
    Ok(bytes)
}

/// Decode one protobuf message into `(field number, value)` pairs.
fn wire_fields(data: &[u8]) -> Result<WireFields<'_>> {
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let number = tag >> 3;
        if number == 0 {
            return Err(invalid("protobuf field number 0 is invalid"));
        }
        let value = match tag & 7 {
            0 => WireValue::Varint(read_varint(data, &mut pos)?),
            1 => {
                skip(data, &mut pos, 8, "fixed64")?;
                WireValue::Fixed
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?)
                    .map_err(|_| invalid("protobuf length exceeds supported range"))?;
                WireValue::Bytes(skip(data, &mut pos, len, "length-delimited field")?)
            }
            5 => {
                skip(data, &mut pos, 4, "fixed32")?;
                WireValue::Fixed
            }
            other => {
                return Err(invalid(format!("unsupported protobuf wire type {other}")));
            }
        };
        fields.push((number, value));
    }
    Ok(fields)
}

/// Look up a singular field. Protobuf lets a repeated occurrence override an
/// earlier one; two decoders disagreeing about which wins is exactly the kind
/// of ambiguity signed evidence must not have, so repeats are refused.
fn singular<'f, 'a>(
    fields: &'f [(u64, WireValue<'a>)],
    number: u64,
    name: &str,
) -> Result<Option<&'f WireValue<'a>>> {
    let mut matches = fields.iter().filter(|(n, _)| *n == number);
    let first = matches.next();
    if matches.next().is_some() {
        return Err(invalid(format!("protobuf field {name} is repeated")));
    }
    Ok(first.map(|(_, value)| value))
}

/// A proto3 scalar; absent on the wire when zero.
fn varint_field(fields: &[(u64, WireValue<'_>)], number: u64, name: &str) -> Result<u64> {
    match singular(fields, number, name)? {
        None => Ok(0),
        Some(WireValue::Varint(value)) => Ok(*value),
        Some(_) => Err(invalid(format!("protobuf field {name} is not a varint"))),
    }
}

fn bytes_field<'a>(fields: &[(u64, WireValue<'a>)], number: u64, name: &str) -> Result<&'a [u8]> {
    match singular(fields, number, name)? {
        Some(WireValue::Bytes(bytes)) => Ok(bytes),
        Some(_) => Err(invalid(format!("protobuf field {name} is not bytes"))),
        None => Err(invalid(format!("protobuf field {name} is missing"))),
    }
}

// ---------------------------------------------------------------------------
// sevsnp.Attestation protobuf -> 1184-byte SNP ABI report
// (go-sev-guest `abi.ReportToAbiBytes`)
// ---------------------------------------------------------------------------

struct ParsedAttestation {
    /// The reconstructed ABI report; always `REPORT_LEN` bytes.
    report: Vec<u8>,
    vcek_der: Vec<u8>,
    ask_der: Vec<u8>,
    ark_der: Vec<u8>,
}

fn parse_attestation(raw: &[u8]) -> Result<ParsedAttestation> {
    let fields = wire_fields(raw)?;
    let report = rebuild_report(bytes_field(&fields, 1, "sevsnp.Attestation.report")?)?;
    // The chain's `extras` map (field 7) carries an AMD CRL on the hosted
    // coordinator. It is not read: the coordinator could serve an older list
    // still inside its validity window, so revocation is checked against the
    // caller-fetched `amd_crl` instead.
    let chain = wire_fields(bytes_field(
        &fields,
        2,
        "sevsnp.Attestation.certificate_chain",
    )?)?;
    Ok(ParsedAttestation {
        report,
        vcek_der: bytes_field(&chain, 1, "certificate_chain.vcek_cert")?.to_vec(),
        ask_der: bytes_field(&chain, 2, "certificate_chain.ask_cert")?.to_vec(),
        ark_der: bytes_field(&chain, 3, "certificate_chain.ark_cert")?.to_vec(),
    })
}

fn rebuild_report(message: &[u8]) -> Result<Vec<u8>> {
    let fields = wire_fields(message)?;
    let mut report = vec![0_u8; REPORT_LEN];

    let put_bytes = |report: &mut [u8], number: u64, name: &str, offset: usize, len: usize| {
        let bytes = bytes_field(&fields, number, name)?;
        if bytes.len() != len {
            return Err(invalid(format!(
                "sevsnp.Report {name} is {} bytes, expected {len}",
                bytes.len()
            )));
        }
        report[offset..offset + len].copy_from_slice(bytes);
        Ok(())
    };
    let put_u64 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        let value = varint_field(&fields, number, name)?;
        report[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        Ok::<_, AttestationError>(())
    };
    // The ABI slot is narrower than the varint; a value that does not fit
    // cannot have come from a real report, so refuse rather than truncate.
    let put_u32 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        let value = u32::try_from(varint_field(&fields, number, name)?)
            .map_err(|_| invalid(format!("sevsnp.Report {name} does not fit in 32 bits")))?;
        report[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        Ok::<_, AttestationError>(())
    };
    let put_u8 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        report[offset] = u8::try_from(varint_field(&fields, number, name)?)
            .map_err(|_| invalid(format!("sevsnp.Report {name} does not fit in a byte")))?;
        Ok::<_, AttestationError>(())
    };

    put_u32(&mut report, 1, "version", 0x00)?;
    put_u32(&mut report, 2, "guest_svn", 0x04)?;
    put_u64(&mut report, 3, "policy", POLICY_OFFSET)?;
    put_bytes(&mut report, 4, "family_id", 0x10, 16)?;
    put_bytes(&mut report, 5, "image_id", 0x20, 16)?;
    put_u32(&mut report, 6, "vmpl", VMPL_OFFSET)?;
    put_u32(&mut report, 7, "signature_algo", SIGNATURE_ALGO_OFFSET)?;
    put_u64(&mut report, 8, "current_tcb", CURRENT_TCB.start)?;
    put_u64(&mut report, 9, "platform_info", PLATFORM_INFO_OFFSET)?;
    put_u32(&mut report, 10, "signer_info", 0x48)?;
    put_bytes(&mut report, 11, "report_data", REPORT_DATA.start, 64)?;
    put_bytes(&mut report, 12, "measurement", MEASUREMENT.start, 48)?;
    put_bytes(&mut report, 13, "host_data", HOST_DATA.start, 32)?;
    put_bytes(&mut report, 14, "id_key_digest", 0xE0, 48)?;
    put_bytes(&mut report, 15, "author_key_digest", 0x110, 48)?;
    put_bytes(&mut report, 16, "report_id", 0x140, 32)?;
    put_bytes(&mut report, 17, "report_id_ma", 0x160, 32)?;
    put_u64(&mut report, 18, "reported_tcb", REPORTED_TCB.start)?;
    // Report v3+ carries family/model/stepping; the protobuf stores them as a
    // CPUID Fn0000_0001 EAX value (go-sev-guest `FmsFromCpuid1Eax`).
    let cpuid_eax = u32::try_from(varint_field(&fields, 29, "cpuid1eax_fms")?)
        .map_err(|_| invalid("sevsnp.Report cpuid1eax_fms does not fit in 32 bits"))?;
    if le_u32(&report, 0)? >= 3 {
        let extended_family = (cpuid_eax >> 20) & 0xff;
        let family = (cpuid_eax >> 8) & 0xf;
        let extended_model = (cpuid_eax >> 16) & 0xf;
        let model = (cpuid_eax >> 4) & 0xf;
        // Byte-wide wrapping addition, as go-sev-guest computes it.
        report[CPUID_FAMILY_OFFSET] = (extended_family + family) as u8;
        report[CPUID_FAMILY_OFFSET + 1] = ((extended_model << 4) | model) as u8;
        report[CPUID_FAMILY_OFFSET + 2] = (cpuid_eax & 0xf) as u8;
    }
    put_bytes(&mut report, 19, "chip_id", CHIP_ID.start, 64)?;
    put_u64(&mut report, 20, "committed_tcb", COMMITTED_TCB.start)?;
    put_u8(&mut report, 21, "current_build", 0x1E8)?;
    put_u8(&mut report, 22, "current_minor", 0x1E9)?;
    put_u8(&mut report, 23, "current_major", 0x1EA)?;
    put_u8(&mut report, 24, "committed_build", 0x1EC)?;
    put_u8(&mut report, 25, "committed_minor", 0x1ED)?;
    put_u8(&mut report, 26, "committed_major", 0x1EE)?;
    put_u64(&mut report, 27, "launch_tcb", LAUNCH_TCB.start)?;
    put_u64(
        &mut report,
        30,
        "launch_mit_vector",
        LAUNCH_MIT_VECTOR_OFFSET,
    )?;
    put_u64(
        &mut report,
        31,
        "current_mit_vector",
        CURRENT_MIT_VECTOR_OFFSET,
    )?;
    put_bytes(
        &mut report,
        28,
        "signature",
        SIGNATURE_OFFSET,
        REPORT_LEN - SIGNATURE_OFFSET,
    )?;
    Ok(report)
}

// ---------------------------------------------------------------------------
// Hardware authentication
// ---------------------------------------------------------------------------

/// Authenticate the report against the pinned AMD Genoa chain and the
/// caller-fetched CRL. Returns the VCEK's notAfter in Unix milliseconds.
fn verify_hardware(
    attestation: &ParsedAttestation,
    amd_crl: &[u8],
    now_epoch_ms: u64,
) -> Result<u64> {
    let report = attestation.report.as_slice();

    // Trust anchor: a self-contained chain proves nothing unless its root is
    // AMD's. The embedded ARK and ASK must be the pinned certificates exactly;
    // the VCEK is then chained to the pinned copies.
    let pinned_ark = decode_pinned(GENOA_ARK_DER_B64)?;
    let pinned_ask = decode_pinned(GENOA_ASK_DER_B64)?;
    if attestation.ark_der != pinned_ark || attestation.ask_der != pinned_ask {
        return Err(AttestationError::InvalidCertificate(
            "embedded AMD ARK/ASK are not the pinned AMD Genoa certificates".into(),
        ));
    }
    let vcek = x509_cert::Certificate::from_der(&attestation.vcek_der)
        .map_err(|err| AttestationError::InvalidCertificate(err.to_string()))?;
    verify_genoa_certificate_chain(&vcek)?;

    let report_version = validate_report_version(report)?;
    if le_u32(report, SIGNATURE_ALGO_OFFSET)? != 1 {
        return Err(invalid("unsupported SEV-SNP report signature algorithm"));
    }
    verify_report_reserved_fields(report, report_version)?;
    verify_report_signature(report, &vcek)?;
    verify_amd_vcek_extensions(&vcek, &report[CHIP_ID], &report[REPORTED_TCB])?;
    ensure_genoa_cpuid(report, report_version)?;
    ensure_baseline_guest_policy(le_u64(report, POLICY_OFFSET))?;
    ensure_well_formed_report(report)?;
    // The AMD-SB-3019 floor applies whatever MinimumTCB the provider's
    // manifest declares, as it does for Tinfoil.
    verify_amd_bulletin_tcb(report, &report[REPORTED_TCB], &report[CURRENT_TCB])?;

    let (vcek_not_before_ms, vcek_not_after_ms) =
        crate::certificate_validity_epoch_millis(&attestation.vcek_der)?;
    ensure_vcek_validity(vcek_not_before_ms, vcek_not_after_ms, now_epoch_ms)?;
    for (name, der) in [("ASK", &pinned_ask), ("ARK", &pinned_ark)] {
        let (not_before_ms, not_after_ms) = crate::certificate_validity_epoch_millis(der)?;
        if now_epoch_ms < not_before_ms || now_epoch_ms >= not_after_ms {
            return Err(AttestationError::InvalidCertificate(format!(
                "pinned AMD Genoa {name} is outside its validity period"
            )));
        }
    }
    // Checked last so a bad clock still reports the certificates' own
    // validity errors before the CRL's.
    verify_genoa_crl_at(amd_crl, now_epoch_ms)?;
    Ok(vcek_not_after_ms)
}

fn decode_pinned(der_b64: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(der_b64)
        .map_err(|err| AttestationError::InvalidCertificate(err.to_string()))
}

/// Report v3+ names its CPU. Only the Genoa chain is pinned, so a report that
/// names another generation is inconsistent with the chain that signed it.
/// (v2 reports carry no CPUID and are treated as Genoa, which the chain implies.)
fn ensure_genoa_cpuid(report: &[u8], report_version: u32) -> Result<()> {
    if report_version < 3 {
        return Ok(());
    }
    let family = report[CPUID_FAMILY_OFFSET];
    let model = report[CPUID_FAMILY_OFFSET + 1];
    if family != 0x19 || !matches!(model, 0x10..=0x1F | 0xA0..=0xAF) {
        return Err(invalid(format!(
            "SEV-SNP report CPUID family {family:#x} model {model:#x} is not AMD Genoa"
        )));
    }
    Ok(())
}

/// Debug and migration-agent guests are never acceptable, whatever a
/// provider-published manifest allows.
fn ensure_baseline_guest_policy(policy: u64) -> Result<()> {
    if policy & (1 << 19) != 0 {
        return Err(invalid("SEV-SNP guest policy allows debug mode"));
    }
    if policy & (1 << 18) != 0 {
        return Err(invalid("SEV-SNP guest policy allows a migration agent"));
    }
    Ok(())
}

/// Structural conditions the reference validator (go-sev-guest) places on a
/// report regardless of the manifest: reserved guest-policy and platform-info
/// bits, reserved TCB bytes, and committed firmware never ahead of current.
/// Only AMD firmware can sign a report that breaks them, so this is defence
/// in depth.
fn ensure_well_formed_report(report: &[u8]) -> Result<()> {
    let policy = le_u64(report, POLICY_OFFSET);
    if policy & (1 << 17) == 0 {
        return Err(invalid("SEV-SNP guest policy reserved bit 17 is not set"));
    }
    if policy >> 26 != 0 {
        return Err(invalid("SEV-SNP guest policy has reserved bits set"));
    }
    if le_u64(report, PLATFORM_INFO_OFFSET) >> 8 != 0 {
        return Err(invalid("SEV-SNP platform info has reserved bits set"));
    }
    let current_tcb = &report[CURRENT_TCB];
    let committed_tcb = &report[COMMITTED_TCB];
    for tcb in [
        &report[REPORTED_TCB],
        current_tcb,
        committed_tcb,
        &report[LAUNCH_TCB],
    ] {
        if tcb[2..6].iter().any(|byte| *byte != 0) {
            return Err(invalid("SEV-SNP TCB has non-zero reserved SPL bytes"));
        }
    }
    if !tcb_at_least(current_tcb, committed_tcb) {
        return Err(invalid("SEV-SNP committed TCB is ahead of the current TCB"));
    }
    // (major, minor, build), stored as build, minor, major.
    let version = |offset: usize| (report[offset + 2], report[offset + 1], report[offset]);
    if version(COMMITTED_VERSION_OFFSET) > version(CURRENT_VERSION_OFFSET) {
        return Err(invalid(
            "SEV-SNP committed firmware version is ahead of the current version",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Contrast report_data binding
// ---------------------------------------------------------------------------

/// Contrast `history.BuildTransitionChain`:
/// `t_i = SHA-256(SHA-256(manifest_i) || t_{i-1})` with `t_{-1}` all zero.
fn transition_digest(manifests: &[Vec<u8>]) -> [u8; 32] {
    let mut transition = [0_u8; 32];
    for manifest in manifests {
        let mut hasher = Sha256::new();
        hasher.update(sha256(manifest));
        hasher.update(transition);
        transition = hasher.finalize().into();
    }
    transition
}

/// Contrast `apitypes.ConstructReportData`, zero-padded to the 64-byte field.
fn expected_report_data(
    nonce: &[u8],
    transition: &[u8; 32],
    root_ca_sha256: &[u8; 32],
    mesh_ca_sha256: &[u8; 32],
) -> [u8; 64] {
    let mut hasher = Sha256::new();
    hasher.update(nonce);
    hasher.update(transition);
    hasher.update(root_ca_sha256);
    hasher.update(mesh_ca_sha256);
    let mut report_data = [0_u8; 64];
    report_data[..32].copy_from_slice(&hasher.finalize());
    report_data
}

// ---------------------------------------------------------------------------
// Manifest reference values (Contrast validator semantics)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Manifest {
    /// Keyed by the SHA-256 of each policy document.
    #[serde(rename = "Policies", default)]
    policies: BTreeMap<String, ManifestPolicy>,
    #[serde(rename = "ReferenceValues", default)]
    reference_values: ReferenceValues,
}

#[derive(Deserialize)]
struct ManifestPolicy {
    #[serde(rename = "Role", default)]
    role: Option<String>,
}

#[derive(Default, Deserialize)]
struct ReferenceValues {
    #[serde(default)]
    snp: Vec<SnpReferenceValue>,
}

#[derive(Deserialize)]
struct SnpReferenceValue {
    #[serde(rename = "ProductName")]
    product_name: String,
    #[serde(rename = "TrustedMeasurement")]
    trusted_measurement: String,
    #[serde(rename = "MinimumTCB")]
    minimum_tcb: MinimumTcb,
    #[serde(rename = "GuestPolicy", default)]
    guest_policy: GuestPolicy,
    #[serde(rename = "PlatformInfo", default)]
    platform_info: PlatformInfo,
    #[serde(rename = "MinimumMitigationVector", default)]
    minimum_mitigation_vector: u64,
    #[serde(rename = "AllowedChipIDs", default)]
    allowed_chip_ids: Vec<String>,
}

#[derive(Deserialize)]
struct MinimumTcb {
    #[serde(rename = "BootloaderVersion")]
    bootloader: u8,
    #[serde(rename = "TEEVersion")]
    tee: u8,
    #[serde(rename = "SNPVersion")]
    snp: u8,
    #[serde(rename = "MicrocodeVersion")]
    microcode: u8,
}

#[derive(Default, Deserialize)]
struct GuestPolicy {
    #[serde(rename = "ABIMinor", default)]
    abi_minor: u8,
    #[serde(rename = "ABIMajor", default)]
    abi_major: u8,
    #[serde(rename = "SMT", default)]
    smt: bool,
    #[serde(rename = "MigrateMA", default)]
    migrate_ma: bool,
    #[serde(rename = "Debug", default)]
    debug: bool,
    #[serde(rename = "SingleSocket", default)]
    single_socket: bool,
    #[serde(rename = "CXLAllowed", default)]
    cxl_allowed: bool,
    #[serde(rename = "MemAES256XTS", default)]
    mem_aes256_xts: bool,
    #[serde(rename = "RAPLDis", default)]
    rapl_dis: bool,
    #[serde(rename = "CipherTextHidingDRAM", default)]
    cipher_text_hiding_dram: bool,
    #[serde(rename = "PageSwapDisable", default)]
    page_swap_disable: bool,
}

#[derive(Default, Deserialize)]
struct PlatformInfo {
    #[serde(rename = "SMTEnabled", default)]
    smt_enabled: bool,
    #[serde(rename = "TSMEEnabled", default)]
    tsme_enabled: bool,
    #[serde(rename = "ECCEnabled", default)]
    ecc_enabled: bool,
    #[serde(rename = "RAPLDisabled", default)]
    rapl_disabled: bool,
    #[serde(rename = "CiphertextHidingDRAMEnabled", default)]
    ciphertext_hiding_dram_enabled: bool,
    #[serde(rename = "AliasCheckComplete", default)]
    alias_check_complete: bool,
    #[serde(rename = "TIOEnabled", default)]
    tio_enabled: bool,
}

/// The report must satisfy at least one Genoa reference value in full. A
/// reference value is one platform the operator endorses; mixing a measurement
/// from one with a chip allowlist from another would endorse nothing.
fn verify_reference_values(report: &[u8], entries: &[SnpReferenceValue]) -> Result<()> {
    if entries.len() > MAX_SNP_REFERENCE_VALUES {
        return Err(invalid(
            "Privatemode manifest has too many SNP reference values",
        ));
    }
    let mut first_failure = None;
    for (index, entry) in entries.iter().enumerate() {
        // Only the Genoa chain is pinned, so only Genoa reference values can apply.
        if !entry.product_name.eq_ignore_ascii_case("Genoa") {
            continue;
        }
        match check_reference_value(report, entry) {
            Ok(()) => return Ok(()),
            Err(reason) => {
                first_failure.get_or_insert(format!(
                    "Privatemode manifest SNP reference value {index} is not satisfied: {reason}"
                ));
            }
        }
    }
    Err(invalid(first_failure.unwrap_or_else(|| {
        "Privatemode manifest has no SNP reference values for Genoa".into()
    })))
}

fn check_reference_value(
    report: &[u8],
    entry: &SnpReferenceValue,
) -> std::result::Result<(), String> {
    // Platform identity (relay-attack guard). A manifest that omits the
    // allowlist endorses no machine at all, so it must not pass.
    if entry.allowed_chip_ids.len() > MAX_ALLOWED_CHIP_IDS {
        return Err("AllowedChipIDs has too many entries".into());
    }
    let chip_id = hex(&report[CHIP_ID]);
    if !entry
        .allowed_chip_ids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&chip_id))
    {
        return Err("report chip id is not in AllowedChipIDs".into());
    }

    // Contrast `validateTcb`. That reported_tcb equals the VCEK's TCB was
    // established with the VCEK extensions before this runs.
    let minimum = [
        entry.minimum_tcb.bootloader,
        entry.minimum_tcb.tee,
        0,
        0,
        0,
        0,
        entry.minimum_tcb.snp,
        entry.minimum_tcb.microcode,
    ];
    let reported = &report[REPORTED_TCB];
    let current = &report[CURRENT_TCB];
    if !tcb_at_least(current, &report[COMMITTED_TCB]) {
        return Err("committed TCB exceeds current TCB".into());
    }
    if !tcb_at_least(&report[LAUNCH_TCB], &minimum) {
        return Err("launch TCB is below MinimumTCB".into());
    }
    if !tcb_at_least(current, reported) {
        return Err("reported TCB exceeds current TCB".into());
    }
    if !tcb_at_least(reported, &minimum) {
        return Err("reported TCB is below MinimumTCB".into());
    }

    check_guest_policy(le_u64(report, POLICY_OFFSET), &entry.guest_policy)?;
    check_platform_info(le_u64(report, PLATFORM_INFO_OFFSET), &entry.platform_info)?;

    let vmpl = u32::from_le_bytes(report[VMPL_OFFSET..VMPL_OFFSET + 4].try_into().unwrap());
    if vmpl != 0 {
        return Err(format!("report VMPL {vmpl} is not 0"));
    }
    let minimum_mitigations = entry.minimum_mitigation_vector;
    if le_u64(report, LAUNCH_MIT_VECTOR_OFFSET) & minimum_mitigations != minimum_mitigations
        || le_u64(report, CURRENT_MIT_VECTOR_OFFSET) & minimum_mitigations != minimum_mitigations
    {
        return Err("mitigation vectors are below MinimumMitigationVector".into());
    }

    // The full 48 bytes, compared exactly. Contrast also accepts this value
    // extended by additional AP VMSA pages (more vCPUs); the coordinator's
    // measurement equals TrustedMeasurement directly, so that wider acceptance
    // set is deliberately not implemented here.
    if !entry
        .trusted_measurement
        .eq_ignore_ascii_case(&hex(&report[MEASUREMENT]))
    {
        return Err("launch measurement does not equal TrustedMeasurement".into());
    }
    Ok(())
}

/// Contrast `validatePolicy`: the report's ABI must be at least the manifest's,
/// capabilities the manifest does not grant must be off, and restrictions the
/// manifest demands must be on.
fn check_guest_policy(policy: u64, required: &GuestPolicy) -> std::result::Result<(), String> {
    let bit = |n: u8| policy & (1_u64 << n) != 0;
    let abi_minor = policy as u8;
    let abi_major = (policy >> 8) as u8;
    let fail = |reason: &str| Err(format!("guest policy: {reason}"));
    if (abi_major, abi_minor) < (required.abi_major, required.abi_minor) {
        return fail("report ABI version is below the required version");
    }
    if !required.migrate_ma && bit(18) {
        return fail("unauthorized migration-agent capability");
    }
    if !required.debug && bit(19) {
        return fail("unauthorized debug capability");
    }
    if !required.smt && bit(16) {
        return fail("unauthorized SMT capability");
    }
    if required.single_socket && !bit(20) {
        return fail("required single-socket restriction is absent");
    }
    if !required.cxl_allowed && bit(21) {
        return fail("unauthorized CXL capability");
    }
    if required.mem_aes256_xts && !bit(22) {
        return fail("required AES-256-XTS memory encryption is absent");
    }
    if required.rapl_dis && !bit(23) {
        return fail("required RAPL disable is absent");
    }
    if required.cipher_text_hiding_dram && !bit(24) {
        return fail("required DRAM ciphertext hiding is absent");
    }
    if required.page_swap_disable && !bit(25) {
        return fail("required page-swap disable is absent");
    }
    Ok(())
}

/// Contrast `validatePlatformInfo`: features the manifest does not grant must
/// be off, protections it demands must be on.
fn check_platform_info(info: u64, required: &PlatformInfo) -> std::result::Result<(), String> {
    let bit = |n: u8| info & (1_u64 << n) != 0;
    let fail = |reason: &str| Err(format!("platform info: {reason}"));
    if bit(6) {
        return fail("reserved bit 6 is set");
    }
    if bit(0) && !required.smt_enabled {
        return fail("unauthorized SMT enabled");
    }
    if bit(1) && !required.tsme_enabled {
        return fail("unauthorized TSME enabled");
    }
    if !bit(2) && required.ecc_enabled {
        return fail("required ECC is not enabled");
    }
    if !bit(3) && required.rapl_disabled {
        return fail("required RAPL disable is not in effect");
    }
    if !bit(4) && required.ciphertext_hiding_dram_enabled {
        return fail("required DRAM ciphertext hiding is not enforced");
    }
    if !bit(5) && required.alias_check_complete {
        return fail("required memory alias check is not complete");
    }
    if bit(7) && !required.tio_enabled {
        return fail("unauthorized SEV-TIO enabled");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/// The `Policies` keys of every manifest in the attested history.
///
/// Each manifest is bound through the transition digest in `report_data`.
/// Only the keys are read, so a superseded manifest written for an older
/// Contrast release need not match the active manifest's schema.
fn history_policy_keys(manifests: &[Vec<u8>]) -> Result<BTreeSet<String>> {
    #[derive(Deserialize)]
    struct PolicyKeys {
        #[serde(rename = "Policies", default)]
        policies: BTreeMap<String, serde::de::IgnoredAny>,
    }
    let mut keys = BTreeSet::new();
    for manifest in manifests {
        let manifest: PolicyKeys = serde_json::from_slice(manifest).map_err(|err| {
            invalid(format!(
                "a Privatemode manifest in the history is malformed: {err}"
            ))
        })?;
        keys.extend(
            manifest
                .policies
                .into_keys()
                .map(|key| key.to_ascii_lowercase()),
        );
    }
    Ok(keys)
}

/// Every served policy must hash to a `Policies` key of a manifest in the
/// history, and the report's `host_data` (the policy the attested coordinator
/// was launched under) must be the hash of one of them.
fn verify_policies(
    policy_blobs: Vec<Vec<u8>>,
    manifest_policy_keys: &BTreeSet<String>,
    host_data: &[u8],
) -> Result<BTreeMap<String, Vec<u8>>> {
    if policy_blobs.is_empty() {
        return Err(invalid("Privatemode attestation carries no policies"));
    }
    let host_data_hex = hex(host_data);
    let mut policies = BTreeMap::new();
    for blob in policy_blobs {
        let digest = hex(&sha256(&blob));
        if !manifest_policy_keys.contains(&digest) {
            return Err(invalid(
                "a Privatemode policy document does not hash to a Policies key of any manifest in the history",
            ));
        }
        policies.insert(digest, blob);
    }
    if !policies.contains_key(&host_data_hex) {
        return Err(invalid(
            "SEV-SNP host_data does not match any served Privatemode policy document",
        ));
    }
    Ok(policies)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn le_u64(report: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(report[offset..offset + 8].try_into().unwrap())
}

fn decode_base64(field: &str, value: &str, max_decoded_len: usize) -> Result<Vec<u8>> {
    let value = value.trim();
    let too_large = || {
        invalid(format!(
            "Privatemode attestation field {field} exceeds the size limit"
        ))
    };
    // Bound the allocation before decoding; the encoded length is only exact
    // to within a base64 quantum, so the decoded length is checked as well.
    if value.len() > max_decoded_len.div_ceil(3).saturating_mul(4) {
        return Err(too_large());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|err| {
            invalid(format!(
                "Privatemode attestation field {field} is not base64: {err}"
            ))
        })?;
    if decoded.len() > max_decoded_len {
        return Err(too_large());
    }
    Ok(decoded)
}

/// The CA fields are bound into report_data as opaque bytes, so a coordinator
/// could attest to garbage. Require each to be exactly one PEM certificate so
/// callers can rely on what they are handed.
fn ensure_pem_certificate(field: &str, pem: &[u8]) -> Result<()> {
    let not_pem = || {
        AttestationError::InvalidCertificate(format!(
            "Privatemode {field} is not a single PEM certificate"
        ))
    };
    let body = std::str::from_utf8(pem)
        .map_err(|_| not_pem())?
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|rest| rest.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or_else(not_pem)?;
    let body: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| not_pem())?;
    x509_cert::Certificate::from_der(&der)
        .map_err(|err| AttestationError::InvalidCertificate(format!("{field}: {err}")))?;
    Ok(())
}

fn normalize_sha256(value: &str) -> Result<String> {
    let digest = value.strip_prefix("sha256:").unwrap_or(value);
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(
            "expected manifest digest must be 64 hexadecimal characters",
        ));
    }
    Ok(digest.to_ascii_lowercase())
}

fn invalid(message: impl Into<String>) -> AttestationError {
    AttestationError::InvalidEvidence(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    // Real coordinator attestation captured from api.privatemode.ai on
    // 2026-09-18 (~07:40Z) with the nonce in attest-request.json. `policies`
    // is trimmed to the coordinator's own policy; see fixtures/README.md.
    const DOCUMENT: &[u8] =
        include_bytes!("../../../fixtures/evidence/privatemode/attestation-document.json");
    const REQUEST: &[u8] =
        include_bytes!("../../../fixtures/evidence/privatemode/attest-request.json");
    const AMD_CRL: &[u8] = include_bytes!("../../../fixtures/evidence/sev-snp/genoa-crl.der");
    // The CRL's thisUpdate postdates the capture, so tests verify at one fixed
    // instant inside both the VCEK and the CRL windows.
    const VERIFIED_AT_MS: u64 = 1_796_083_200_000; // 2026-12-01T00:00:00Z
    const CRL_NEXT_UPDATE_MS: u64 = 1_799_456_400_000;
    const MANIFEST_SHA256: &str =
        "f53011576c782d61912c884158a781ae5b55f3a49948e577c6292befc2535ab7";
    const MEASUREMENT_HEX: &str = "ea6a66550b8b0117ba8dd0a88b6f409e669b5ac80a5cf340647ac956353dfd3c9c740898cb9119c329da8c8641ecd47a";
    const CHIP_ID_HEX: &str = "11495177e7796396bc5e4b8f239727ae12d8e8b0a7c2d3866d14adc385d931db6ec9ac27810cf8b8593e6c278c16dea882036abbf6820bc4ebf10e9a8f44fbf9";
    const COORDINATOR_POLICY_SHA256: &str =
        "406514f48699bef307a8694334d145f7826730563ab40e6fa7d5339c839efe2b";
    const SIGNATURE_INVALID: &str = "SEV-SNP report signature is invalid";
    const REPORT_DATA_UNBOUND: &str = "SEV-SNP report_data does not bind";

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn unb64(value: &Value) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().unwrap())
            .unwrap()
    }

    fn nonce() -> Vec<u8> {
        let request: Value = serde_json::from_slice(REQUEST).unwrap();
        unb64(&request["Nonce"])
    }

    fn document() -> Value {
        serde_json::from_slice(DOCUMENT).unwrap()
    }

    fn verify_bytes(
        document: &[u8],
        nonce: &[u8],
        expected_manifest_sha256: &str,
        now_epoch_ms: u64,
    ) -> Result<VerifiedPrivatemodeAttestation> {
        verify_privatemode_attestation_at(
            &PrivatemodeAttestationRequest {
                attestation_document: document,
                nonce,
                expected_manifest_sha256,
                amd_crl: AMD_CRL,
            },
            now_epoch_ms,
        )
    }

    /// Re-encode a (mutated) document and verify it with the captured nonce at
    /// `VERIFIED_AT_MS` against `expected_manifest_sha256`.
    fn verify_document(
        document: &Value,
        expected_manifest_sha256: &str,
    ) -> Result<VerifiedPrivatemodeAttestation> {
        verify_bytes(
            &serde_json::to_vec(document).unwrap(),
            &nonce(),
            expected_manifest_sha256,
            VERIFIED_AT_MS,
        )
    }

    #[track_caller]
    fn assert_rejected(result: Result<VerifiedPrivatemodeAttestation>, expected: &str) {
        let error = result
            .expect_err("mutated attestation verified")
            .to_string();
        assert!(
            error.contains(expected),
            "expected error containing {expected:?}, got {error:?}"
        );
    }

    // -- protobuf re-encoding for mutations --------------------------------

    enum OwnedValue {
        Varint(u64),
        Bytes(Vec<u8>),
    }

    fn write_varint(out: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            out.push(value as u8 | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    fn owned_fields(message: &[u8]) -> Vec<(u64, OwnedValue)> {
        wire_fields(message)
            .unwrap()
            .into_iter()
            .map(|(number, value)| {
                let value = match value {
                    WireValue::Varint(value) => OwnedValue::Varint(value),
                    WireValue::Bytes(bytes) => OwnedValue::Bytes(bytes.to_vec()),
                    WireValue::Fixed => panic!("capture has no fixed-width fields"),
                };
                (number, value)
            })
            .collect()
    }

    fn encode_fields(fields: &[(u64, OwnedValue)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (number, value) in fields {
            match value {
                OwnedValue::Varint(value) => {
                    write_varint(&mut out, number << 3);
                    write_varint(&mut out, *value);
                }
                OwnedValue::Bytes(bytes) => {
                    write_varint(&mut out, (number << 3) | 2);
                    write_varint(&mut out, bytes.len() as u64);
                    out.extend_from_slice(bytes);
                }
            }
        }
        out
    }

    /// Decode `message`, apply `mutate` to the bytes field at `path` (nested
    /// field numbers), and re-encode every enclosing message.
    fn rewrite_proto(
        message: &[u8],
        path: &[u64],
        mutate: &mut dyn FnMut(&mut Vec<u8>),
    ) -> Vec<u8> {
        let mut fields = owned_fields(message);
        let (_, value) = fields
            .iter_mut()
            .find(|(number, _)| *number == path[0])
            .expect("field present");
        let OwnedValue::Bytes(inner) = value else {
            panic!("field is not length-delimited");
        };
        if path.len() == 1 {
            mutate(inner);
        } else {
            *inner = rewrite_proto(inner, &path[1..], mutate);
        }
        encode_fields(&fields)
    }

    /// Mutate one bytes field inside `raw_attestation_doc` and re-encode the document.
    fn with_proto_mutation(path: &[u64], mut mutate: impl FnMut(&mut Vec<u8>)) -> Value {
        let mut document = document();
        let raw = unb64(&document["raw_attestation_doc"]);
        document["raw_attestation_doc"] = json!(b64(&rewrite_proto(&raw, path, &mut mutate)));
        document
    }

    /// Edit the active manifest, re-encode it into the document, and return
    /// the document together with the edited manifest's digest (so the test
    /// can pin it, as a caller tricked into trusting that manifest would).
    fn with_manifest_edit(edit: impl FnOnce(&mut Value)) -> (Value, String) {
        let mut document = document();
        let manifests = document["manifests"].as_array_mut().unwrap();
        let mut manifest: Value =
            serde_json::from_slice(&unb64(manifests.last().unwrap())).unwrap();
        edit(&mut manifest);
        let bytes = serde_json::to_vec(&manifest).unwrap();
        *manifests.last_mut().unwrap() = json!(b64(&bytes));
        (document, hex(&sha256(&bytes)))
    }

    fn snp_entry(manifest: &mut Value) -> &mut Value {
        &mut manifest["ReferenceValues"]["snp"][0]
    }

    fn captured_attestation() -> ParsedAttestation {
        parse_attestation(&unb64(&document()["raw_attestation_doc"])).unwrap()
    }

    fn captured_reference_value() -> SnpReferenceValue {
        let manifest: Value = serde_json::from_slice(&unb64(&document()["manifests"][0])).unwrap();
        serde_json::from_value(manifest["ReferenceValues"]["snp"][0].clone()).unwrap()
    }

    // -- positive path ------------------------------------------------------

    #[test]
    fn real_capture_verifies_and_returns_pinned_identity() {
        let verified = verify_bytes(DOCUMENT, &nonce(), MANIFEST_SHA256, VERIFIED_AT_MS).unwrap();
        assert_eq!(verified.manifest_sha256(), MANIFEST_SHA256);
        assert_eq!(hex(&sha256(verified.manifest())), MANIFEST_SHA256);
        assert_eq!(verified.manifest_history_len(), 1);
        assert_eq!(verified.measurement_hex(), MEASUREMENT_HEX);
        assert_eq!(verified.chip_id_hex(), CHIP_ID_HEX);
        assert_eq!(
            verified.coordinator_policy_sha256(),
            COORDINATOR_POLICY_SHA256
        );
        assert_eq!(
            verified.policies().keys().collect::<Vec<_>>(),
            [COORDINATOR_POLICY_SHA256]
        );
        for (digest, policy) in verified.policies() {
            assert_eq!(&hex(&sha256(policy)), digest);
        }
        assert_eq!(
            verified.root_ca_sha256(),
            hex(&sha256(verified.root_ca_pem()))
        );
        assert_eq!(
            verified.mesh_ca_sha256(),
            hex(&sha256(verified.mesh_ca_pem()))
        );
        assert_ne!(verified.root_ca_sha256(), verified.mesh_ca_sha256());
        let (_, vcek_not_after) =
            crate::certificate_validity_epoch_millis(&captured_attestation().vcek_der).unwrap();
        assert_eq!(verified.vcek_expires_at_epoch_ms(), vcek_not_after);
    }

    #[test]
    fn expected_manifest_digest_accepts_prefix_and_uppercase() {
        let prefixed = format!("sha256:{}", MANIFEST_SHA256.to_ascii_uppercase());
        assert!(verify_bytes(DOCUMENT, &nonce(), &prefixed, VERIFIED_AT_MS).is_ok());
    }

    #[test]
    fn reencoding_the_document_and_identity_proto_rewrite_still_verify() {
        // The mutation helpers must change nothing but what a test mutates.
        let raw = unb64(&document()["raw_attestation_doc"]);
        assert_eq!(rewrite_proto(&raw, &[1, 28], &mut |_| {}), raw);
        assert_eq!(rewrite_proto(&raw, &[2, 3], &mut |_| {}), raw);
        assert!(verify_document(&document(), MANIFEST_SHA256).is_ok());
    }

    #[test]
    fn policies_are_not_covered_by_the_report_signature_or_report_data() {
        // The fixture's `policies` was trimmed from nine blobs to one; serving
        // a different multiset of manifest-listed policies must not disturb
        // any cryptographic check.
        let mut document = document();
        let policy = document["policies"][0].clone();
        document["policies"] = json!([policy, policy]);
        let verified = verify_document(&document, MANIFEST_SHA256).unwrap();
        assert_eq!(verified.policies().len(), 1);
    }

    // -- nonce, manifest pin, attestation type ------------------------------

    #[test]
    fn wrong_nonce_fails() {
        let mut wrong = nonce();
        wrong[0] ^= 1;
        assert_rejected(
            verify_bytes(DOCUMENT, &wrong, MANIFEST_SHA256, VERIFIED_AT_MS),
            REPORT_DATA_UNBOUND,
        );
        for bad_len in [&nonce()[..31], &[nonce(), vec![0]].concat()[..], &[]] {
            assert_rejected(
                verify_bytes(DOCUMENT, bad_len, MANIFEST_SHA256, VERIFIED_AT_MS),
                "nonce must be 32 bytes",
            );
        }
    }

    #[test]
    fn wrong_expected_manifest_digest_fails() {
        let wrong = format!("0{}", &MANIFEST_SHA256[1..]);
        assert_rejected(
            verify_bytes(DOCUMENT, &nonce(), &wrong, VERIFIED_AT_MS),
            "does not match the pinned manifest digest",
        );
        for malformed in ["", "sha256:", &MANIFEST_SHA256[..63], "sha512:00", "zz"] {
            assert_rejected(
                verify_bytes(DOCUMENT, &nonce(), malformed, VERIFIED_AT_MS),
                "expected manifest digest must be 64 hexadecimal characters",
            );
        }
    }

    #[test]
    fn non_snp_attestation_type_is_refused() {
        for attestation_type in [
            json!([1, 3, 9901, 2, 2]), // TDX
            json!([1, 3, 9901, 2]),
            json!([1, 3, 9901, 2, 1, 0]),
            json!([]),
        ] {
            let mut document = document();
            document["attestation_type"] = attestation_type;
            assert_rejected(
                verify_document(&document, MANIFEST_SHA256),
                "unsupported Privatemode attestation_type",
            );
        }
    }

    // -- report and chain mutations -----------------------------------------

    #[test]
    fn flipped_report_bytes_fail_the_signature() {
        let fields = [
            ("policy-adjacent family_id", 4, 0),
            ("report_data", 11, 0),
            ("report_data tail", 11, 63),
            ("measurement", 12, 0),
            ("host_data", 13, 0),
            ("chip_id", 19, 0),
            ("signature r", 28, 0),
            ("signature s", 28, 72),
        ];
        for (name, field, index) in fields {
            let document = with_proto_mutation(&[1, field], |bytes| bytes[index] ^= 0x01);
            let error = verify_document(&document, MANIFEST_SHA256)
                .expect_err(name)
                .to_string();
            assert!(error.contains(SIGNATURE_INVALID), "{name}: {error}");
        }
    }

    #[test]
    fn signature_padding_and_field_lengths_are_enforced() {
        let document = with_proto_mutation(&[1, 28], |bytes| bytes[48] = 1);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "SEV-SNP P-384 signature has non-zero padding",
        );
        let document = with_proto_mutation(&[1, 12], |bytes| bytes.push(0));
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "sevsnp.Report measurement is 49 bytes, expected 48",
        );
        let document = with_proto_mutation(&[1], |report| report.truncate(report.len() - 1));
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "truncated protobuf",
        );
    }

    #[test]
    fn embedded_chain_must_be_the_pinned_genoa_chain() {
        for (name, field) in [("ask", 2), ("ark", 3)] {
            let document = with_proto_mutation(&[2, field], |der| {
                let last = der.len() - 1;
                der[last] ^= 0x01;
            });
            let error = verify_document(&document, MANIFEST_SHA256)
                .expect_err(name)
                .to_string();
            assert!(
                error.contains("embedded AMD ARK/ASK are not the pinned AMD Genoa certificates"),
                "{name}: {error}"
            );
        }
        // Swapping ARK and ASK is still "not the pinned pair".
        let attestation = captured_attestation();
        let document = with_proto_mutation(&[2, 2], |der| *der = attestation.ark_der.clone());
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "embedded AMD ARK/ASK are not the pinned AMD Genoa certificates",
        );
        // A VCEK whose signature no longer verifies under the pinned ASK.
        let document = with_proto_mutation(&[2, 1], |der| {
            let last = der.len() - 1;
            der[last] ^= 0x01;
        });
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "AMD certificate signature is invalid",
        );
        // The pinned ASK presented as the VCEK does not chain as a VCEK.
        let document = with_proto_mutation(&[2, 1], |der| *der = attestation.ask_der.clone());
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "VCEK does not chain to the pinned AMD Genoa ARK",
        );
    }

    #[test]
    fn vcek_validity_is_enforced_by_the_clock() {
        let (not_before, not_after) =
            crate::certificate_validity_epoch_millis(&captured_attestation().vcek_der).unwrap();
        assert!((not_before..not_after).contains(&VERIFIED_AT_MS));
        // Just inside the VCEK window the next check to fail is the CRL's:
        // both boundary instants are outside the fixture CRL's window, which
        // proves the VCEK check passed.
        for inside in [not_before, not_after - 1] {
            assert_rejected(
                verify_bytes(DOCUMENT, &nonce(), MANIFEST_SHA256, inside),
                "AMD KDS CRL is outside its validity period",
            );
        }
        for outside in [0, not_before - 1, not_after, u64::MAX] {
            assert_rejected(
                verify_bytes(DOCUMENT, &nonce(), MANIFEST_SHA256, outside),
                "Genoa VCEK is outside its validity period",
            );
        }
    }

    #[test]
    fn amd_crl_is_a_required_verified_input() {
        let nonce = nonce();
        let verify = |amd_crl: &[u8], now_epoch_ms: u64| {
            verify_privatemode_attestation_at(
                &PrivatemodeAttestationRequest {
                    attestation_document: DOCUMENT,
                    nonce: &nonce,
                    expected_manifest_sha256: MANIFEST_SHA256,
                    amd_crl,
                },
                now_epoch_ms,
            )
        };
        assert_rejected(verify(b"", VERIFIED_AT_MS), "AMD KDS CRL is not a DER CRL");
        let mut tampered = AMD_CRL.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_rejected(
            verify(&tampered, VERIFIED_AT_MS),
            "AMD KDS CRL signature is invalid",
        );
        assert_rejected(
            verify(AMD_CRL, CRL_NEXT_UPDATE_MS),
            "AMD KDS CRL is outside its validity period",
        );
    }

    // -- report_data binding -------------------------------------------------

    #[test]
    fn swapped_coordinator_cas_fail_report_data() {
        let original = document();
        let mut swapped = original.clone();
        swapped["root_ca"] = original["mesh_ca"].clone();
        swapped["mesh_ca"] = original["root_ca"].clone();
        assert_rejected(
            verify_document(&swapped, MANIFEST_SHA256),
            REPORT_DATA_UNBOUND,
        );
        for (field, replacement) in [("root_ca", "mesh_ca"), ("mesh_ca", "root_ca")] {
            let mut document = original.clone();
            document[field] = original[replacement].clone();
            assert_rejected(
                verify_document(&document, MANIFEST_SHA256),
                REPORT_DATA_UNBOUND,
            );
        }
        // Same certificate, different PEM bytes: the binding is over the bytes.
        let mut document = original.clone();
        let mut pem = unb64(&original["root_ca"]);
        pem.push(b'\n');
        document["root_ca"] = json!(b64(&pem));
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            REPORT_DATA_UNBOUND,
        );
    }

    #[test]
    fn malformed_coordinator_cas_are_errors() {
        for field in ["root_ca", "mesh_ca"] {
            let mut document = document();
            document[field] = json!("not base64!");
            assert_rejected(
                verify_document(&document, MANIFEST_SHA256),
                &format!("field {field} is not base64"),
            );
            document[field] = json!(b64(b"not a certificate"));
            assert_rejected(
                verify_document(&document, MANIFEST_SHA256),
                &format!("{field} is not a single PEM certificate"),
            );
            document[field] = json!(b64(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            ));
            assert_rejected(
                verify_document(&document, MANIFEST_SHA256),
                "invalid X.509 certificate",
            );
        }
    }

    #[test]
    fn extra_manifests_fail() {
        let original = document();
        let active = original["manifests"][0].clone();
        let other = json!(b64(b"{\"Policies\":{},\"ReferenceValues\":{}}"));

        // History extended on either side while the active manifest stays the
        // pinned one: only the transition digest in report_data catches this.
        for manifests in [
            json!([other, active]),
            json!([active, active]),
            json!([active, other, active]),
        ] {
            let mut document = original.clone();
            document["manifests"] = manifests;
            assert_rejected(
                verify_document(&document, MANIFEST_SHA256),
                REPORT_DATA_UNBOUND,
            );
        }
        // A different manifest appended becomes the active one.
        let mut document = original.clone();
        document["manifests"] = json!([active, other]);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "does not match the pinned manifest digest",
        );
        let mut document = original.clone();
        document["manifests"] = json!([]);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "carries no manifests",
        );
    }

    #[test]
    fn edited_manifest_that_still_satisfies_the_report_fails_report_data() {
        // Control for the reference-value tests below: a manifest the report
        // still satisfies, pinned by the caller, is nonetheless not the
        // manifest the coordinator attested to.
        let (document, digest) = with_manifest_edit(|manifest| {
            manifest["SeedshareOwnerPubKeys"] = json!([]);
        });
        assert_ne!(digest, MANIFEST_SHA256);
        assert_rejected(verify_document(&document, &digest), REPORT_DATA_UNBOUND);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "does not match the pinned manifest digest",
        );
    }

    // -- manifest reference values -------------------------------------------

    #[track_caller]
    fn assert_manifest_edit_rejected(edit: impl FnOnce(&mut Value), expected: &str) {
        let (document, digest) = with_manifest_edit(edit);
        assert_rejected(verify_document(&document, &digest), expected);
    }

    #[test]
    fn policies_of_superseded_manifests_are_admissible() {
        // A Coordinator serves the policies of every manifest in its history.
        let old_policy = b"package policy\n# superseded".to_vec();
        let old_key = hex(&sha256(&old_policy));
        let old_manifest = json!({ "Policies": { old_key.to_uppercase(): {} } });
        let active = unb64(&document()["manifests"][0]);
        let coordinator_policy = unb64(&document()["policies"][0]);
        let host_data = sha256(&coordinator_policy);

        let active_only = history_policy_keys(std::slice::from_ref(&active)).unwrap();
        assert_eq!(active_only.len(), 9);
        let served = vec![coordinator_policy.clone(), old_policy.clone()];
        assert_rejected_message(
            verify_policies(served.clone(), &active_only, &host_data),
            "does not hash to a Policies key of any manifest in the history",
        );

        let history = [serde_json::to_vec(&old_manifest).unwrap(), active];
        let keys = history_policy_keys(&history).unwrap();
        assert_eq!(keys.len(), 10);
        let policies = verify_policies(served, &keys, &host_data).unwrap();
        assert_eq!(policies.len(), 2);
        assert!(policies.contains_key(&old_key));
        // A policy no manifest names is still refused, and host_data must be
        // served whatever else is.
        assert_rejected_message(
            verify_policies(vec![b"unlisted".to_vec()], &keys, &host_data),
            "does not hash to a Policies key",
        );
        assert_rejected_message(
            verify_policies(vec![old_policy], &keys, &host_data),
            "host_data does not match any served",
        );
        // Only the keys of a superseded manifest are read.
        assert!(history_policy_keys(&[b"{\"ReferenceValues\": 7}".to_vec()])
            .unwrap()
            .is_empty());
        assert!(history_policy_keys(&[b"not json".to_vec()]).is_err());
    }

    fn assert_rejected_message<T: std::fmt::Debug>(result: Result<T>, expected: &str) {
        let error = result.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }

    #[test]
    fn active_policy_keys_are_reported_apart_from_served_policies() {
        let verified = verify_document(&document(), MANIFEST_SHA256).unwrap();
        assert_eq!(verified.active_policy_sha256s().len(), 9);
        assert_eq!(verified.policies().len(), 1);
        assert!(verified
            .active_policy_sha256s()
            .contains(verified.coordinator_policy_sha256()));
    }

    #[test]
    fn reserved_report_bits_and_firmware_ordering_are_enforced() {
        let report = captured_attestation().report;
        assert!(ensure_well_formed_report(&report).is_ok());
        let rejected = |mutate: &dyn Fn(&mut Vec<u8>), expected: &str| {
            let mut report = report.clone();
            mutate(&mut report);
            assert_rejected_message(ensure_well_formed_report(&report), expected);
        };
        // Guest policy: bit 17 must be one, bits 26 and up zero.
        rejected(&|r| r[POLICY_OFFSET + 2] &= !0x02, "reserved bit 17");
        rejected(
            &|r| r[POLICY_OFFSET + 3] |= 0x04,
            "guest policy has reserved",
        );
        rejected(
            &|r| r[POLICY_OFFSET + 7] |= 0x80,
            "guest policy has reserved",
        );
        // Platform info: bits 8 and up zero.
        rejected(
            &|r| r[PLATFORM_INFO_OFFSET + 1] |= 0x01,
            "platform info has reserved",
        );
        // Reserved TCB bytes in each of the four TCB fields.
        for tcb in [REPORTED_TCB, CURRENT_TCB, COMMITTED_TCB, LAUNCH_TCB] {
            rejected(&|r| r[tcb.start + 3] = 1, "reserved SPL bytes");
        }
        // Committed firmware must not be ahead of current firmware.
        rejected(
            &|r| r[COMMITTED_TCB.start + 7] = r[CURRENT_TCB.start + 7] + 1,
            "committed TCB is ahead",
        );
        rejected(
            &|r| r[COMMITTED_VERSION_OFFSET + 2] = r[CURRENT_VERSION_OFFSET + 2] + 1,
            "committed firmware version is ahead",
        );
        rejected(
            &|r| {
                r[COMMITTED_VERSION_OFFSET + 2] = r[CURRENT_VERSION_OFFSET + 2];
                r[COMMITTED_VERSION_OFFSET + 1] = r[CURRENT_VERSION_OFFSET + 1];
                r[COMMITTED_VERSION_OFFSET] = r[CURRENT_VERSION_OFFSET] + 1;
            },
            "committed firmware version is ahead",
        );
    }

    #[test]
    fn amd_bulletin_tcb_floor_rejects_the_capture_lowered_below_it() {
        // The capture is a Genoa B1 host above the floor (SNP 0x17,
        // microcode 0x54). A signed report below the floor cannot be made,
        // so the call in `verify_hardware` is covered by inspection only;
        // this exercises the check on the capture's report bytes.
        let report = captured_attestation().report;
        let check = |report: &[u8]| {
            verify_amd_bulletin_tcb(report, &report[REPORTED_TCB], &report[CURRENT_TCB])
        };
        assert!(check(&report).is_ok());
        assert!(report[REPORTED_TCB][6] >= 0x17 && report[REPORTED_TCB][7] >= 0x54);
        for (tcb, index, value) in [
            (REPORTED_TCB, 6, 0x16),
            (REPORTED_TCB, 7, 0x53),
            (CURRENT_TCB, 6, 0x16),
            (CURRENT_TCB, 7, 0x53),
        ] {
            let mut below = report.clone();
            below[tcb.start + index] = value;
            let error = check(&below).unwrap_err().to_string();
            assert!(error.contains("AMD-SB-3019"), "{error}");
        }
    }

    #[test]
    fn host_data_must_be_the_manifests_coordinator_policy() {
        let coordinator = "406514f48699bef307a8694334d145f7826730563ab40e6fa7d5339c839efe2b";
        let rejected = "host_data is not the manifest's coordinator policy";
        // The attested pod's policy loses the coordinator role, takes a
        // workload role, or leaves the manifest.
        assert_manifest_edit_rejected(
            |manifest| {
                assert_eq!(manifest["Policies"][coordinator]["Role"], "coordinator");
                manifest["Policies"][coordinator]
                    .as_object_mut()
                    .unwrap()
                    .remove("Role");
            },
            rejected,
        );
        assert_manifest_edit_rejected(
            |manifest| manifest["Policies"][coordinator]["Role"] = json!("workload"),
            rejected,
        );
        assert_manifest_edit_rejected(
            |manifest| {
                manifest["Policies"]
                    .as_object_mut()
                    .unwrap()
                    .remove(coordinator);
            },
            rejected,
        );
    }

    #[test]
    fn minimum_tcb_above_the_report_fails() {
        // The capture's reported and launch TCB sit exactly at MinimumTCB
        // (bootloader 12, TEE 0, SNP 28, microcode 88).
        for (component, at_minimum) in [
            ("BootloaderVersion", 12),
            ("TEEVersion", 0),
            ("SNPVersion", 28),
            ("MicrocodeVersion", 88),
        ] {
            assert_manifest_edit_rejected(
                |manifest| {
                    assert_eq!(snp_entry(manifest)["MinimumTCB"][component], at_minimum);
                    snp_entry(manifest)["MinimumTCB"][component] = json!(at_minimum + 1);
                },
                "launch TCB is below MinimumTCB",
            );
        }
        assert_manifest_edit_rejected(
            |manifest| {
                snp_entry(manifest)["MinimumTCB"]
                    .as_object_mut()
                    .unwrap()
                    .remove("SNPVersion");
            },
            "Privatemode manifest is malformed",
        );
    }

    #[test]
    fn chip_id_allowlist_is_enforced_and_fails_closed() {
        let not_allowed = "report chip id is not in AllowedChipIDs";
        assert_manifest_edit_rejected(
            |manifest| {
                let ids = snp_entry(manifest)["AllowedChipIDs"]
                    .as_array_mut()
                    .unwrap();
                let before = ids.len();
                ids.retain(|id| !id.as_str().unwrap().eq_ignore_ascii_case(CHIP_ID_HEX));
                assert_eq!(ids.len(), before - 1);
            },
            not_allowed,
        );
        assert_manifest_edit_rejected(
            |manifest| snp_entry(manifest)["AllowedChipIDs"] = json!([]),
            not_allowed,
        );
        assert_manifest_edit_rejected(
            |manifest| {
                snp_entry(manifest)
                    .as_object_mut()
                    .unwrap()
                    .remove("AllowedChipIDs");
            },
            not_allowed,
        );
        // A truncated chip id is not a match.
        assert_manifest_edit_rejected(
            |manifest| snp_entry(manifest)["AllowedChipIDs"] = json!([&CHIP_ID_HEX[..126]]),
            not_allowed,
        );
    }

    #[test]
    fn guest_policy_and_platform_info_flags_are_enforced() {
        // The capture: guest policy 0x252013a (ABI 1.58, single socket,
        // AES-256-XTS, page-swap disable); platform info 0x24 (ECC, alias check).
        for (section, flag, value, expected) in [
            (
                "GuestPolicy",
                "RAPLDis",
                json!(true),
                "guest policy: required RAPL disable is absent",
            ),
            (
                "GuestPolicy",
                "CipherTextHidingDRAM",
                json!(true),
                "guest policy: required DRAM ciphertext hiding is absent",
            ),
            (
                "GuestPolicy",
                "ABIMinor",
                json!(59),
                "guest policy: report ABI version is below the required version",
            ),
            (
                "GuestPolicy",
                "ABIMajor",
                json!(2),
                "guest policy: report ABI version is below the required version",
            ),
            (
                "PlatformInfo",
                "RAPLDisabled",
                json!(true),
                "platform info: required RAPL disable is not in effect",
            ),
            (
                "PlatformInfo",
                "CiphertextHidingDRAMEnabled",
                json!(true),
                "platform info: required DRAM ciphertext hiding is not enforced",
            ),
        ] {
            assert_manifest_edit_rejected(
                |manifest| snp_entry(manifest)[section][flag] = value,
                expected,
            );
        }
    }

    #[test]
    fn measurement_mitigations_and_product_are_enforced() {
        assert_manifest_edit_rejected(
            |manifest| {
                let flipped = format!("0{}", &MEASUREMENT_HEX[1..]);
                snp_entry(manifest)["TrustedMeasurement"] = json!(flipped);
            },
            "launch measurement does not equal TrustedMeasurement",
        );
        assert_manifest_edit_rejected(
            |manifest| snp_entry(manifest)["TrustedMeasurement"] = json!(&MEASUREMENT_HEX[..94]),
            "launch measurement does not equal TrustedMeasurement",
        );
        // The capture's mitigation vectors are both 0xf.
        assert_manifest_edit_rejected(
            |manifest| snp_entry(manifest)["MinimumMitigationVector"] = json!(0x1f),
            "mitigation vectors are below MinimumMitigationVector",
        );
        for edit in [
            (|manifest: &mut Value| snp_entry(manifest)["ProductName"] = json!("Milan"))
                as fn(&mut Value),
            |manifest| manifest["ReferenceValues"]["snp"] = json!([]),
            |manifest| {
                manifest["ReferenceValues"]
                    .as_object_mut()
                    .unwrap()
                    .remove("snp");
            },
        ] {
            assert_manifest_edit_rejected(edit, "no SNP reference values for Genoa");
        }
    }

    #[test]
    fn one_fully_satisfied_reference_value_is_required() {
        // Two entries that each fail a different check do not add up to a pass.
        assert_manifest_edit_rejected(
            |manifest| {
                let mut wrong_chip = snp_entry(manifest).clone();
                wrong_chip["AllowedChipIDs"] = json!(["00"]);
                let mut wrong_measurement = snp_entry(manifest).clone();
                wrong_measurement["TrustedMeasurement"] = json!("00".repeat(48));
                manifest["ReferenceValues"]["snp"] = json!([wrong_chip, wrong_measurement]);
            },
            "SNP reference value 0 is not satisfied: report chip id is not in AllowedChipIDs",
        );
        // An unsatisfied entry ahead of the matching one does not block it;
        // verification then proceeds to (and fails at) the report_data binding.
        let (document, digest) = with_manifest_edit(|manifest| {
            let mut wrong_chip = snp_entry(manifest).clone();
            wrong_chip["AllowedChipIDs"] = json!([]);
            let real = snp_entry(manifest).clone();
            manifest["ReferenceValues"]["snp"] = json!([wrong_chip, real]);
        });
        assert_rejected(verify_document(&document, &digest), REPORT_DATA_UNBOUND);
    }

    #[test]
    fn reference_value_checks_on_report_side_mutations() {
        // These fields are covered by the report signature, so the mutated
        // reports are checked against the reference value directly.
        let report = captured_attestation().report;
        let entry = captured_reference_value();
        assert_eq!(check_reference_value(&report, &entry), Ok(()));

        let mutated = |offset: usize, value: u8| {
            let mut report = report.clone();
            report[offset] = value;
            check_reference_value(&report, &entry).unwrap_err()
        };
        assert_eq!(mutated(VMPL_OFFSET, 1), "report VMPL 1 is not 0");
        assert_eq!(
            mutated(MEASUREMENT.start, 0),
            "launch measurement does not equal TrustedMeasurement"
        );
        assert_eq!(
            mutated(CHIP_ID.start, 0),
            "report chip id is not in AllowedChipIDs"
        );
        assert_eq!(
            mutated(REPORTED_TCB.start + 6, 27),
            "reported TCB is below MinimumTCB"
        );
        assert_eq!(
            mutated(LAUNCH_TCB.start + 7, 87),
            "launch TCB is below MinimumTCB"
        );
        assert_eq!(
            mutated(CURRENT_TCB.start, 11),
            "committed TCB exceeds current TCB"
        );
        assert_eq!(
            mutated(CURRENT_MIT_VECTOR_OFFSET, 0x7),
            "mitigation vectors are below MinimumMitigationVector"
        );
        assert_eq!(
            mutated(LAUNCH_MIT_VECTOR_OFFSET, 0xe),
            "mitigation vectors are below MinimumMitigationVector"
        );
    }

    #[test]
    fn guest_policy_bits_follow_the_manifest() {
        let required = captured_reference_value().guest_policy;
        let captured = 0x0252_013a_u64;
        assert_eq!(check_guest_policy(captured, &required), Ok(()));
        for (bit, expected) in [
            (16, "guest policy: unauthorized SMT capability"),
            (18, "guest policy: unauthorized migration-agent capability"),
            (19, "guest policy: unauthorized debug capability"),
            (21, "guest policy: unauthorized CXL capability"),
        ] {
            assert_eq!(
                check_guest_policy(captured | (1 << bit), &required).unwrap_err(),
                expected
            );
        }
        for (bit, expected) in [
            (
                20,
                "guest policy: required single-socket restriction is absent",
            ),
            (
                22,
                "guest policy: required AES-256-XTS memory encryption is absent",
            ),
            (25, "guest policy: required page-swap disable is absent"),
        ] {
            assert_eq!(
                check_guest_policy(captured & !(1 << bit), &required).unwrap_err(),
                expected
            );
        }
        assert_eq!(
            check_guest_policy(captured - 1, &required).unwrap_err(),
            "guest policy: report ABI version is below the required version"
        );
        // A manifest cannot authorize debug or migration: refused regardless.
        assert!(ensure_baseline_guest_policy(captured).is_ok());
        assert!(ensure_baseline_guest_policy(captured | (1 << 19)).is_err());
        assert!(ensure_baseline_guest_policy(captured | (1 << 18)).is_err());
    }

    #[test]
    fn platform_info_bits_follow_the_manifest() {
        let required = captured_reference_value().platform_info;
        let captured = 0x24_u64;
        assert_eq!(check_platform_info(captured, &required), Ok(()));
        for (bit, expected) in [
            (0, "platform info: unauthorized SMT enabled"),
            (1, "platform info: unauthorized TSME enabled"),
            (6, "platform info: reserved bit 6 is set"),
            (7, "platform info: unauthorized SEV-TIO enabled"),
        ] {
            assert_eq!(
                check_platform_info(captured | (1 << bit), &required).unwrap_err(),
                expected
            );
        }
        for (bit, expected) in [
            (2, "platform info: required ECC is not enabled"),
            (
                5,
                "platform info: required memory alias check is not complete",
            ),
        ] {
            assert_eq!(
                check_platform_info(captured & !(1 << bit), &required).unwrap_err(),
                expected
            );
        }
    }

    #[test]
    fn non_genoa_cpuid_is_refused() {
        let mut report = captured_attestation().report;
        assert_eq!(
            report[CPUID_FAMILY_OFFSET..CPUID_FAMILY_OFFSET + 3],
            [0x19, 0x11, 0x01]
        );
        assert!(ensure_genoa_cpuid(&report, 5).is_ok());
        report[CPUID_FAMILY_OFFSET + 1] = 0x01; // Milan
        assert!(ensure_genoa_cpuid(&report, 5).is_err());
        report[CPUID_FAMILY_OFFSET] = 0x1A; // Turin
        report[CPUID_FAMILY_OFFSET + 1] = 0x11;
        assert!(ensure_genoa_cpuid(&report, 5).is_err());
    }

    // -- policies ------------------------------------------------------------

    #[test]
    fn policy_not_in_manifest_fails() {
        let not_listed = "does not hash to a Policies key";
        let mut with_extra = document();
        with_extra["policies"]
            .as_array_mut()
            .unwrap()
            .push(json!(b64(b"package agent_policy\ndefault allow := true\n")));
        assert_rejected(verify_document(&with_extra, MANIFEST_SHA256), not_listed);

        let mut tampered = document();
        let mut policy = unb64(&tampered["policies"][0]);
        policy.push(b'\n');
        tampered["policies"] = json!([b64(&policy)]);
        assert_rejected(verify_document(&tampered, MANIFEST_SHA256), not_listed);

        let mut none = document();
        none["policies"] = json!([]);
        assert_rejected(
            verify_document(&none, MANIFEST_SHA256),
            "carries no policies",
        );
        none.as_object_mut().unwrap().remove("policies");
        assert_rejected(
            verify_document(&none, MANIFEST_SHA256),
            "carries no policies",
        );

        let mut bad = document();
        bad["policies"] = json!(["***"]);
        assert_rejected(
            verify_document(&bad, MANIFEST_SHA256),
            "field policies[] is not base64",
        );
    }

    #[test]
    fn host_data_must_name_a_served_policy() {
        let coordinator = b"coordinator policy".to_vec();
        let workload = b"workload policy".to_vec();
        let keys: BTreeSet<String> = [&coordinator, &workload]
            .iter()
            .map(|blob| hex(&sha256(blob)))
            .collect();
        let host_data = sha256(&coordinator);

        let both = verify_policies(
            vec![workload.clone(), coordinator.clone()],
            &keys,
            &host_data,
        )
        .unwrap();
        assert_eq!(both.len(), 2);
        assert_eq!(both[&hex(&host_data)], coordinator);

        // Listed in the manifest, but the coordinator's own policy is withheld.
        let error = verify_policies(vec![workload.clone()], &keys, &host_data)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("host_data does not match any served"),
            "{error}"
        );
        // Served, but the manifest does not list it.
        let only_workload: BTreeSet<String> = [hex(&sha256(&workload))].into();
        let error = verify_policies(vec![coordinator, workload], &only_workload, &host_data)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not hash to a Policies key"), "{error}");
        // No manifest keys at all.
        assert!(verify_policies(vec![b"x".to_vec()], &BTreeSet::new(), &host_data).is_err());
    }

    // -- malformed and oversized input ----------------------------------------

    #[test]
    fn malformed_documents_are_errors() {
        let not_json = "is not the expected JSON";
        for bytes in [
            &b""[..],
            b"{",
            b"[]",
            b"null",
            &DOCUMENT[..DOCUMENT.len() / 2],
        ] {
            assert_rejected(
                verify_bytes(bytes, &nonce(), MANIFEST_SHA256, VERIFIED_AT_MS),
                not_json,
            );
        }
        for field in [
            "raw_attestation_doc",
            "attestation_type",
            "manifests",
            "root_ca",
            "mesh_ca",
        ] {
            let mut document = document();
            document.as_object_mut().unwrap().remove(field);
            assert_rejected(verify_document(&document, MANIFEST_SHA256), not_json);
        }
        let mut document = document();
        document["raw_attestation_doc"] = json!("%%%");
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "field raw_attestation_doc is not base64",
        );
        document["raw_attestation_doc"] = json!(b64(b"\xff\xff\xff"));
        assert_rejected(verify_document(&document, MANIFEST_SHA256), "protobuf");
        let mut document = self::document();
        document["manifests"] = json!(["@@@"]);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "field manifests[] is not base64",
        );
        // A pinned "manifest" that is not a manifest.
        let garbage = b"not json".to_vec();
        document["manifests"] = json!([b64(&garbage)]);
        assert_rejected(
            verify_document(&document, &hex(&sha256(&garbage))),
            "Privatemode manifest is malformed",
        );
    }

    #[test]
    fn oversized_inputs_are_rejected() {
        let padded = [DOCUMENT, &vec![b' '; MAX_DOCUMENT_BYTES][..]].concat();
        assert_rejected(
            verify_bytes(&padded, &nonce(), MANIFEST_SHA256, VERIFIED_AT_MS),
            "document exceeds the size limit",
        );

        let original = document();
        let mut document = original.clone();
        document["manifests"] = json!(vec![original["manifests"][0].clone(); MAX_MANIFESTS + 1]);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "too many manifests",
        );
        let mut document = original.clone();
        document["manifests"] = json!([b64(&vec![b' '; MAX_MANIFEST_BYTES + 1])]);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "field manifests[] exceeds the size limit",
        );
        let mut document = original.clone();
        document["policies"] = json!(vec!["AA=="; MAX_POLICIES + 1]);
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "too many policies",
        );
        let mut document = original.clone();
        document["raw_attestation_doc"] = json!(b64(&vec![0; MAX_RAW_ATTESTATION_BYTES + 1]));
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "field raw_attestation_doc exceeds the size limit",
        );
        let mut document = original.clone();
        document["mesh_ca"] = json!(b64(&vec![b'-'; MAX_CA_PEM_BYTES + 1]));
        assert_rejected(
            verify_document(&document, MANIFEST_SHA256),
            "field mesh_ca exceeds the size limit",
        );
        assert_manifest_edit_rejected(
            |manifest| {
                let entry = snp_entry(manifest).clone();
                manifest["ReferenceValues"]["snp"] =
                    json!(vec![entry; MAX_SNP_REFERENCE_VALUES + 1]);
            },
            "too many SNP reference values",
        );
        assert_manifest_edit_rejected(
            |manifest| {
                snp_entry(manifest)["AllowedChipIDs"] =
                    json!(vec![CHIP_ID_HEX; MAX_ALLOWED_CHIP_IDS + 1]);
            },
            "AllowedChipIDs has too many entries",
        );
    }

    // -- protobuf decoder and transition chain ---------------------------------

    #[test]
    fn protobuf_decoder_rejects_malformed_and_ambiguous_input() {
        let raw = unb64(&document()["raw_attestation_doc"]);
        assert_eq!(captured_attestation().report.len(), REPORT_LEN);

        // A second `report` field would make "which report was verified" ambiguous.
        let report_message = match &owned_fields(&raw)[0].1 {
            OwnedValue::Bytes(bytes) => bytes.clone(),
            OwnedValue::Varint(_) => panic!("report is a message"),
        };
        let mut duplicated = raw.clone();
        duplicated.extend(encode_fields(&[(1, OwnedValue::Bytes(report_message))]));
        assert!(parse_attestation(&duplicated).is_err());

        // Same inside the report: a second measurement field.
        let duplicated_measurement = rewrite_proto(&raw, &[1], &mut |report| {
            report.extend(encode_fields(&[(12, OwnedValue::Bytes(vec![0; 48]))]));
        });
        assert!(parse_attestation(&duplicated_measurement).is_err());

        // A bytes field sent as a varint, and a varint that does not fit its slot.
        let wrong_type = rewrite_proto(&raw, &[1], &mut |report| {
            let mut fields = owned_fields(report);
            fields.retain(|(number, _)| *number != 12);
            fields.push((12, OwnedValue::Varint(1)));
            *report = encode_fields(&fields);
        });
        assert!(parse_attestation(&wrong_type).is_err());
        let wide_version = rewrite_proto(&raw, &[1], &mut |report| {
            let mut fields = owned_fields(report);
            fields[0] = (1, OwnedValue::Varint(u64::from(u32::MAX) + 5));
            *report = encode_fields(&fields);
        });
        assert!(parse_attestation(&wide_version).is_err());

        assert!(wire_fields(&[0x08]).is_err()); // truncated varint
        assert!(wire_fields(&[0x0a, 0x05, 0x00]).is_err()); // truncated bytes
        assert!(wire_fields(&[0x00, 0x00]).is_err()); // field number 0
        assert!(wire_fields(&[0x0b]).is_err()); // group wire type
        assert!(wire_fields(&[0x09, 0, 0, 0]).is_err()); // truncated fixed64
        let mut pos = 0;
        assert_eq!(
            read_varint(
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
                &mut pos
            )
            .unwrap(),
            u64::MAX
        );
        let mut pos = 0;
        assert!(read_varint(
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
            &mut pos
        )
        .is_err());
        // Missing certificate chain.
        assert!(parse_attestation(&raw[..1028]).is_err());
    }

    #[test]
    fn rebuilt_report_matches_the_abi_layout() {
        let report = captured_attestation().report;
        assert_eq!(le_u32(&report, 0).unwrap(), 5);
        assert_eq!(le_u32(&report, 4).unwrap(), 2);
        assert_eq!(le_u64(&report, POLICY_OFFSET), 0x0252_013a);
        assert_eq!(le_u64(&report, PLATFORM_INFO_OFFSET), 0x24);
        assert_eq!(
            report[REPORTED_TCB],
            [12, 0, 0, 0, 0, 0, 28, 88],
            "bootloader, TEE, reserved x4, SNP, microcode"
        );
        assert_eq!(hex(&report[MEASUREMENT]), MEASUREMENT_HEX);
        assert_eq!(hex(&report[CHIP_ID]), CHIP_ID_HEX);
        assert_eq!(hex(&report[HOST_DATA]), COORDINATOR_POLICY_SHA256);
        assert_eq!(report[0x1E8..0x1EB], [1, 58, 1]);
        assert_eq!(le_u64(&report, LAUNCH_MIT_VECTOR_OFFSET), 0xf);
        assert_eq!(le_u64(&report, CURRENT_MIT_VECTOR_OFFSET), 0xf);
    }

    #[test]
    fn transition_digest_covers_the_whole_ordered_history() {
        let a = b"manifest-a".to_vec();
        let b = b"manifest-b".to_vec();
        assert_eq!(transition_digest(&[]), [0; 32]);
        // t_0 = SHA-256(SHA-256(m_0) || 0^32)
        let mut first = sha256(&a).to_vec();
        first.extend([0; 32]);
        assert_eq!(transition_digest(std::slice::from_ref(&a)), sha256(&first));
        let single = transition_digest(std::slice::from_ref(&a));
        let double = transition_digest(&[a.clone(), b.clone()]);
        assert_ne!(single, double);
        assert_ne!(double, transition_digest(&[b, a]));
    }
}
