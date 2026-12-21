use crate::{
    AttestationError, ChannelBindingKind, CpuTeeKind, DstackTcbInfo, GpuTeeKind, Result,
    TdxQuoteMeasurements,
};
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDigest {
    pub kind: String,
    pub name: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadImage {
    pub service: String,
    pub reference: String,
    pub digest: String,
}

impl WorkloadImage {
    /// Whether the image is fixed by a SHA-256 digest: a lowercase 64-digit
    /// digest that is not all zero, a reference ending in that digest, and a
    /// repository with no `$`, which Compose would substitute at run time.
    pub fn is_digest_pinned(&self) -> bool {
        let Some(hex) = self.digest.strip_prefix("sha256:") else {
            return false;
        };
        let Some(repository) = self.reference.strip_suffix(&format!("@{}", self.digest)) else {
            return false;
        };
        !self.service.trim().is_empty()
            && !repository.trim().is_empty()
            && !repository.contains('$')
            && hex.len() == 64
            && !hex.bytes().all(|byte| byte == b'0')
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
}

/// Parses every image in a dstack compose document into a canonical, complete
/// digest-pinned workload manifest.
///
/// A dstack `app_compose` manifest carries the Docker Compose file as the
/// string field `docker_compose_file`; that file is parsed and is
/// authoritative. A document that is itself a Compose file (root `services`)
/// is read directly. Legacy flat documents are walked recursively for `image`
/// fields so older provider responses remain verifiable.
///
/// Compose features that pull service definitions from outside the measured
/// document (`include`, `extends`) are refused: the manifest would not be
/// complete. YAML merge keys are applied first and tagged documents are
/// refused, so neither can carry those keys past the check.
pub fn parse_dstack_workload_images(app_compose: &str) -> Result<Vec<WorkloadImage>> {
    let mut document: serde_yaml::Value = serde_yaml::from_str(app_compose).map_err(|error| {
        AttestationError::InvalidEvidence(format!("dstack app_compose is not valid YAML: {error}"))
    })?;
    // Before the document's shape is looked at: a `services` key that arrives
    // through a merge key must select the Compose path like a plain one.
    resolve_compose_yaml(&mut document)?;
    let mut raw_images = Vec::new();

    if let serde_yaml::Value::Mapping(root) = &document {
        if let Some(compose_file) = root.get("docker_compose_file") {
            let compose_file = compose_file.as_str().ok_or_else(|| {
                AttestationError::InvalidEvidence(
                    "dstack app_compose docker_compose_file is not a string".into(),
                )
            })?;
            let mut compose: serde_yaml::Value =
                serde_yaml::from_str(compose_file).map_err(|error| {
                    AttestationError::InvalidEvidence(format!(
                        "dstack docker_compose_file is not valid YAML: {error}"
                    ))
                })?;
            resolve_compose_yaml(&mut compose)?;
            let services = compose
                .as_mapping()
                .filter(|compose| compose.contains_key("services"))
                .ok_or_else(|| {
                    AttestationError::InvalidEvidence(
                        "dstack docker_compose_file has no services section".into(),
                    )
                })?;
            collect_compose_service_images(services, &mut raw_images)?;
        } else if root.contains_key("services") {
            collect_compose_service_images(root, &mut raw_images)?;
        } else {
            collect_dstack_image_fields(&document, "root", &mut raw_images)?;
        }
    } else {
        collect_dstack_image_fields(&document, "root", &mut raw_images)?;
    }

    let mut images = raw_images
        .into_iter()
        .map(|(service, reference)| parse_digest_pinned_image(service, &reference))
        .collect::<Result<Vec<_>>>()?;
    images.sort();
    if images
        .windows(2)
        .any(|pair| pair[0].service == pair[1].service)
    {
        return Err(AttestationError::InvalidEvidence(
            "dstack compose repeats a workload image service".into(),
        ));
    }
    Ok(images)
}

/// Bring a Compose document to the form Compose itself evaluates.
///
/// Compose resolves YAML merge keys (`<<: *anchor`) and ignores tags it does
/// not know, so `include` or `extends` can reach it through either without
/// appearing as a plain key here. Merge keys are therefore applied before the
/// document is inspected, and a document carrying any YAML tag is refused.
fn resolve_compose_yaml(compose: &mut serde_yaml::Value) -> Result<()> {
    fn has_tag(value: &serde_yaml::Value) -> bool {
        match value {
            serde_yaml::Value::Tagged(_) => true,
            serde_yaml::Value::Mapping(mapping) => mapping
                .iter()
                .any(|(key, value)| has_tag(key) || has_tag(value)),
            serde_yaml::Value::Sequence(sequence) => sequence.iter().any(has_tag),
            _ => false,
        }
    }
    if has_tag(compose) {
        return Err(AttestationError::InvalidEvidence(
            "dstack compose uses a YAML tag, so its keys cannot be read unambiguously".into(),
        ));
    }
    compose.apply_merge().map_err(|error| {
        AttestationError::InvalidEvidence(format!(
            "dstack compose has an invalid YAML merge key: {error}"
        ))
    })?;
    // `apply_merge` does not revisit a mapping it merged in, so a merge key
    // inside a merged anchor survives as a literal `<<` key. Whatever it
    // carries has not been inspected; refuse the document.
    fn has_merge_key(value: &serde_yaml::Value) -> bool {
        match value {
            serde_yaml::Value::Mapping(mapping) => mapping
                .iter()
                .any(|(key, value)| key.as_str() == Some("<<") || has_merge_key(value)),
            serde_yaml::Value::Sequence(sequence) => sequence.iter().any(has_merge_key),
            _ => false,
        }
    }
    if has_merge_key(compose) {
        return Err(AttestationError::InvalidEvidence(
            "dstack compose nests YAML merge keys, which cannot be resolved unambiguously".into(),
        ));
    }
    Ok(())
}

/// Collect `(service, image)` for every service of a Compose document.
fn collect_compose_service_images(
    compose: &serde_yaml::Mapping,
    images: &mut Vec<(String, String)>,
) -> Result<()> {
    if compose.contains_key("include") {
        return Err(AttestationError::InvalidEvidence(
            "dstack compose uses include, so its services are not all in the measured document"
                .into(),
        ));
    }
    let services = compose
        .get("services")
        .and_then(serde_yaml::Value::as_mapping)
        .ok_or_else(|| {
            AttestationError::InvalidEvidence("dstack app_compose services is not a mapping".into())
        })?;
    for (service, config) in services {
        let service = service
            .as_str()
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| {
                AttestationError::InvalidEvidence(
                    "dstack compose has an invalid service name".into(),
                )
            })?;
        let config = config.as_mapping().ok_or_else(|| {
            AttestationError::InvalidEvidence(format!(
                "dstack compose service {service} is not a mapping"
            ))
        })?;
        if config.contains_key("extends") {
            return Err(AttestationError::InvalidEvidence(format!(
                "dstack compose service {service} uses extends, so its image is not fixed by the measured document"
            )));
        }
        let image = config
            .get("image")
            .and_then(serde_yaml::Value::as_str)
            .ok_or_else(|| {
                AttestationError::InvalidEvidence(format!(
                    "dstack compose service {service} has no digest-pinned image"
                ))
            })?;
        images.push((service.to_owned(), image.to_owned()));
    }
    Ok(())
}

fn collect_dstack_image_fields(
    value: &serde_yaml::Value,
    path: &str,
    images: &mut Vec<(String, String)>,
) -> Result<()> {
    match value {
        serde_yaml::Value::Mapping(mapping) => {
            for (key, value) in mapping {
                let key = key.as_str().unwrap_or("<non-string>");
                if key == "image" {
                    let image = value.as_str().ok_or_else(|| {
                        AttestationError::InvalidEvidence(format!(
                            "dstack compose image at {path} is not a string"
                        ))
                    })?;
                    images.push((path.to_owned(), image.to_owned()));
                } else {
                    collect_dstack_image_fields(value, &format!("{path}.{key}"), images)?;
                }
            }
        }
        serde_yaml::Value::Sequence(sequence) => {
            for (index, value) in sequence.iter().enumerate() {
                collect_dstack_image_fields(value, &format!("{path}[{index}]"), images)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_digest_pinned_image(service: String, reference: &str) -> Result<WorkloadImage> {
    let reference = reference.trim();
    let (repository, digest_hex) = reference.rsplit_once("@sha256:").ok_or_else(|| {
        AttestationError::InvalidEvidence(format!(
            "dstack compose service {service} image is not pinned by sha256 digest"
        ))
    })?;
    let digest = format!("sha256:{digest_hex}");
    let image = WorkloadImage {
        reference: format!("{repository}@{digest}"),
        service,
        digest,
    };
    // One definition of "pinned", shared with reference-value validation.
    if !image.is_digest_pinned() {
        return Err(AttestationError::InvalidEvidence(format!(
            "dstack compose service {} has an invalid sha256 image digest",
            image.service
        )));
    }
    Ok(image)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceHardware {
    pub cpu: CpuTeeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<GpuTeeKind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvidiaGpuAttestationEvidence {
    pub schema: String,
    pub attestation_format: String,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_payload_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nras_token: Option<String>,
    /// Detached per-GPU NRAS tokens keyed by submodule name (`GPU-0`, ...),
    /// as NRAS returns them beside the overall token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nras_gpu_tokens: Option<std::collections::BTreeMap<String, String>>,
}

impl NvidiaGpuAttestationEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.nvidia-gpu-attestation.v1";
    pub const NRAS_GPU_EVIDENCE_V3: &'static str = "nvidia.nras.gpu-evidence.v3";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelBindingEvidence {
    pub kind: ChannelBindingKind,
    pub public_key_digest: String,
    pub request_bound: bool,
    pub response_bound: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub tee_measurement: String,
    pub hardware: EvidenceHardware,
    pub channel_binding: ChannelBindingEvidence,
    pub attested_model: String,
    pub workload_image_digest: String,
    pub model_artifacts: Vec<ArtifactDigest>,
    pub issued_at: String,
    pub expires_at: String,
    pub expires_at_epoch_ms: u64,
}

impl FixtureEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.fixture-evidence.v1";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TinfoilTlsEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub tee_measurement: String,
    pub hardware: EvidenceHardware,
    pub report_data: String,
    pub leaf_certificate_der_base64: String,
    pub attested_model: String,
    pub workload_image_digest: String,
    pub model_artifacts: Vec<ArtifactDigest>,
    pub issued_at: String,
    pub expires_at: String,
    pub expires_at_epoch_ms: u64,
}

impl TinfoilTlsEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.tinfoil-tls-evidence.v1";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChutesE2eeEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub tee_measurement: String,
    pub hardware: EvidenceHardware,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_attestation: Option<NvidiaGpuAttestationEvidence>,
    pub report_data: String,
    pub nonce: String,
    #[serde(rename = "e2e_pubkey", alias = "e2e_public_key")]
    pub e2e_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_model: Option<String>,
    pub workload_image_digest: String,
    pub model_artifacts: Vec<ArtifactDigest>,
    pub issued_at: String,
    pub expires_at: String,
    pub expires_at_epoch_ms: u64,
}

impl ChutesE2eeEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.chutes-e2ee-evidence.v1";
}

/// A verifier-originated capture of Chutes' production single-instance TEE
/// evidence. The dynamic ML-KEM key is deliberately carried in the evidence
/// instead of pinned as a static route reference: the verified TDX quote binds
/// the fresh challenge, that key, and the instance certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChutesLiveEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub requested_model: String,
    pub policy_digest: String,
    pub request_nonce: String,
    pub evidence_endpoint: String,
    pub chute_id: String,
    pub instance_id: String,
    pub e2e_public_key_base64: String,
    pub quote_base64: String,
    pub certificate_der_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_attestation: Option<NvidiaGpuAttestationEvidence>,
    /// The provider's signed evidence body, as returned next to the quote. A
    /// quote may bind the GPU and switch evidence and the workload it was
    /// taken for; those inputs are carried only here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_body_base64: Option<String>,
}

impl ChutesLiveEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.chutes-live-evidence.v1";

    /// What the signed body says the quote bound beyond the challenge and the
    /// E2EE key. `None` when the body carries no GPU and switch evidence — an
    /// older enclave — or cannot be read, in which case only the plain
    /// challenge binding is possible.
    pub fn attested_binding(&self) -> Option<ChutesAttestedBinding> {
        let body = base64::engine::general_purpose::STANDARD
            .decode(self.attested_body_base64.as_deref()?)
            .ok()?;
        let body: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let evidence = body.get("evidence")?;
        Some(ChutesAttestedBinding {
            gpu_evidence: evidence.get("gpu_evidence")?.as_str()?.to_owned(),
            nvswitch_evidence: evidence.get("nvswitch_evidence")?.as_str()?.to_owned(),
            workload: match evidence.get("workload") {
                Some(workload) => Some(ChutesAttestedWorkload {
                    image_digest: workload.get("image_digest")?.as_str()?.to_owned(),
                    chute_id: workload.get("chute_id")?.as_str()?.to_owned(),
                    config_id: workload.get("config_id")?.as_str()?.to_owned(),
                }),
                None => None,
            },
        })
    }
}

/// The GPU and switch evidence, and the workload, a quote may bind beyond the
/// challenge and the E2EE key — as the signed body states them, so the bytes
/// hashed are the enclave's own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChutesAttestedBinding {
    pub gpu_evidence: String,
    pub nvswitch_evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<ChutesAttestedWorkload>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChutesAttestedWorkload {
    pub image_digest: String,
    pub chute_id: String,
    pub config_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TinfoilLiveCaptureEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub requested_model: String,
    pub policy_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub evidence_endpoint: String,
    pub live_tls_spki_sha256: String,
    pub live_tls_leaf_certificate_der_base64: String,
    pub raw_attestation_body_base64: String,
}

impl TinfoilLiveCaptureEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.tinfoil-live-capture.v1";
}

/// A capture of NEAR AI Cloud's direct-endpoint TDX report and the leaf
/// certificate observed on the same TLS exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NearLiveEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub requested_model: String,
    pub policy_digest: String,
    pub request_nonce: String,
    pub evidence_endpoint: String,
    pub live_tls_spki_sha256: String,
    pub live_tls_leaf_certificate_der_base64: String,
    pub raw_attestation_body_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_attestation: Option<NvidiaGpuAttestationEvidence>,
}

impl NearLiveEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.near-live-evidence.v1";
}

/// PPQ's bundle is session evidence and contains no verifier challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PpqEhbpLiveEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub requested_model: String,
    pub policy_digest: String,
    pub evidence_endpoint: String,
    pub raw_bundle_base64: String,
}

impl PpqEhbpLiveEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.ppq-ehbp-live-evidence.v1";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedpillAciLiveEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub requested_model: String,
    pub policy_digest: String,
    pub request_nonce: String,
    pub evidence_endpoint: String,
    pub live_tls_spki_sha256: String,
    pub live_tls_leaf_certificate_der_base64: String,
    pub gateway_report: serde_json::Value,
    pub session: serde_json::Value,
    pub session_id: String,
    pub gpu_attestation: Option<NvidiaGpuAttestationEvidence>,
}

impl RedpillAciLiveEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.redpill-aci-live.v1";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DstackEvidence {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub tee_measurement: String,
    pub hardware: EvidenceHardware,
    pub quote_measurements: TdxQuoteMeasurements,
    pub tcb_info: DstackTcbInfo,
    pub channel_binding: ChannelBindingEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_model: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workload_images: Vec<WorkloadImage>,
    pub workload_image_digest: String,
    pub model_artifacts: Vec<ArtifactDigest>,
    pub issued_at: String,
    pub expires_at: String,
    pub expires_at_epoch_ms: u64,
}

impl DstackEvidence {
    pub const SCHEMA: &'static str = "confidential-inference.dstack-evidence.v1";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture_with_body(body: &serde_json::Value) -> ChutesLiveEvidence {
        ChutesLiveEvidence {
            schema: ChutesLiveEvidence::SCHEMA.into(),
            provider: "chutes".into(),
            route_id: "chutes:model:live".into(),
            evidence_family: "chutes_live_e2ee".into(),
            requested_model: "model".into(),
            policy_digest: "sha256:test".into(),
            request_nonce: "11".repeat(32),
            evidence_endpoint: "https://api.chutes.ai/instances/i/evidence".into(),
            chute_id: "chute".into(),
            instance_id: "instance".into(),
            e2e_public_key_base64: "key".into(),
            quote_base64: String::new(),
            certificate_der_base64: String::new(),
            gpu_attestation: None,
            attested_body_base64: Some(
                base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(body).unwrap()),
            ),
        }
    }

    #[test]
    fn a_signed_body_yields_the_binding_it_states() {
        let body = serde_json::json!({
            "evidence": {
                "quote": "quote",
                "gpu_evidence": "{\"arch\":\"HOPPER\"}",
                "nvswitch_evidence": "switch",
                "workload": {
                    "image_digest": "sha256:abab",
                    "chute_id": "chute-1",
                    "config_id": "config-1",
                },
            }
        });

        let binding = capture_with_body(&body).attested_binding().unwrap();
        assert_eq!(binding.gpu_evidence, "{\"arch\":\"HOPPER\"}");
        assert_eq!(binding.nvswitch_evidence, "switch");
        let workload = binding.workload.unwrap();
        assert_eq!(workload.image_digest, "sha256:abab");
        assert_eq!(workload.chute_id, "chute-1");
        assert_eq!(workload.config_id, "config-1");
    }

    #[test]
    fn an_older_body_and_an_unreadable_one_bind_nothing() {
        // An older enclave states nvtrust evidence instead of GPU and switch
        // evidence; a body that cannot be read states nothing either.
        let older = serde_json::json!({"evidence": {"nvtrust_evidence": "x", "tdx_quote": "y"}});
        assert!(capture_with_body(&older).attested_binding().is_none());
        assert!(capture_with_body(&serde_json::json!({}))
            .attested_binding()
            .is_none());

        let mut unreadable = capture_with_body(&older);
        unreadable.attested_body_base64 = Some("not base64".into());
        assert!(unreadable.attested_binding().is_none());
    }
}
