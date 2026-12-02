# Attestation hardening contracts

This document summarizes the fail-closed contracts enforced by the SDK's
attestation and provider layers.

## NVIDIA NRAS

`confidential-inference-providers` submits GPU evidence to the NRAS v4 endpoint with
`claims_version = "3.0"`. The adapter rejects empty or malformed evidence,
requires a non-empty nonce, and rejects a provider nonce that differs from the
request before making a network call. `NvidiaNrasJwtVerifier` requires the
signed `x-nvidia-ver` claim to equal `3.0`, in addition to the existing issuer,
signature, nonce, and overall-result checks.

The old v3 endpoint constant remains deprecated for source compatibility. It
is not the default. `NvidiaGpuAttestationEvidence::NRAS_GPU_EVIDENCE_V3`
continues to name NVIDIA's input evidence format; it does not select the NRAS
HTTP API version.

## Artifact trust roots

The bundled fixture signing keys are test material. They verify bundled
artifacts only, and only after an explicit `with_demo_provider()` opt-in or an
explicit `exclusive_trusted_artifact_signing_keys` set that lists them. Remote
and custom registry/reference-value envelopes — including fetched candidates
and on-disk caches — verify against the operator key set alone, and `build`
fails when that set is empty for a non-bundled source.

## Chutes E2EE quote claims are not CPU verification

The `chutes_e2ee` evidence family parses the TDX quote and compares claimed
measurements against signed reference values, but never verifies the quote
signature. When a policy requires a CPU TEE, `cpu_tee` fails closed and the
verdict is denied; `cpu_measurement_reference` only reports whether the
claimed measurement matched. With `CpuTeeRequirement::NotRequired`, `cpu_tee`
is `not_applicable` and the app-E2EE checks can still reach `verified`, capped
below `hw_verified_tls`.

## Evidence is not proof

Provider response booleans and absent fields never become verified facts:

- Missing dstack or Chutes model identity produces an unsupported or
  failed model-binding result according to policy. The requested model is not
  copied into evidence.
- dstack `request_bound` and `response_bound` default to `false` and are not
  accepted as cryptographic request/response proof. The current dstack path
  reports request and response binding as unknown/not supported and blocks a
  policy that requires them.
- Registry/evidence route metadata agreement is `route_metadata_binding`.
  `request_route_binding` and the legacy `route_binding` key remain
  `not_supported` until the execution layer supplies request-bound routing
  proof.
- A provenance requirement with no supported build/source/SBOM proof now
  fails. It is not reported as `not_applicable`.

## Complete workload image manifests

dstack compose documents are parsed as YAML (JSON is a YAML subset). Every
service image must be pinned as `repository@sha256:<64 lowercase hex>`. The
parser rejects an unpinned sibling service, a service without an image,
duplicate service identities, invalid digests, and non-canonical ordering.

The canonical `workload_images` set is carried in normalized evidence and
signed reference values. Verification re-parses the quote-bound compose
document, requires exact equality with normalized evidence, and then requires
exact equality with the signed reference set. Checking only the first image or
only a legacy image digest is not sufficient. Signed reference updates cannot
remove or change a previously activated manifest without failing the
non-weakening update gate.

Legacy non-dstack references may omit `workload_images`. A dstack reference
generated from evidence requires a non-empty complete manifest.

## Structured verdicts and route attribution

Generated verdicts retain the stable `checks: {name: state}` map and add:

- `check_outcomes.{name}.state`
- `check_outcomes.{name}.required`
- `check_outcomes.{name}.detail`
- `check_outcomes.{name}.evidence_refs`
- `route_attribution.parties[]`

The Rust, Node, and Python validators require structured check keys and states
to agree exactly with the legacy map. Evidence references are limited to named
digest fields in the verdict and must be sorted and unique.

Route attribution uses only direct sources. The inference provider comes from
the signed registry, the registry authority comes from its signature metadata,
the reference-values authority comes from the signed issuer, and the TEE kind
comes from parsed evidence. Workload-operator and cloud-host identities remain
explicitly `unknown` unless a future evidence format asserts them. Endpoint
hostnames and provider names are not used to guess those parties.

These fields are additive within verdict schema major version 1. Older verdict
fixtures without them still validate; newly generated SDK verdicts always
include them.

## Canonical JSON

Canonical object keys are ordered by raw UTF-16 code units, matching JCS and
ECMAScript. Floats and integers outside the cross-language JSON safe-integer
range remain rejected.

## SEV-SNP platform TCB

The SEV-SNP verifier refuses a platform whose reported or current TCB is below
the minimum AMD published in AMD-SB-3019 (severity High). Microcode patch
levels differ per CPU variant, so the minimum is selected by the CPUID family,
model and stepping the report carries (report v3+):

| Variant | CPUID model / stepping | SNP SPL | Microcode |
| --- | --- | --- | --- |
| Genoa B1 | `0x11` / 1 | `0x17` | `0x54` |
| Genoa-X B2 | `0x11` / 2 | `0x17` | `0x4F` |
| Bergamo/Siena A2 | `0xA0` / 2 | `0x17` | `0x19` |

A v3+ report naming any other variant is refused: no minimum is guessed. A v2
report carries no CPUID, so only the SNP SPL, which is the same for every
variant above, is enforced for it. These checks are in addition to the
existing bootloader, launch-TCB and firmware-version minimums.

Not enforced: AMD-SB-3027 (severity Low) raises the microcode minimum by two
patch levels per variant, and later bulletins (AMD-SB-3037, -3038, -3054,
-3058, -3059) publish higher SNP SPLs. The table is compiled in, so adopting a
new bulletin needs a release.
## Tinfoil release deployment configuration

A Tinfoil router measurement fixes the router image, not the model enclaves it
admits: those come from the router's model map. The signed release predicate
carries the deployment configuration, and two variables change where that map
comes from: `INIT_CONFIG_URL` replaces it at runtime and `DEBUG` enables
non-production overrides.

`verify_tinfoil_sigstore_bundle` therefore refuses a signed release unless:

- the predicate carries a `config` whose SHA-256 equals the single
  `tinfoil-config-hash=` argument of the predicate's measured `cmdline`;
- the configuration parses as a YAML mapping with a `containers` section;
- no `env` or `secrets` block anywhere in it names `INIT_CONFIG_URL` or
  `DEBUG`;
- every such block is a list of `KEY: value` maps, `name`/`value` pairs or
  `KEY=value` strings, or a plain mapping. Multi-key entries and YAML merge
  keys are refused, because the guard cannot say what they declare.

This runs when an operator pins a route (`pin tinfoil`, `pin ppq`), not per
request: requests are gated on the measurement the pin signed. The guard does
not verify the model enclaves themselves; model binding stays unsupported.
## Privatemode Coordinator attestation

`verify_privatemode_attestation` verifies the Contrast attestation document
Privatemode returns from `POST /privatemode/v1/attest`. The caller supplies the
decoded document, the 32-byte nonce it sent, and the SHA-256 of the manifest it
pinned. Verification fails unless:

- `attestation_type` is the raw SEV-SNP OID; TDX documents are refused;
- the embedded ARK and ASK are byte-identical to the pinned Genoa
  certificates, the VCEK chains to them and is within its validity period, the
  report signature verifies, and the VCEK's chip id and TCB match the report;
- the last manifest in the document is the pinned one;
- `report_data` is `SHA-256(nonce ‖ transition digest ‖ SHA-256(root_ca) ‖
  SHA-256(mesh_ca))`, zero-padded, over the document's manifest history and CA
  certificates;
- one Genoa entry of the manifest's SNP reference values holds in full: the
  launch measurement equals `TrustedMeasurement`, the chip id is in
  `AllowedChipIDs` (an empty list fails), launch and reported TCB meet
  `MinimumTCB`, `GuestPolicy` and `PlatformInfo` agree, VMPL is 0, and the
  mitigation vectors cover `MinimumMitigationVector`;
- the guest policy allows neither debug nor a migration agent, whatever the
  manifest says;
- the reported and current TCB meet the AMD-SB-3019 minimum for the CPU
  variant (see "SEV-SNP platform TCB"), whatever `MinimumTCB` the manifest
  declares. A report naming a CPU variant outside that table is refused; only
  one of the chips in Privatemode's allowlist (a Genoa B1) has been observed;
- the report is well formed: guest-policy bit 17 set and bits 26 and up clear,
  platform-info bits 8 and up clear, reserved TCB bytes zero, and committed
  firmware not ahead of current firmware;
- every served policy document hashes to a `Policies` key of a manifest in
  the attested history (a Coordinator serves the policies of superseded
  manifests too), and the report's `host_data` is the policy the active
  manifest gives the `coordinator` role. All Contrast pods share one launch measurement, so this
  is what distinguishes the Coordinator from a workload pod.

Limits: the verifier makes no network requests and does not fetch the
attestation; it does not check AMD's CRL; it accepts only an exact measurement
match, not Contrast's multi-vCPU launch-digest variants; and it does not
verify the `/privatemode/v1/secret` channel, whose key exchange happens in
Privatemode's closed-source client. A verified attestation proves the
deployment, not that a given proxy session reaches it.

`verify_privatemode_contrast_attested_evidence` evaluates a deployment from
the verified attestation. Its image check reads the policies of the active
manifest only and requires every one of them to be in the attestation; a
document that omits one is refused, because the images of that pod could not
be checked. `verify_privatemode_contrast_active_evidence` still
trusts a caller-supplied `coordinator_attestation_verified` flag. The image check covers the container
images each policy names in its CRI image-name annotations. It does not cover
the pause image, which Privatemode's policies let the guest pull by tag
(`image_guest_pull` sources and `pause_container_image` carry no digest).

## Verification commands

The focused adversarial tests live beside each primitive. The release-level
gate is the workspace CI matrix; at minimum run:

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
(cd bindings/node && npm ci && npm test)
python3 -m unittest discover -s bindings/python/tests
```
