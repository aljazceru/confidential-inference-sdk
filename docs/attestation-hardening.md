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

dstack compose documents are parsed as YAML (JSON is a YAML subset). A dstack
`app_compose` manifest embeds its Compose file as the string field
`docker_compose_file`; the parser reads that file, and reads a document that is
itself a Compose file directly. Every service image must be pinned as
`repository@sha256:<64 lowercase hex>`. The parser rejects an unpinned sibling
service, a service without an image, duplicate service identities, invalid or
all-zero digests, image references containing `$` (Compose would interpolate
them), and non-canonical ordering. `include` and `extends` are refused because
they take service definitions from outside the measured document. YAML merge
keys are applied before that check, and a Compose file carrying any YAML tag,
or a merge key nested inside a merged anchor (which is not resolved), is
refused, because Compose would otherwise see an `include` or `extends` that a
plain key lookup does not.

`pin redpill` applies the same parser to the gateway and model composes and
refuses the pin when either lacks a Compose file, declares no services, or
leaves any image unpinned.

The RedPill ACI verifier additionally compares each quote's MRCONFIGID with
the compose hash replayed from the RTMR3 event log when the quote uses
dstack's default layout, `0x01 ‖ sha256(app_compose)` zero-padded to 48 bytes.
dstack's other layouts are not recomputed: `0x02` (keccak over the compose
hash, app id and key provider), `0x03` (the hash of a host-supplied
`mr_config` document, which ACI evidence does not carry) and an unset, all-zero
value. For those the value is fixed only by the pinned TEE measurement, and the
compose hash only by the RTMR3 replay. Any other first byte, and a `0x02` or
`0x03` value with non-zero padding, is refused. The host sets MRCONFIGID, so
this comparison catches an inconsistent V1 deployment; it is not what binds
the app definition.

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

## Verification commands

The focused adversarial tests live beside each primitive. The release-level
gate is the workspace CI matrix; at minimum run:

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
(cd bindings/node && npm ci && npm test)
python3 -m unittest discover -s bindings/python/tests
```
