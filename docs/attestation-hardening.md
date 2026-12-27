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

NRAS answers with a detached EAT: the overall token and one signed token per
GPU. The overall token's result alone is not accepted. `NvidiaNrasJwtVerifier`
requires the per-GPU tokens and refuses the attestation unless:

- the per-GPU tokens are exactly the `submods` the overall token names, and
  each hashes (SHA-256) to the digest the overall token signs;
- each carries a valid ES384 signature from a JWKS key it names by `kid`, the
  NRAS issuer, the request nonce, and an unexpired validity window;
- each reports `measres` success and `true` for the attestation-report,
  driver-RIM and VBIOS-RIM claims (parsed, signature verified, nonce match,
  schema validated, version match, measurements available, and so on);
- the attestation-report, driver-RIM and VBIOS-RIM certificate chains each
  report status `valid`, OCSP status `good` with a matching nonce and a valid
  response, and no revocation reason;
- `secboot` is `true` and `dbgstat` is `disabled`;
- no token carries an attestation warning or a mismatched measurement record;
- every GPU has a device identity (`ueid`) and no two share one.

A missing required claim counts as a failed one; the attestation-warning,
mismatched-measurement and revocation-reason claims may be absent or null.
`nbf` and `iat` may lie up to 60 seconds ahead of the verifier's clock, since
NRAS stamps them with the second of issue; expiry has no tolerance. The SDK
caches NVIDIA's JWKS for an hour and fetches it again, at most once a minute,
when evidence names a signing key the cached set lacks, because NRAS rotates
that key. `verify_token` and `verify_nvidia_nras_jwt_with_jwks_json` check the
overall token only and are not GPU attestation. These are NRAS's own signed findings:
the SDK does not verify the SPDM report or the device certificate chain
itself. GPU attestation still does not prove the GPUs sit in the attested CPU
TEE.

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
report carries no CPUID, so its variant is unknown. It must meet the SNP SPL,
which is the same for every variant above, and the highest microcode minimum
in the table (`0x54`), the only level that satisfies the bulletin whichever
variant produced the report. A Genoa-X host that reports v2 with microcode
between `0x4F` and `0x53` is therefore refused although it meets its own
minimum. These checks are in addition to the
existing bootloader, launch-TCB and firmware-version minimums.

Not enforced: AMD-SB-3027 (severity Low) raises the microcode minimum by two
patch levels per variant, and later bulletins (AMD-SB-3037, -3038, -3054,
-3058, -3059) publish higher SNP SPLs. The table is compiled in, so adopting a
new bulletin needs a release.

## SEV-SNP platform configuration

A report's PLATFORM_INFO says how the host is configured. Reserved and TIO bits
must be clear. The `snp_platform_info` check, which runs on every Tinfoil and
PPQ SEV-SNP quote, compares the rest with the value the route was pinned from:

- Every protection the pinned host had must be present: TSME (bit 1), ECC (2),
  RAPL disabled (3), DRAM ciphertext hiding (4) and the completed memory alias
  check (5). A host with more protections than the pinned one is accepted.
- SMT (bit 0) is not compared. Hosts of one fleet differ in it, and the guest
  policy the verifier requires already permits SMT.
- A route whose reference values carry no platform value requires TSME.
- A quote verifier that reports no platform value fails the check.

`pin tinfoil` and `pin ppq` record the value and refuse to pin when their two
captures differ in a protection.

A signed reference-values update cannot drop a pinned protection or remove the
value, and a value added to an unpinned route must include TSME. The same gate
refuses a new or different `accepted_tinfoil_config_sha256`, which would let
another deployment config through.

## Tinfoil release deployment configuration

A Tinfoil router measurement fixes the router image, not the model enclaves it
admits: those come from the router's model map. The signed release predicate
carries the deployment configuration, and two variables change where that map
comes from: `INIT_CONFIG_URL` replaces it at runtime and `DEBUG` enables
non-production overrides.

`verify_tinfoil_sigstore_bundle` therefore refuses a signed release unless:

- the predicate carries a `config` of at most 1 MiB whose SHA-256 equals the
  single `tinfoil-config-hash=` argument of the predicate's `cmdline`. A
  release whose command line has no such argument cannot be pinned;
- the configuration parses as a YAML mapping with a `containers` section;
- it uses no YAML merge key (`<<`), which could supply any field below
  without the field appearing where it is looked for. Keys are matched by
  their text whatever YAML tag they carry, as Tinfoil's decoder matches them;
- nothing outside an `env` or `secrets` block sets `command`, `entrypoint` or
  `cvm_admin` (a null value, or `cvm_admin: false`, sets nothing). The first two can set either variable
  without an `env` entry, and `cvm_admin` grants a container administration
  of the whole CVM;
- every `healthcheck` is absent, `["NONE"]`, or `["CMD", "wget"|"curl", …]`
  with only quiet/fail/spider flags and one `http://localhost:<port>` or
  `http://127.0.0.1:<port>` URL. The runtime executes a healthcheck inside the
  container, so a shell form or another program could set either variable
  as well as `command` could;
- the container that receives the enclave's traffic (`shim.upstream-container`,
  or the first container) runs `ghcr.io/<repository>@sha256:<digest>` for the
  repository whose release identity signed the bundle. Otherwise a signed
  configuration could put another image in front of the released router;
- no `env` or `secrets` block anywhere in it names `INIT_CONFIG_URL` or
  `DEBUG`;
- every such block is a list of `KEY: value` maps, `name`/`value` pairs or
  `KEY=value` strings, or a plain mapping. Multi-key entries and YAML merge
  keys are refused, because the guard cannot say what they declare.

This runs when an operator pins a route (`pin tinfoil`, `pin ppq`), not per
request: requests are gated on the measurement the pin signed. The guard does
not verify the model enclaves themselves; model binding stays unsupported.

The guard itself covers the release as signed. What ties a running enclave
to that configuration depends on the CVM image:

- Older images, including the one the router release in this repository's
  fixture was built with, read the configuration hash from the kernel command
  line. The launch measurement covers the command line, so the pinned
  measurement fixes the configuration. The SDK takes the command line from
  the signed predicate and does not recompute the measurement from it.
- Newer images read the hash from the SNP report's `HOST_DATA` or the TDX
  quote's `MRCONFIGID`. The host sets both at launch and the launch
  measurement covers neither.

So every quote-verified Tinfoil attestation and every PPQ attestation runs
the `tinfoil_launch_config` check
(`tinfoil_launch_config_accepted`): `HOST_DATA` / `MRCONFIGID` must be all
zero, or equal the SHA-256 of the release's configuration, which `pin tinfoil`
and `pin ppq` record as `accepted_tinfoil_config_sha256` (followed by zeros
in the longer `MRCONFIGID`). `pin` applies the same test to its captures.

- A zero field is accepted because an image that reads its hash from the
  field refuses to boot when the field is zero; a running enclave with a zero
  field therefore took the hash from the measured command line.
- A non-zero field that is not the pinned hash is a host-chosen
  configuration and is refused. A pin made before this check carries no hash
  and accepts only a zero field.
- A quote verifier that does not report the field fails the check.

The zero rule rests on Tinfoil's boot code (`cvmimage`, `tinfoil/cmd/boot`)
as read on 2026-12-03, not on anything the SDK measures. Live router and PPQ
enclaves reported a zero `HOST_DATA` on that date. Both served SEV-SNP
evidence, and `pin` accepts only SEV-SNP captures, so the `MRCONFIGID` side
of the rule has not been seen against a live Tinfoil TDX enclave.

The 1 MiB limit bounds the configuration's bytes, not the parsed document:
YAML aliases are expanded during parsing. The guard runs after the release
signature has been verified.

## Privatemode Coordinator attestation

`verify_privatemode_attestation` verifies the Contrast attestation document
Privatemode returns from `POST /privatemode/v1/attest`. The caller supplies the
decoded document, the 32-byte nonce it sent, the SHA-256 of the manifest it
pinned, and AMD's Genoa CRL. Verification fails unless:

- `attestation_type` is the raw SEV-SNP OID; TDX documents are refused;
- the embedded ARK and ASK are byte-identical to the pinned Genoa
  certificates, the VCEK chains to them and is within its validity period, the
  report signature verifies, and the VCEK's chip id and TCB match the report;
- the CRL passes the checks in "SEV-SNP certificate revocation" at the time of
  verification. The caller fetches it from AMD (`SevSnpVcekResolver::resolve_crl`).
  The document embeds a CRL too, but it is not read: a Coordinator could serve
  an older list that is still inside its validity window;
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
  manifest gives the `coordinator` role. All Contrast pods share one launch
  measurement, so this is what distinguishes the Coordinator from a workload
  pod.

Limits: the verifier makes no network requests and fetches neither the
attestation nor the CRL; it accepts only an exact measurement match, not
Contrast's multi-vCPU launch-digest variants; and it does not verify the
`/privatemode/v1/secret` channel, whose key exchange happens in Privatemode's
closed-source client. A verified attestation proves the deployment, not that a
given proxy session reaches it.

`verify_privatemode_contrast_attested_evidence` evaluates a deployment from
the verified attestation. Its image check reads the policies of the active
manifest only and requires every one of them to be in the attestation; a
document that omits one is refused, because the images of that pod could not
be checked. `verify_privatemode_contrast_active_evidence` still
trusts a caller-supplied `coordinator_attestation_verified` flag. The image
check covers the container images each policy names in its CRI image-name
annotations. It does not cover the pause image, which Privatemode's policies
let the guest pull by tag (`image_guest_pull` sources and
`pause_container_image` carry no digest).

## PPQ bundle liveness

PPQ serves a session bundle with no verifier nonce, so the bundle alone does
not show that the enclave it attests is still in service. When fetching
evidence, the PPQ adapter makes a WebPKI-validated TLS handshake with the
`domain` the bundle names and requires the certificate served there to carry
the same public key (SPKI SHA-256) as the bundle's enclave certificate, which
the quote's report data binds. A bundle for a retired enclave is refused even
when its measurement is still pinned.

PPQ caches its bundle, so the first fetch can predate a router key rotation:
on a mismatch the adapter fetches the bundle once more and then fails. The
`domain` must be a bare DNS name; IP literals in any spelling are refused.

This check assumes one enclave key answers at `domain` at a time. If PPQ
served that name from several enclaves with distinct keys, the handshake could
reach an instance other than the bundle's. The refusal is therefore reported
as a retryable outage, so the SDK may retry or fail over, not as a verdict
against the provider.

Fetching PPQ evidence needs HTTPS egress (port 443) to the bundle's `domain`,
today `inference.tinfoil.sh`, in addition to the route's API and evidence
endpoints. A deployment with an egress allowlist must include it. The
handshake also discloses the SDK host's address to that host.

The handshake is made only after the bundle has been authenticated as far as
that is possible offline. A SEV-SNP bundle carries its VCEK, so the adapter
first verifies the report against the pinned AMD roots and checks that
`report_data` binds the enclave certificate the `domain` was matched against;
a bundle that fails is refused without any connection to the host it names.
A TDX bundle needs Intel collateral and is authenticated only afterwards, so
for TDX the handshake still precedes quote verification.

This is a liveness check at evidence time, enforced by the adapter. It is not
a per-request challenge: PPQ freshness stays bounded by the session evidence,
and request confidentiality still rests on HPKE encryption to the quote-bound
key, not on this handshake.

## TDX TD attributes and XFAM

After DCAP verification the TDX verifier checks two report fields that are not
part of the pinned measurement, so a host cannot change them under an
unchanged workload:

- TDATTRIBUTES may set only SEPT_VE_DISABLE (bit 28). Debug, supervisor
  protection keys (30), Key Locker (31), performance monitoring (63) and every
  other bit are refused. That includes two protection features, ICSSD (16)
  and LASS (27): a TD that enables either is refused until the allowed set is
  extended.
- XFAM may enable any subset of x87, SSE and AVX (bits 0-2), AVX-512 state
  (5-7), PKRU (9) and AMX (17-18). Any other bit is refused.

Both sets are compiled in. They were derived from the three TDX quotes in this
repository: the two upstream dcap-qvl samples and one provider capture (the
RedPill fixture). A provider that legitimately enables another feature, such
as CET (XFAM 11-12), is refused on every request until the set is extended in
code.

The sets were compared with live providers on 2026-12-03. Every quote fit:

| Source | TDX reports | TDATTRIBUTES | XFAM |
| --- | --- | --- | --- |
| NEAR gateway and model quotes, six models, read from the quotes | 16 | `0x10000000` | `0x602e7` |
| Chutes instances, as listed by RedPill's ACI session index | 42 | `0x10000000` | `0x602e7` |
| NEAR, as listed by RedPill | 3 | `0x10000000` | `0x602e7` |
| Phala direct, as listed by RedPill | 20 | `0x10000000` | `0x602e7` (19), `0x207` (1) |

The RedPill rows are fields RedPill reports for each session, not quotes this
SDK verified. The Chutes live adapter test, which does verify the quote,
passed on four models the same day. Tinfoil and PPQ served SEV-SNP evidence,
so no TDX quote from either has been checked.

## SEV-SNP certificate revocation

AMD publishes one certificate revocation list per product at
`https://kdsintf.amd.com/vcek/v1/{product}/crl`. It is issued by the ARK, so it
covers the ASK that signs every VCEK; AMD publishes no per-VCEK revocation
list, and none is checked.

Live SEV-SNP verification (Tinfoil, PPQ, `pin tinfoil`, `pin ppq`) obtains the
Genoa CRL from the configured `SevSnpVcekResolver` and refuses the report
unless the CRL:

- is issued by, and carries a valid RSASSA-PSS signature from, the pinned
  Genoa ARK;
- has a `nextUpdate` and is inside its `thisUpdate`..`nextUpdate` window;
- revokes neither the pinned ASK nor the ARK.

A PPQ bundle supplies its own VCEK, but the CRL always comes from AMD. The
Privatemode verifier makes no network requests, so its caller passes the CRL
in; it applies the same checks and cannot be called without one.

`AmdKdsSevSnpVcekResolver` asks KDS at most once an hour while it holds a
verified CRL. If KDS is unreachable or returns something that does not verify,
it keeps using the last verified CRL until that CRL's `nextUpdate`; after that
there is no revocation information and verification fails closed. A failed
lookup is not repeated for five minutes. A held CRL that passes its
`nextUpdate` is refreshed on the next verification rather than at the next
hourly refresh.

The fallback never applies to a revocation. When KDS returns an authentic CRL
that revokes the pinned ASK or ARK, the resolver discards the CRL it held and
fails closed, because the older list is then known to be superseded. The
revocation is reported whether or not the list is inside its validity window,
and it does not expire: the resolver stops asking KDS and refuses every later
lookup, since no later list can make a pinned certificate trustworthy again.
The attestation crate reports it as `AttestationError::CertificateRevoked`;
through the resolver it reaches the SDK as a non-retryable
`ProviderError::Adapter` whose message names the revocation, not as a
distinct status.

A verified CRL does not replace one with a later `thisUpdate`: if KDS answers
with an older list than the resolver already holds, the newer one stays in
use and the answer counts as a failed attempt.

`SevSnpTinfoilQuoteVerifier::new` and `verify_tinfoil_quote_with_vcek` do not
check revocation; they remain for callers that verify captured evidence
offline. Use `with_crl` / `verify_tinfoil_quote_with_vcek_and_crl` otherwise.

## Verification commands

The focused adversarial tests live beside each primitive. The release-level
gate is the workspace CI matrix; at minimum run:

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
(cd bindings/node && npm ci && npm test)
python3 -m unittest discover -s bindings/python/tests
```
