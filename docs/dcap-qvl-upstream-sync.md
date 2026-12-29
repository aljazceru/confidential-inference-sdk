# DCAP QVL upstream review policy

Status: required review gate for a production release that claims offline
TDX/DCAP readiness.

The SDK consumes the published upstream `dcap-qvl` crate with default features
disabled and the `ring` backend selected explicitly. No verifier source is
vendored in this repository.

## Review log

### 2026-11-03 — dcap-qvl 0.6.6 → 0.7.0

Resolved dependency graph after the upgrade:

- `dcap-qvl` 0.7.0 (registry checksum
  `b992c9511adf7135ae7c63c023c9303a3615c0f38d7b39514dcc262f91c6adda`),
  upstream commit `94208e2753a854191759e493ca5892be482ad453` (tag `v0.7.0`);
- `dcap-qvl-webpki` 0.103.15+dcap.1, unchanged: both 0.6.6 and 0.7.0 pin
  `=0.103.15`, so the reviewed webpki backend is retained across the upgrade.

Reviewed upstream changes (source diff of the published crates, not only the
release notes):

- **Quote v5 body type 4 (TDX 1.5ex, `TDReport15Ex`, 885 bytes).** The
  `Report` enum gained a `TD15Ex` variant; `as_td10()`/`as_td15()` reach
  through it, and the parser now rejects a v5 quote whose declared body size
  does not match the body type's struct size ("Invalid body size"). The
  extension fields (vmid, td_id, service-TD hashes, initial TCB) sit inside
  the signed region but are not appraised. The SDK's `tdx_report` gained the
  matching arm, and the upstream `sample/tdx_quote_td15ex` fixture is
  exercised end to end.
- **TD attributes realigned to Intel TDX module ABI 348551-008US.** SEC bits
  are re-decoded (ICSSD, SERVTD_EXT, LASS, MIGRATABLE at bit 29 — previously
  treated as reserved), OTHER bit 62 is TPA, and reserved bits are enforced
  against the ABI MBZ mask. New verifier rejections: MIGRATABLE always,
  SERVTD_EXT unless `allow_service_td`, TUD profiling bits unless
  `allow_debug`. The SDK keeps upstream defaults (both false).
- **Intel-aligned TCB status convergence.** `converge_with_component` now
  follows Intel QVL's `convergeTcbStatuses`: only an `OutOfDate` or `Revoked`
  component status (TDX module level or QE level) degrades the platform
  status; `ConfigurationNeeded`, `SWHardeningNeeded`, and
  `OutOfDateConfigurationNeeded` component statuses leave the platform status
  unchanged (advisory IDs still union). Because a QE `ConfigurationNeeded` no
  longer surfaces in the merged status, the SDK additionally requires
  `platform_status` and `qe_status` to each be `UpToDate` in
  `tdx.rs::verify_tdx_quote`, preserving the pre-upgrade gate.
- **TDX 1.5 relaunch statuses.** `TcbStatus` gained `TDRelaunchAdvised` and
  `TDRelaunchAdvisedConfigurationNeeded`, produced when a TD 1.5 launched
  with an out-of-date TCB (`TEE_TCB_SVN`) but its current TCB
  (`TEE_TCB_SVN2`) appraises cleanly — current TCB `Revoked` still fails
  verification outright. The SDK's `status != "UpToDate"` gate rejects both
  relaunch statuses.
- **TCB collateral status validation.** TCB levels from TCB Info, TDX module
  identities, and QE Identity are now rejected when their `tcbStatus` is not
  in Intel QVL's accepted set for that structure (`ensure_valid_status`),
  closing the unrecognized-status acceptance gap.
- **TDX module TCB evaluation.** For TDX module versions ≥ 1, module SVNs
  (indices 0–1 of `tee_tcb_svn`) are appraised by the module identity's TCB
  levels instead of the platform `tdxtcbcomponents`, and the converged level
  is dated by its oldest component.
- **DoS hardening.** `verify_certificate_chain` rejects more than 4
  intermediate certificates (the webpki path builder re-parses candidates
  each step), and DER `SEQUENCE` entry iteration is linear instead of
  quadratic.
- Removed derives: `PartialOrd`/`Ord` on `TcbStatus` and several collateral
  structs (the severity `max()` merge was replaced by convergence). No SDK
  caller relied on them.

New evidence: `fixtures/evidence/dcap-qvl/tdx_quote_td15ex.bin` and
`tdx_quote_td15ex_collateral.json`, byte-for-byte copies of the upstream 0.7.0
samples, cover positive verification, signed-extension tampering, and the new
v5 body-size check. The malformed corpus and mutation sweep are unchanged.

This records technical review scope only. Independent human security review
of the upstream diff and the 24-hour fuzz campaign remain outstanding
production-release blockers; no review attestation is claimed here.

### 2026-11-22 — RUSTSEC-2026-0543: chrono unmaintained (advisory trigger)

Trigger: RustSec advisory affecting DCAP verifier dependencies.

RUSTSEC-2026-0543 marks `chrono` as unmaintained
(chronotope/chrono#1768); all versions affected, no vulnerability, no safe
upgrade. Reachability: `cargo tree -i chrono` resolves to exactly one path —
`dcap-qvl 0.7.0` (unchanged, registry checksum still
`b992c9511adf7135ae7c63c023c9303a3615c0f38d7b39514dcc262f91c6adda`, the
reviewed 0.7.0 from 2026-11-03) into the attestation/providers crates. No
other workspace dependency pulls chrono. Since the audited dependency graph
is unchanged — only the advisory database moved — the 2026-11-03 review of
the resolved graph remains the operative technical review; nothing new ships.

Action: `RUSTSEC-2026-0543` added to `deny.toml` `[advisories] ignore` with a
revisit condition; `cargo deny check` fails closed on any new advisory class
(vulnerabilities, yanked) as before. Drop the ignore when dcap-qvl migrates
off chrono (jiff/time) or a safe upgrade becomes available.

### 2026-11-22 — RUSTSEC-2026-0592: url stack overflow (vulnerability, patched)

Trigger: RustSec advisory affecting the resolved dependency graph.

`url` 2.5.8 and earlier recurse in `Url::origin()` on nested `blob:` URLs
with no depth limit — a crafted URL stack-overflows any process that calls
`origin()` on untrusted input (abort, not catchable). The SDK reaches `url`
via reqwest/hickory (HTTP + DNS) and dcap-qvl. Safe upgrade available and
applied: `cargo update -p url` 2.5.8 → 2.5.9 (companion transitive
`form_urlencoded` 1.2.2 → 1.2.3 required by the resolver; no other packages
moved). `Cargo.lock` hash refreshed in this manifest accordingly; no Cargo.toml
version floor was affected.

### 2026-12-02 — RUSTSEC-2026-0620: curve25519-dalek AVX-512 scalar mul (vulnerability, patched)

Trigger: RustSec advisory affecting the resolved dependency graph.

`curve25519-dalek` 1.1.0–5.0.0 can return invalid points from scalar
multiplication on attacker-chosen Edwards/Ristretto inputs when the AVX-512
IFMA backend is active (x86_64 builds with
`target_feature=+avx512ifma,+avx512vl` or `-C target-cpu=native`) — upstream
issue #934, crypto-failure class. The SDK reaches `curve25519-dalek` via
`x25519-dalek` 3.0.0 in `confidential-inference-providers` (and the fuzz
workspace). Safe upgrade available and applied: `cargo update -p
curve25519-dalek` 5.0.0 → 5.1.0 in `Cargo.lock` and `fuzz/Cargo.lock`
(no other packages moved in either workspace). 5.1.0 also adds
`CompressedEdwardsY::{decompress_rfc8032, decompress_nist_full}` and
`EdwardsPoint::vartime_triple_scalar_mul_basepoint`; none are called by our
dependency graph, and `x25519-dalek` 3.0.0's 5.x requirement resolved
unchanged. `Cargo.lock` hash refreshed in this manifest accordingly; no
Cargo.toml version floor was affected.

### 2026-12-03 — dcap-qvl 0.7.0 → 0.7.1

Trigger: resolved `dcap-qvl` version change.

Resolved dependency graph after the upgrade:

- `dcap-qvl` 0.7.1 (registry checksum
  `c5f6e38c49510fd608390d02882bb1872d309c31325a120de1eed6c7160ba7e2`),
  upstream commit `05c200b752ecb824b73e5b1ae63cc047f1702ab2` (tag `v0.7.1`);
- no other package moved in `Cargo.lock` or `fuzz/Cargo.lock`.
  `dcap-qvl-webpki` stays at 0.103.15+dcap.1 and `chrono` is still a
  dependency, so the RUSTSEC-2026-0543 ignore stays.

The `Cargo.toml` requirement in the attestation, providers and fuzz crates is
raised to `0.7.1`, so a build cannot resolve the version without the signer
check below.

Reviewed upstream changes (source diff of the published 0.7.0 and 0.7.1
crates; `src/lib.rs`, `src/tcb_info.rs` and `src/verify.rs` are the only Rust
sources that differ):

- **Collateral signers must be issued directly by the root CA** (upstream
  #254). `verify_tcb_info` and `verify_qe_identity` now require the verified
  path of the TCB Info and QE Identity signing certificates to have length
  one. In 0.7.0 any chain to the pinned root was accepted, so the signer
  could sit under an intermediate CA. Whether a real certificate from Intel's
  PCK hierarchy would have passed the other chain checks was not tested
  here. When the
  QE Identity chain equals the TCB Info chain the path is not rebuilt and the
  TCB Info check covers both. This is the security-relevant change; no
  RustSec advisory has been published for it.
- **TCB level matching moved into `TcbLevel::shortfalls`** (upstream #257),
  with new public types `SvnComponent` and `SvnShortfall`, and
  `tdx_module_identity` moved onto `TcbInfo`. The comparison is the same:
  every CPU SVN, the PCE SVN and, for TDX, every TEE TCB SVN must meet the
  level, with TDX components 0 and 1 left to the module identity when the
  module version is non-zero. One difference on malformed collateral: a
  level whose component count is wrong is now an error even when its PCE SVN
  is above the platform's, where 0.7.0 skipped that level first. The SDK
  calls none of the new API.
- `serde-json-core` 0.6 → 0.7 is an optional dependency behind a feature the
  SDK does not enable; it does not appear in either lockfile.
- The remaining differences are the JavaScript binding, its tests, and a
  certificate-generation script for upstream's tests.

No SDK code changed. The existing real-quote fixtures, the malformed corpus
and the mutation sweep pass unchanged, which shows the two Intel collateral
chains in the fixtures have a signer issued directly by the root. No SDK
test constructs a TCB Info signed under an intermediate CA; that case is
covered by upstream's `collateral_signer_must_be_issued_by_root` test only.

Live check on 2026-12-03: the ignored Chutes adapter test
(`live_chutes_near`), which verifies a live TDX quote against collateral
fetched from Intel PCS through the Phala PCCS, passed on 0.7.1 for two
models. Intel's current TCB Info and QE Identity signer therefore passes the
new check.

This records technical review scope only. Independent human security review
of the upstream diff remains outstanding, as for 0.7.0; no review attestation
is claimed here.

### 2026-12-29 — rustls 0.23.49 (no DCAP verifier change)

Trigger: `Cargo.lock` content change covered by the audit manifest's
lockfile hash.

Dependabot raised `rustls` from 0.23.46 to 0.23.49. `ServerConfig::builder()`
in tests was migrated to `ServerConfig::builder_with_provider()`, and the
explicit `ring` `CryptoProvider` constructor (deprecated in `rustls` 0.23.48
for lacking PQ TLS key exchange) was centralized in `tls::ring_crypto_provider`
to avoid introducing `aws-lc-sys`. No `dcap-qvl`, `dcap-qvl-webpki`, or
TDX/DCAP evidence change. `Cargo.lock` hash refreshed in this manifest
accordingly.

### 2026-12-29 — ml-kem 0.3.8 (no DCAP verifier change)

Trigger: `Cargo.lock` content change covered by the audit manifest's
lockfile hash.

Dependabot raised `ml-kem` from 0.3.7 to 0.3.8. The lockfile also moved
`keccak` 0.2.2 → 0.2.4 and `cpufeatures` 0.3.1 → 0.3.2, which 0.3.8 now
depends on. Workspace tests of the Chutes ML-KEM-768 path compiled and
passed; the `dcap_qvl_audit` gate failed only because the pinned lockfile
digest still named the previous resolution. The same lockfile later gained
`sha3` as a direct dependency of `confidential-inference-providers` for
Morse X-Wing; `sha3` 0.12.0 was already resolved transitively. No `dcap-qvl`,
`dcap-qvl-webpki`, or TDX/DCAP evidence change. `Cargo.lock` hash refreshed
in this manifest accordingly.

### 2026-12-04 — workspace member added: `confidential-inference-trust` (no dependency change)

Trigger: `Cargo.lock` content change covered by the audit manifest's
lockfile hash.

The live pinning logic moved from the `confidential-inference-trust-cli`
binary into a new library crate, `confidential-inference-trust`, which the
CLI now consumes. The library declares the dependencies the CLI already
declared plus the workspace `tracing` facade, and the CLI adds the workspace
`tracing-subscriber`, both already resolved in `Cargo.lock` for progress
reporting. No package version, source, or checksum moved in `Cargo.lock`: the
lockfile gained the new workspace member and the two crates' dependency lists
changed. No `dcap-qvl`, `dcap-qvl-webpki`, or TDX/DCAP evidence change; no
Cargo.toml version floor was affected. `Cargo.lock` hash refreshed in this
manifest accordingly.

## Triggers

Run this review before each production release and whenever:

- the resolved `dcap-qvl` or `dcap-qvl-webpki` version changes;
- verifier, quote parser, certificate, CRL, TCB, QE identity, PCCS, PCS, or
  collateral behavior changes upstream;
- a relevant RustSec advisory is published;
- Intel changes DCAP quote or collateral validation requirements;
- enabled QVL features or resolved cryptographic backends change;
- the real evidence, malformed-input, or mutation corpus changes.

## Procedure

1. Record the upstream crate versions, source checksums, repository tag or
   commit, and workspace lockfile digest.
2. Review upstream changes affecting parsing and trust decisions.
3. Confirm the SDK still disables QVL default features and explicitly enables
   only its reviewed feature set.
4. Inspect `cargo tree -e features` for unexpected verifier, network, or
   cryptographic backends.
5. Add positive and negative fixtures for any changed verifier behavior.
6. Run the required commands below and retain their output with the release
   record.
7. Produce a canonical
   `confidential-inference.dcap-qvl-production-review.v1` artifact that binds
   to `fixtures/supply-chain/dcap-qvl-audit.json`, records the reviewed
   commands, confirms independent human security review and the required fuzz
   campaign, and has no open findings.
8. Pass that artifact to `tools/check_release_manifest.py` with
   `--dcap-production-review`.

## Required commands

```bash
cargo test -p confidential-inference-providers --test dcap_qvl_audit --locked
cargo test -p confidential-inference-attestation dcap_tdx_malformed_corpus --locked
cargo test -p confidential-inference-attestation dcap_tdx_mutation_sweep --locked
cargo test --workspace --locked
cargo deny check
cargo audit
```

Tests are necessary but not sufficient for a production verifier claim. A
human security review of upstream drift and the resolved graph remains
mandatory.
