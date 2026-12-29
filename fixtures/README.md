# Test fixtures

This directory contains deterministic inputs for the SDK's offline tests,
bindings, and demo. Fixture signing keys and reference values are test material;
they must never be used as production trust roots.

The TDX quote and collateral under `evidence/dcap-qvl/` are upstream sample
evidence used to exercise the real DCAP verifier.

`evidence/sev-snp/` holds a public capture of Tinfoil's attestation endpoint
(`https://inference.tinfoil.sh/.well-known/tinfoil-attestation`: TLS leaf
certificate and SEV-SNP attestation body), the matching AMD-issued VCEK
certificate, and AMD's Genoa certificate revocation list (`genoa-crl.der`,
fetched from `https://kdsintf.amd.com/vcek/v1/Genoa/crl` on 2026-12-02, valid
2026-11-24 to 2027-01-09). It contains no credentials and exercises the real
SNP verifier offline.

`evidence/privatemode/` holds a real Privatemode (Edgeless Contrast v1.24.0)
coordinator attestation captured on 2026-09-18 (~07:40Z) from
`POST https://api.privatemode.ai/privatemode/v1/attest` with SDK
`privatemode-ai@1.56.0`: `attest-request.json` is the request body with the
32-byte nonce, and `attestation-document.json` is the base64-decoded
`AttestationDoc` of the response (SEV-SNP report and AMD certificate chain,
manifest history, coordinator root and mesh CA certificates). Its `policies`
array was trimmed from nine documents to the one whose SHA-256 is the report's
`host_data` (the coordinator's own policy), which shrinks the file from about
2 MB to about 160 KB; policies are not covered by the report signature or
`report_data`, so every cryptographic check still runs against unmodified
captured bytes. It contains no credentials (the API key travels only in a
request header, which was not recorded) and exercises the Privatemode verifier
offline. The capture predates the CRL's validity window, so the tests verify it
at a later time inside that window.

`evidence/morse/live-attestation.json` is a public capture of Morse's
attestation endpoint (`GET https://inference.trymorse.ai/v1/attestation`) on
2026-12-29. Each `instances` entry is an AWS Nitro COSE_Sign1 document; the
unsigned relay receipts were omitted. It contains no credentials and exercises
the Nitro chain, PCR, and HPKE `user_data` checks offline at the document
timestamp. `providers/morse-nitro-corpus.json` lists the fail-closed cases.

`evidence/nvidia-nras/` holds a public NVIDIA NRAS v4 detached EAT for an
eight-GPU host (`detached-eat.json`: the overall token and one token per GPU,
captured 2026-10-17 by the confidentialinference.net verifier from a
provider's attestation endpoint) and the single NVIDIA JWKS key that signed it
(`jwks.json`); it contains no credentials and exercises the per-GPU appraisal
against NVIDIA-signed claims. `detached-eat-hopper.json` and
`jwks-hopper.json` are the same for an eight-GPU Hopper (H100) host: the GPU
evidence in NEAR AI's public attestation report
(`https://cloud-api.near.ai/v1/attestation/report`, no credentials) submitted
to NRAS v4 on 2026-12-02, and the NVIDIA JWKS key that signed the answer.

The remaining evidence files model provider and failure scenarios and do not
establish trust in any live deployment.

## Layout

| Directory | Contents |
| --- | --- |
| `policy/` | Policy examples and canonical JSON/digest vectors |
| `registry/` | Signed provider registries and model-alias fixtures |
| `reference-values/` | Signed reference-value envelopes |
| `providers/` | Compatibility, normalization, and conformance fixtures |
| `evidence/` | Valid, invalid, and provider-shaped attestation evidence |
| `corpus/` | Manifest-driven adversarial evidence cases |
| `verdict/` | Expected high-level SDK verdicts |
| `supply-chain/` | DCAP dependency and lockfile audit baseline |

## Core fixtures

- `policy/require_attested_e2ee.json` is the demo enforcement policy.
- `policy/canonical-vectors.json` fixes canonical JSON and digest behavior
  across Rust, Python, and Node.js.
- `registry/demo-registry.json` and
  `reference-values/demo-envelope.json` are the signed trust inputs for the
  local demo route.
- `registry/phase2-fixtures-registry.json` and
  `reference-values/phase2-fixtures-envelope.json` provide the signed
  multi-route fixture set used by SDK integration tests.
- `registry/model-alias-matrix-envelope.json` and
  `providers/compatibility-matrix-envelope.json` are the signed forms consumed
  by Rust. Their unsigned JSON counterparts are checked for exact payload
  equality by the repository tooling.
- `corpus/fixture-evidence-corpus.json` lists valid and fail-closed evidence
  cases with their expected verdict outcomes.
- `verdict/demo-verified.json` is the complete expected verdict emitted by the
  deterministic demo client.

## Provider conformance

- `providers/live-conformance-plan.json` defines network-disabled-by-default
  model and evidence-shape checks. A dry run validates the plan and signed
  matrices without contacting providers.
- `providers/evidence-normalizer-corpus.json` covers dstack,
  Redpill/Chutes, and related evidence normalization.
- `providers/tinfoil-live-reference-corpus.json` covers reference-value
  generation from already verified TDX and SEV-SNP results. It does not provide
  a production SEV-SNP verifier.
- `providers/privatemode-contrast-active-corpus.json` covers the local
  Privatemode trust-decision inputs and failure cases.

Checked-in compatibility fixtures cannot make a provider route
production-ready. The policy checker keeps fixture-only routes
non-executable or verification-only until the required live evidence and signed
provider artifacts exist.

## DCAP corpus

- `evidence/dcap-qvl/tdx_quote.bin` and
  `evidence/dcap-qvl/tdx_quote_collateral.json` are the positive sample.
- `evidence/dcap-qvl/tdx_quote_td15ex.bin` and
  `evidence/dcap-qvl/tdx_quote_td15ex_collateral.json` are the upstream
  dcap-qvl 0.7.0 samples for the TDX 1.5ex quote v5 body type 4
  (`sample/tdx_quote_td15ex` and `sample/tdx_quote_td15ex_collateral.json` in
  the published crate, commit 94208e2753a854191759e493ca5892be482ad453). They
  are copied byte-for-byte so the verifier exercises the new report layout
  against a real Intel-signed quote.
- `evidence/dcap-qvl/malformed-corpus.json` covers malformed quote and
  collateral inputs.
- `evidence/dcap-qvl/mutation-sweep.json` defines deterministic quote and
  collateral mutations.
- `supply-chain/dcap-qvl-audit.json` pins the reviewed upstream crate versions,
  selected features, corpus files, review policy, and workspace lockfile.

## Validation

Run:

```bash
python3 tools/check_normative_fixtures.py
cargo test --workspace --locked
cargo test -p confidential-inference-providers --test dcap_qvl_audit --locked
```

`tools/check_normative_fixtures.py` verifies schemas, digests, timestamps,
route metadata, and Ed25519 signatures. The Rust tests assert the expected
success and failure outcomes through the actual verifier and client paths.

Some fixtures are copied into crate `assets/` directories so published crates
can load them without referring outside their package. The release packaging
check verifies that those copies remain byte-for-byte identical:

```bash
python3 tools/check_release_packaging.py
```

When changing a signed fixture, regenerate its signature with the designated
test key, update every mirrored copy, and rerun all three checks above.
