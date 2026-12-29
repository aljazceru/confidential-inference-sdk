# Changelog

All notable changes to this project are documented in this file.

## Unreleased

### Morse AWS Nitro Enclaves provider

- Added the `morse` provider and `morse_nitro_hpke` evidence family. Each
  `GET /v1/attestation` document must chain to the AWS Nitro root, carry
  non-debug PCR0/1/2 values pinned in signed reference values, and bind the
  HPKE key in `user_data` (`morse-proxy-hpke-v1|prod|` or
  `morse-proxy-hpke-v2|prod|`).
- Chat requests are sealed to the attested keys; a missing pin, stale
  document, stand-in document, or mixed fleet fails closed.
- Offline fixtures include a public 2026-12-29 attestation capture and a
  fail-closed corpus.

### ml-kem 0.3.8

- Raised `ml-kem` to 0.3.8 and refreshed the DCAP QVL audit lockfile digest.
  The Chutes ML-KEM-768 path is unchanged.

### Signed updates cannot weaken the platform or Tinfoil config pin

The non-weakening gate for reference-value updates ignored two route fields.
It now refuses an update that drops a pinned SEV-SNP platform protection,
removes the platform value, or pins a value without TSME on a route that had
none. It also refuses a new or different `accepted_tinfoil_config_sha256`.
Adding protections and removing the config hash stay allowed: both are
stricter.

### SEV-SNP platform checks cover PPQ, older pins and mixed fleets

- The `snp_platform_info` check now runs on every Tinfoil and PPQ SEV-SNP
  quote. Before, it ran only when a Tinfoil route had a pinned value; `pin ppq`
  recorded none and PPQ evidence was never checked, so a host with memory
  encryption (TSME) off passed.
- The check compares protections instead of the exact value: every protection
  the pinned host had (TSME, ECC, RAPL disabled, ciphertext hiding, alias check)
  must be present. SMT is ignored, so a pin taken from a Tinfoil host with SMT
  on also verifies one with SMT off.
- Reference values without a platform value require TSME. Existing pins keep
  working against hosts that have it on; a host without it must be pinned again.
- `pin ppq` records the platform value, and both pin commands refuse two
  captures that differ in a protection.
- A custom `TinfoilQuoteVerifier` must set `snp_platform_info` on SEV-SNP
  quotes; a quote without it fails the check.

### Privatemode attestations are checked against AMD's revocation list

`PrivatemodeAttestationRequest` has a new required field, `amd_crl`: AMD's
Genoa CRL, which `SevSnpVcekResolver::resolve_crl` fetches. A Coordinator
attestation is refused when the CRL is missing, not signed by the pinned ARK,
outside its validity window, or revokes the pinned ASK or ARK. The CRL embedded
in the attestation document is not used.

### A quote that binds the GPU evidence and the workload verifies too

Chutes enclaves now bind more than the challenge and the E2EE key: `sek8s`
computes a quote's report data as `sha256(nonce ‖ [digest ‖ sha256(chute_id) ‖
sha256(config_id) ‖] sha256(gpu evidence) ‖ sha256(switch evidence))`, so the
SDK's older `sha256(nonce ‖ key)` expectation refused every instance running
that build — most of a chute's fleet. A capture now keeps the provider's signed
evidence body, and verification accepts either derivation: the plain one for an
older enclave, the bound one when the body carries the GPU and switch evidence
and the workload the quote was taken for. Every accepted quote still binds the
fresh challenge and the E2EE key requests are sealed to.

### An instance the relay says is gone is not attested again

After the relay answered that an instance is gone (404, 410, 426), the next
attestation could still choose that instance out of a listing cached moments
before, and so attest a dead instance again. The Chutes adapter now leaves such
an instance out of later attestations and choices for its life, as it does one
the policy refused.

### A route keeps several instances attested, and dispatch chooses among them

One attested instance per route left a request with nowhere to go when Chutes
capped that instance — about sixteen simultaneous requests; the relay answers
`429 Instance is at maximum capacity` — and cost a re-attestation whenever the
provider replaced the instance, which it does.

- A route now keeps a **set** of instances attested: three for Chutes,
  attested together, so the cold start costs the time of one. Each has its own
  verdict in the cache (the cache key gains a slot) with its own lifetime.
- Before a dispatch the client asks the adapter **which verified instance it
  would use now** and binds the request to that evidence. The Chutes adapter
  picks, among the ones with a live token, one that did not just answer it is
  at capacity and has the most tokens left.
- When the provider reports a **rotation**, or the instance answers that it is
  **at capacity** (nothing processed), the request goes to another attested
  instance before any attestation is made. Only once none is left is the route
  attested again, within the same budget as before. Both are reported in
  `recovery`: `key_rotation`, and `instance_at_capacity` (new).
- An instance the policy refuses among those attested together is reported by
  each member of the set and left out of later proofs, as one refused on a
  single-instance route is.

`ProviderAdapter` gains `attested_set_size` and `choose_evidence`, with defaults
that keep one instance and choose it: every other provider behaves as before.
`ProviderError` gains `AtCapacity` (a 429 to the caller, nothing processed).
Measured on the local node, 98 requests in the usual five scenarios: 3
attestations in all, 8 capacity refusals each handed to another instance, no
request lost; 40 concurrent in a median 2.0 s.

### The Chutes adapter keeps its tokens across listings

Chutes lists a random five of a model's instances per listing call and mints
ten one-time tokens for each it lists; its relay takes a token for its instance
whatever later listings contain. The adapter took tokens only from the latest
listing, replaced that listing every minute, and reported "the attested
instance is not in it" as a key rotation. Under that sampling the report was
a coin flip: about half of all listings cost a re-attestation (about six
seconds), a route could serve ten requests per listing, and evidence kept for
`per_instance` was dropped exactly when it would have been used.

Now:

- tokens are pooled per instance and key, each with the deadline of the
  listing that issued it, across listings;
- an attested instance with no live token is listed for again — four calls at
  once, since each returns a different sample; two rounds at most, which miss
  an instance of a ten-instance model about one time in 256. The adapter
  attests nothing on its own account;
- a rotation is reported only for a real refusal: the relay says the instance
  is gone (404, 410, 426), refuses a fresh token as invalid a second time, or
  a listing shows the instance under another key;
- a token the relay refuses as invalid is replaced once, as Chutes' own proxy
  does;
- kept evidence is offered when the instance has, or one round of listings
  issues, a live token, and dropped only on a real refusal. An instance no
  listing shows is still reported as a rotation — the client attests another
  — but keeps its evidence: a listing is a sample, not proof the instance is
  gone.

A dispatch still needs verified evidence for exactly that instance and a
token Chutes issued for it. No SDK, policy or client interface changes.

### An attestation per instance (`per_instance`), and a refused instance is replaced

Under the default `per_session` freshness, every request that meets no cached
verdict attested an instance anew — one taken in turn, whether or not the
same instance had been attested a moment before. When the policy then refused
that instance, the request failed and stayed failed until the reference values
covered it.

A policy may now say `"freshness": {"mode": "per_instance"}`. It is for
providers that attest each instance together with the key it holds, as Chutes
does. Evidence the adapter kept for an instance that is still listed under
that key stands in for a fresh attestation, however old, and the client
verifies it again on every use: against a fresh listing, with the policy and
reference values of the moment. What the attestation is bound to is the
instance's key, and Chutes makes that key inside the TEE when the instance
starts, so the same key is the same launch — the measurements the evidence
attested. An instance that no longer holds it calls for a new attestation; an
entry that reports a key rotation at dispatch time loses its kept copy; kept
evidence that stops verifying is given up and attested anew. The other
freshness modes are unchanged and never ask for kept evidence, and no route
whose registry entry demands per-request freshness is served this way. A node
serves under the policy its pin recorded, so the choice is the pin's:
`confidential-inference-trust pin chutes --freshness per_instance`.

Independently of the mode, when the policy refuses the instance first proved
the adapter is told, and if it has another instance to prove, one more is
tried at once — and one only. A refused instance is left out of later proofs
while another is listed, and proved again once none is, so a route the policy
covers no instance of still ends in the refusal the caller already acts on.

Each request says what it took. `recovery` on the response and on the stream
lists `policy_denied` and `key_rotation` in order, and is left out when empty.
`policy_denied` is reported with every request the recovered verdict serves,
not only with the one that did the work: one lost response must not hide that
the reference values have a gap. Reference values that cover the instance
leave nothing to recover from.

### One dispatch loop for chat, streaming and embeddings

The three dispatch paths each carried their own copy of the loop that
verifies a route again when the provider reports a key rotation at dispatch
time, before any response byte exists. They share one function now; each path
supplies its request and how a failed provider call is reported. No behaviour
changes, with two edges made uniform: embeddings now uses the same
per-provider refresh budget as chat and streaming (it allowed one refresh for
every provider; the difference shows only for RedPill, which does not serve
embeddings), and the rotation is logged the same way on every path.

### Chutes keeps its invocation tokens apart from the attested instance

Chutes lists its E2E instances with ten one-time invocation tokens each and
dates them — `nonce_expires_in` in the discovery response, 60 seconds, 75
server-side — while an instance's key is made inside the TEE at startup and
lives with the instance. The adapter kept the first listed instance with its
ten tokens beside the evidence, for the evidence's lifetime (five minutes),
and read neither date. From a minute after a discovery until its ten tokens
were spent, every request was refused with 403; at a conversational cadence
that was most requests.

The adapter now keeps each discovery whole, per chute — every listed instance
with its tokens, a deadline taken from `nonce_expires_in` less a margin and
anchored when the call was made, and a generation — and the attested-instance
record holds only the instance and its key. A request takes a token for
exactly that instance and key from the stored batch. An expired batch is
replaced first by one discovery call, which attests nothing; only an instance
the batch has no token for — no longer listed with the same key, or out of
tokens — is reported as a rotation. Discoveries are single-flight per chute; a
token Chutes refuses (404, 410, 426, or a `403` naming the token) ends the
batch it came from and only that batch, and the rotation says what the relay
answered; the model listing is resolved once per route instead of on every
attestation; and a declared token lifetime is capped at two minutes.

Each proof over a batch takes its next usable instance in turn. A pin's three
captures of a model run seconds apart and now share one discovery, so they
prove three instances where keeping the first would have proved one.

Trusting an instance's key for the evidence lifetime while refreshing only
its tokens adds no assumption: requests within that lifetime already went to
the same key.

### One refresh for one rotation; adapter state says how long it is good for

When a provider reported a key or nonce rotation, the SDK fetched fresh
evidence again on its own for every request that reported it: several requests
that met the same expired session or batch of one-time tokens each attested,
and a request whose report arrived after another's refresh had landed threw
that refresh away. The refresh now goes through the same single-flight
verification as the first one, and only the verdict the reporting request
dispatched against is invalidated — a verdict stored after that request's
dispatch began is another request's refresh, and is used as it is.

Adapter state kept between requests (`EvidenceStateStore`, used by the Chutes,
PPQ, RedPill, Tinfoil and NEAR adapters) now carries its own deadline. An
adapter whose provider expires something earlier than the evidence — a
session, a keyset, a batch of one-time tokens — states that when it stores the
state, and a lookup past it is reported as a rotation; nothing has to remember
to check. State an adapter does not date lasts as long as the evidence, as
before. The RedPill adapter's own check at dispatch — the earlier of the
session expiry and the gateway keyset deadline, and no reuse at all when
either is missing — moves into that deadline with its meaning unchanged.

### Tinfoil and PPQ pins capture the deployment, not each model

Both providers attest a deployment, not a model: Tinfoil's
`/.well-known/tinfoil-attestation` and PPQ's `/private/attestation` return the
same document for every model (live 2026-12-10: byte-identical with any
`?model=`, for a model that does not exist, and with no model at all). The
pins still fetched it twice per model and verified every fetch — for seven
PPQ models, fourteen Sigstore verifications, fourteen quote verifications and
fourteen lookups of AMD's CRL for one document — and then compared the
results across models. Each pin now captures the deployment twice, through
the first and the last requested model: a provider that starts issuing
per-model documents fails the agreement check instead of having one model's
evidence stand for the rest. Every model is pinned to that one deployment.
What each capture verifies, and the rule that two captures must agree, are
unchanged.


### Every pin takes the artifact validity; Chutes reports the models it leaves out

The trust library's pins stamped artifact validity three different ways.
Chutes took `valid_days`; RedPill hardcoded seven days; Tinfoil and PPQ used
the verified quote's own expiry — which for SEV-SNP is the VCEK certificate's
`notAfter`, years out. A node that serves a bundle until its expiry and fails
closed there (degrading 48 hours before) therefore had no expiry at all for
Tinfoil and PPQ: a refresh that kept failing left the provider reading "ready"
while each request failed closed on its own. `pin_tinfoil`, `ppq::pin` and
`redpill::pin` now take `valid_days` like `pin_chutes`. Tinfoil and PPQ also
keep any expiry the evidence reported sooner than the window — the bound only
ever shortens. The trust CLI accepts `--valid-days` for every provider
(default 7).

`pin_chutes` returns the models it left out as a third element, where before
only a `tracing` line said so: a model with no running instance has no route
and is never dispatched, and a node now sees that in the refresh result
instead of inferring it from the catalog.
### RedPill pin policy covers `init_script` and dstack's reserved env names

The RedPill pin inspects each CVM's measured app compose for a script that
provisions root access from inputs no measurement covers — launch-time
environment values and the KMS user-config files. It inspected only
`pre_launch_script`. dstack also runs `init_script` (a string, or since 0.6.0
an array of up to five) as root before dockerd, so a compose could do there
exactly what the policy refused in the pre-launch script. Both fields are now
held to the same rule, and a malformed `init_script` is refused like a
malformed `pre_launch_script`.

The `allowed_envs` check named three variables — `DSTACK_ROOT_PUBLIC_KEY`,
`DSTACK_AUTHORIZED_KEYS`, `DSTACK_ROOT_PASSWORD` — that no dstack release
reads (checked against v0.3.6 through v0.6.7). An entry could also carry a
value spec (`NAME: spec`, dstack 0.6.7) and so slip past an exact match. The
check now refuses any entry whose variable name carries dstack's own
`DSTACK_` prefix, spec or not, and a refused script is reported as reading
`DSTACK_* environment variables` instead of variables that do not exist. No
live compose changes outcome: every dstack session RedPill listed on
2026-12-10 declares `init_script: []` and no `DSTACK_` name.

### RedPill event-log replay: `mr-kms` is pinned when dstack emits it

The RedPill capture's dstack event-log replay required an `mr-kms` event on
both the gateway and the model CVM. dstack extends that event (the KMS
CVM's own measurement aggregate) only when the KMS presented TDX
attestation to the app, and current dstack OS images do not emit it, so
every live model CVM was refused with `missing mr-kms`. The replay now pins
`mr-kms` when it is present and records its absence (`kms:` empty in the
identity) when it is not, so a CVM that starts emitting one measures
differently. The KMS the app trusts stays bound either way by `key-provider`,
which names the KMS by its root CA public key — the binding dstack's own
verifier relies on and this SDK's documentation always named.

### RedPill pins only a session that attests the model

`GET /v1/aci/sessions?model=` lists every session that can serve a model, and
a router-backed upstream shares one session across models with no model claim
at all. The capture now selects the most recently established session whose
`claims.extra.canonical_model_id` equals the route's model exactly (never
normalized: a different spelling can be a different model), and reports what
the gateway lists instead when there is none. `redpill::pin` returns
`(PinnedProvider, Vec<SkippedModel>)`: a model whose own evidence cannot be
verified is left out of the pin — no route, never dispatched — instead of
voiding every other model's verified captures. That covers a model with no
attesting session and one whose attesting session fails verification or pin
policy (each RedPill model runs in its own attested CVM, so one deployment's
bad evidence says nothing about the others; the gateway's evidence is
shared, and its failure refuses every model alike). A capture that could
not be made — transport, HTTP status, attestation collateral — still aborts
the pin, as does a pin that verifies nothing; the error then lists every
model's reason. The trust CLI prints each left-out model and its reason, and
its `--smoke-chat` skips them.

### Streaming on encrypted routes

Streaming is now decided by the route's declaration, not by the presence of
encryption. A route that declares no streaming still fails closed before
dispatch; a route whose adapter supports streaming streams regardless of its
encryption requirement. `chutes_live` gained `chat_stream` over the published
frame protocol (one `e2e_init` key exchange, per-frame ChaCha20-Poly1305, the
`[DONE]` terminator sealed inside the channel), and `pin chutes` stamps its
routes and compatibility profile
`supported_if_encryption_supports_streaming`. A Chutes stream's integrity is
what the wire gives: per-frame AEAD and a sealed terminator, with no ordering
or completeness binding across frames. The plaintext terminator is ignored, a
stream that ends without the sealed one is an error, and token usage is read
from the sealed frames (the relay's plaintext `usage` events are billing-side).
The same rule reaches the other providers, each with the guarantee its wire
supports: PPQ streams through EHBP (sequenced AEAD chunks — replay, reorder
and tampering fail — with the sealed `data: [DONE]` required before
end-of-input, because the protocol allows truncation at any chunk boundary);
RedPill streams over its pinned TLS channel and completes only after the
signed receipt for the exact streamed bytes verifies (the after-delivery audit
RedPill's own verifier prescribes), so a stream that cannot be audited ends in
an error; Tinfoil and NEAR stream plain OpenAI SSE inside the attested,
SPKI-pinned channel, `[DONE]` or end-of-input ending the stream as NEAR's own
SDKs allow. `pin ppq` and `pin redpill` stamp their routes and profiles to
match.

### Breaking changes

These changes break the public API, the FFI client configuration, the verdict
JSON check set, and existing test expectations. That is acceptable because
`0.1.0` has never been tagged or published and there are no downstream users.

#### SEV-SNP platforms below AMD-SB-3019 are refused

- The SEV-SNP verifier now reads the CPUID family, model and stepping from
  report v3+ and refuses a reported or current TCB below the AMD-SB-3019
  minimum for that CPU variant (Genoa B1: SNP `0x17`, microcode `0x54`;
  Genoa-X B2: `0x17`/`0x4F`; Bergamo/Siena A2: `0x17`/`0x19`). The previous
  single floor (SNP `14`, microcode `72`) admitted Genoa hosts the bulletin
  rates as vulnerable. A v3+ report naming a variant without a published
  minimum is refused instead of being given a guessed one; a v2 report, which
  carries no CPUID, must meet the variant-independent SNP minimum and the
  highest microcode minimum of any variant (`0x54`).

#### Signed Tinfoil releases that enable a router override are refused

- `verify_tinfoil_sigstore_bundle` (used by `pin tinfoil` and `pin ppq`) now
  reads the deployment configuration in the signed predicate. It requires the
  configuration to be the one the predicate's kernel command line names
  (`tinfoil-config-hash`; a release without that argument cannot be pinned)
  and to be at most 1 MiB, and refuses a release that sets `INIT_CONFIG_URL`
  or `DEBUG` in any `env` or `secrets` block, that sets a container's
  `command`, `entrypoint` or `cvm_admin`, that declares variables in a shape
  the guard cannot interpret (multi-key entries, YAML merge keys), or that
  has no `containers` section. The router admits model enclaves from its
  built-in model map; either variable replaces or bypasses that map, so a
  release setting one was previously pinned without notice.
- The same guard refuses a `healthcheck` that is not a plain local HTTP
  probe, and requires the container that receives the enclave's traffic to
  run a digest-pinned image of the repository that signed the release
  (new `verify_tinfoil_upstream_image`). A config that uses a YAML merge
  key anywhere is refused, and keys are matched whatever YAML tag they carry.
- Every quote-verified Tinfoil attestation and every PPQ attestation now
  has a `tinfoil_launch_config` check:
  the SNP report's `HOST_DATA` or the TDX quote's `MRCONFIGID` must be all
  zero or equal the SHA-256 of the signed release's configuration. Newer
  Tinfoil CVM images take their configuration hash from that field, which
  the launch measurement does not cover, so a host could otherwise run the
  pinned image with another configuration.
  - `pin tinfoil` and `pin ppq` record the hash as
    `RouteReference::accepted_tinfoil_config_sha256` and refuse captures
    that fail the same test. A pin without the field accepts only a zero
    value, so existing pins keep working for enclaves launched without one.
  - New API: `tinfoil_launch_config_accepted`,
    `verify_tinfoil_sigstore_release` / `TinfoilSignedRelease`,
    `VerifiedTinfoilQuote::launch_config_id`, and
    `TinfoilLiveReferenceValuesInput::release_config_sha256`.
  - A custom `TinfoilQuoteVerifier` must set `launch_config_id`; a quote
    without it fails the check.

#### dstack compose images and MRCONFIGID are checked

- `parse_dstack_workload_images` now reads the Compose file a dstack
  `app_compose` manifest embeds as `docker_compose_file`. It previously looked
  only for a root `services` key, so a real dstack manifest yielded no images.
  Compose files that use `include`, services that use `extends`, image
  references containing `$`, and all-zero digests are refused. YAML merge
  keys are applied first and Compose files carrying a YAML tag are refused,
  so neither can hide `include` or `extends`.
- `pin redpill` refuses a gateway or model compose whose embedded Compose file
  is missing, declares no services, or does not pin every service image by
  SHA-256 digest. A pinned compose hash fixes the running code only when the
  images it names are themselves fixed.
- The RedPill ACI verifier requires a quote whose MRCONFIGID uses dstack's
  default layout to carry `0x01 ‖ compose-hash` (zero-padded) for the compose
  hash replayed from the RTMR3 event log, so the two measurements of the app
  definition must agree. dstack's `0x02` and `0x03` layouts and an unset
  MRCONFIGID are accepted without that comparison; any other layout, and a
  `0x02` or `0x03` value with non-zero padding after its digest, is refused.
- A Compose file whose merged anchor itself contains a merge key is refused,
  because the nested merge is not resolved.
- `WorkloadImage::is_digest_pinned` now also rejects an all-zero digest and a
  `$` in the repository, so signed reference values carrying either fail
  validation as an unpinned workload image.

#### NVIDIA GPU attestation appraises every GPU

- `NvidiaNrasJwtVerifier` no longer accepts the overall NRAS token alone as
  GPU attestation. NRAS returns one signed token per GPU beside it; the
  NRAS-submitting adapters now keep them (`NvidiaGpuAttestationEvidence::nras_gpu_tokens`)
  and verification requires them. The set must equal the overall token's
  `submods`, each token must hash to the digest the overall token signs and
  carry a valid ES384 signature, the expected issuer and nonce, and for every
  GPU: `measres` success, the sixteen report/RIM claims true, the report,
  driver-RIM and VBIOS-RIM certificate chains valid with a good OCSP status
  and no revocation reason, secure boot enabled, debug disabled, no
  attestation warning or mismatched measurement record, and a device identity
  no other GPU repeats. One failing GPU fails the attestation.
- NRAS tokens must name their signing key (`kid`); a JWKS with no or more than
  one key for it, or a key marked for a use other than signing, is refused. A
  token whose `iat` or `nbf` is more than 60 seconds in the future is refused.
- NRAS and JWKS response bodies are read with an 8 MiB cap.
- The SDK refetches NVIDIA's JWKS, at most once a minute, when evidence names
  a signing key the cached JWKS lacks. A key rotation previously refused
  every GPU-gated request until the hourly cache expired.
- The Chutes E2EE evidence family carries a provider-supplied overall token
  and no per-GPU tokens, so it cannot pass `NvidiaNrasJwtVerifier`; the SDK
  already routes it to the fail-closed GPU verifier.
- `VerifiedNvidiaNrasJwt::key_id` is now a `String` (a token without a `kid`
  no longer verifies), and `VerifiedNvidiaGpu` is exported.
- The appraisal is exercised against real NRAS v4 answers for both a
  Blackwell and a Hopper (H100) eight-GPU host.
- `NvidiaNrasRemoteClient::submit_gpu_evidence` still returns only the overall
  token; `attest_gpu_evidence` is the call that keeps the per-GPU tokens.

#### PPQ evidence must name the enclave key the router is serving

- `PpqPrivateHttpProvider::fetch_evidence` now handshakes with the `domain`
  named in PPQ's bundle (WebPKI-validated) and requires the certificate
  served there to carry the same public key as the bundle's attested enclave
  certificate. PPQ's bundle has no verifier nonce, so a bundle for a retired
  enclave with a still-pinned measurement was previously accepted. On a
  mismatch the bundle is fetched once more, to allow for a rotation between
  PPQ's cached bundle and the handshake, and then refused. A SEV-SNP bundle
  is verified against the pinned AMD roots before the handshake, so a bundle
  that does not verify cannot make the SDK connect to the host it names.
- The bundle's `domain` must be a bare DNS name; anything that could carry a
  port, path or credentials into the probe URL is refused.
- Fetching PPQ evidence now needs HTTPS egress to the bundle's `domain`
  (today `inference.tinfoil.sh`) as well as to PPQ's own endpoints. A
  mismatch is reported as a retryable outage.

#### TDX quotes with unexpected TD attributes or XFAM bits are refused

- The TDX verifier now refuses a quote whose TDATTRIBUTES set any bit other
  than SEPT_VE_DISABLE, or whose XFAM enables a feature outside x87, SSE, AVX,
  AVX-512, PKRU and AMX. The DCAP verifier already rejects debug, but accepted
  supervisor protection keys, Key Locker and performance monitoring and did
  not constrain XFAM; neither field is part of the pinned measurement.

#### SEV-SNP verification checks AMD's revocation list

- Live Tinfoil and PPQ verification, `pin tinfoil` and `pin ppq` now fetch
  AMD's Genoa certificate revocation list from KDS and refuse the report when
  the CRL is not issued and signed by the pinned Genoa ARK, is outside its
  `thisUpdate`..`nextUpdate` window, or revokes the pinned ASK or ARK. The
  SDK previously had no SEV-SNP revocation check.
- `SevSnpVcekResolver` gains a required `resolve_crl` method; custom
  implementations must provide AMD's CRL. `AmdKdsSevSnpVcekResolver` serves a
  verified CRL from memory for an hour, keeps the last verified CRL until its
  `nextUpdate` when KDS cannot be reached, and fails after that. A CRL that
  revokes the pinned ASK or ARK is never answered with the older CRL: the
  resolver drops the one it held and refuses every later lookup. The
  attestation crate reports that case as the new
  `AttestationError::CertificateRevoked`; the resolver surfaces it as a
  non-retryable `ProviderError::Adapter`. A verified CRL issued before the
  one already held is not accepted in its place.
- New: `verify_genoa_crl_window_at`, which also returns `thisUpdate`.
- A client with only PPQ routes now installs the AMD KDS resolver by default,
  because PPQ bundles carry their own VCEK but not AMD's CRL.
- New: `verify_genoa_crl_at`, `verify_tinfoil_quote_with_vcek_and_crl[_at]`
  and `SevSnpTinfoilQuoteVerifier::with_crl`. `SevSnpTinfoilQuoteVerifier::new`
  still verifies without a revocation check.

#### Dependency integration

- Upgrade DCAP QVL to `0.7.1` in the SDK and fuzz workspace and raise the
  `Cargo.toml` requirement to it. 0.7.1 requires the TCB Info and QE Identity
  signing certificates to be issued directly by the root CA; 0.7.0 accepted
  any chain to the root. Review recorded in `docs/dcap-qvl-upstream-sync.md`.
- Upgrade DCAP QVL to `0.7.0` in the SDK and fuzz workspace. Handle TDX 1.5ex
  reports and retain strict `UpToDate` checks for the platform and QE despite
  upstream TCB-status convergence changes. Add real signed 1.5ex fixtures and
  parser, signature-tampering, and component-status regressions. Refresh the
  audit metadata without claiming the outstanding human production review.
- Upgrade `serde_json_canonicalizer` to `0.4.1` and Koffi to `3.3.6`; the
  canonicalizer preserves signature bytes for the SDK's JSON-value inputs.
  Pin setup-node/setup-python `7.1.0` and setup-go `7.0.0` release commits.
- Verify packages in an isolated build directory so Cargo cannot reuse stale
  same-version workspace crates. Move only successfully verified archives to
  `target/package`; an offline regression changes a dependency's API without
  changing its version and also checks that invalid packages are rejected.
- Reinstall locked Node dependencies before binding gates instead of reusing
  potentially stale `node_modules`.

#### Final PR review corrections

- Native fork guards read handle fields under the lifetime registry lock.
  Concurrent client/stream destruction retains in-flight state safely.
  After SDK initialization, forked children must exec before SDK use; inherited
  creation/use/free calls fail with `client_used_after_fork`.
- Tinfoil, NEAR, and RedPill replace `with_client` with `with_transport` and
  `AttestedHttpTransport`: reusable HTTP builder settings, TLS configuration,
  and a certificate verifier apply to both evidence and pinned inference.
  SPKI pinning, disabled redirects, and TLS metadata remain SDK-enforced.
  Loopback TLS tests use trusted CA-signed leaves, not a verification bypass.
- A concurrent failed AMD KDS lookup no longer replaces a successful VCEK cache
  entry. Proxy accept retries back off on resource exhaustion and return
  permanent errors instead of spinning.
- Signing seeds must contain exactly 32 bytes. UTF-8 regression fixtures now
  cross the guarded byte boundary.
- Offline gates require Python, select the FFI library from the actual build
  output, and run SBOM generation and validation. Release CLI examples use
  the supported flags; Rust installation uses the existing `main` branch
  until release tags are published.

#### Release-readiness review fixes

Security and trust decisions:

- `dstack_app_e2ee` evidence and the structured Tinfoil schema
  (`confidential-inference.tinfoil-tls-evidence.v1`) are claims-only: no quote
  signature is verified. Like RedPill `chutes_e2ee`, a required CPU TEE now
  yields `cpu_tee: failed` (denied under enforce); the claimed measurement is
  reported separately as `cpu_measurement_reference`.
- `fixture_*` evidence families are honored only with `with_demo_provider()`;
  outside demo mode such registry routes are dropped with a warning.
- Under `enforce`, a required check that is `not_supported` or `unknown` now
  blocks the request (previously only `failed` checks did).
- Provider requests carry the digest of the evidence their verdict verified
  (`ProviderChatRequest::with_verified_evidence_digest`). Tinfoil, NEAR and
  Chutes adapters key fetched TLS/instance state by that digest, so a later or
  concurrent fetch (including one that failed verification) can no longer
  change the key a request is sent to.
- Tinfoil and NEAR pin the attested leaf SPKI inside the TLS handshake: a
  mismatch fails before any request bytes are sent (`key_rotation`, one
  refresh and retry). A mismatch seen only after a response is now dispatch
  `unknown` and is never retried or failed over. SDK HTTP clients no longer
  follow redirects.
- NEAR now pins `mr_td`, `rtmr0-2` and `mr_config_id`
  (`near_live_tee_measurement`); `VerifiedTdxQuote.tee_measurement` includes
  `rtmr0-3`. Tinfoil TDX reference values must be regenerated.
- Artifact versions compare naturally (`compare_artifact_versions`:
  `1.9.0 < 1.10.0`) for registry, reference-value and pin rollback checks.
- `verify_privatemode_contrast_active_evidence` requires the expected manifest
  sha256 and compares it.
- NVIDIA NRAS tokens must carry `exp`; claims-only verdict lifetimes are
  bounded by wall-clock time plus the policy TTL.
- Malformed provider strings (multi-byte timestamps, report data, TLS hashes,
  Contrast manifests) return errors instead of panicking.
- FFI and all bindings: `demo_provider` defaults to `false`; NULL/empty
  configs fail with `trusted_signing_keys_required`. Config parse errors no
  longer echo values (inline API keys); inline keys and the raw config are
  zeroized; a client used after `fork()` returns `client_used_after_fork`.
- Python, Node and Go bindings load only the explicitly configured library
  (path or `CONFIDENTIAL_INFERENCE_FFI_LIBRARY`) when one is given and never
  search the current directory.
- Proxy: with CORS disabled, requests carrying `Origin` get 403; loopback mode
  requires a loopback `Host`; POST bodies must be `application/json`; request
  reads time out after 30 s (408); transient accept errors are retried with backoff.
- `ctutils` 0.4.7 (RUSTSEC-2026-0385). Registry source labels drop query
  strings and fragments. `live_conformance.py` never forwards credentials on
  redirects.

Reliability and API:

- Cancelling a verification no longer wedges its route (single-flight owner
  and waiter drop guards).
- Inference HTTP uses a 30 s connect and 600 s idle-read timeout instead of a
  30 s total timeout, so long completions and streams finish; evidence fetches
  keep a 30 s total timeout.
- TDX collateral is cached per platform (FMSPC + PCK CA, at most 256 entries,
  one file per platform), so nonce-bearing quotes stop refetching collateral.
- Send paths verify once per request (was twice); the NRAS JWT verifier is
  cached for one hour; failed AMD KDS VCEK lookups are cached for five minutes;
  PCCS responses are size-capped.
- No process-wide rustls `CryptoProvider` is installed; SDK clients use
  `confidential_inference_providers::reqwest_client_builder()`.
- Non-streaming paths reject `stream: true`: `streaming_not_supported` when the
  route cannot stream, `streaming_path_required` otherwise. A malformed stream
  item ends the stream with an error.
- `ResponseCreateRequest` rejects unknown fields; embeddings reject empty input
  (`missing_input`) and non-`float` `encoding_format` before attestation.
- `verify_route(provider, "")` and `manage_response` pick an active,
  executable route. `compatibility_matrix_envelope` installs an operator-signed
  matrix; the bundled matrix is compiled-in SDK code. Demo fallback accepts
  only the bundled envelope. `confidential_inference_sdk::providers`
  re-exports the adapter API.
- Proxy chat forwards request bodies losslessly (`tools`, `response_format`,
  `stop`, ...) and returns 400 for `stream: true`. Removed the unused
  `allow_provider_credentials_from_unauthenticated_callers` option and
  `ProxySecurityDefaults`.
- Trust CLI: artifacts are written atomically, signing seeds are zeroized, and
  an empty smoke-chat response is an error. Generator inputs take
  `revocation_epoch` and `minimum_acceptable_version`.
- Bindings: Python `embeddings_async`/`response_manage_async`/`models_async`;
  Python streams keep their client alive; Go streams no longer busy-spin, round
  sub-millisecond timeouts up and always close; Go no longer unloads the
  library on `Close`.
- Exact version pins removed (`reqwest`, `zeroize`, `zeroize_derive`); LICENSE
  ships in every crate and binding package.

Release tooling: fuzz targets for SDK parsers (built with nightly in CI),
`.gitattributes` for LF fixtures, packaging without `[patch]` overrides
(`--require-clean` in CI), `--check` flags that cannot pass vacuously, SBOMs
without absolute paths, and a production release gate that verifies
operator-signed matrices and a live-conformance plan limited to Tinfoil and
Chutes.

#### Artifact trust is explicit

- `default_trusted_signing_keys` is renamed to
  `bundled_fixture_signing_keys`. These keys open the bundled fixture
  artifacts only; they are not a production trust root.
- `ConfidentialInferenceBuilder::build` no longer unions the bundled fixture
  keys into the trust set. A bare `ConfidentialInference::builder().build()`
  fails with `BundledSourceRequiresTrust`.
- `with_demo_provider()` is the explicit offline/demo opt-in: it installs the
  demo provider and trusts `bundled_fixture_signing_keys()` for the bundled
  registry and bundled reference values only.
- `trusted_artifact_signing_key` and `trusted_ed25519_artifact_signing_key`
  append operator keys; they never add fixture keys.
- `exclusive_trusted_artifact_signing_keys` replaces the trust root with
  exactly the caller-supplied keys for every artifact, including bundled
  sources.
- Remote and custom registry/reference-value envelopes, fetched remote
  candidates, and on-disk caches verify against the operator key set only.
  Bundled fallback artifacts verify against the bundled fixture keys only in
  demo mode.
- `verify_artifact_signature` and the implicit-key envelope helpers are
  removed. Use `verify_artifact_signature_with_keys` and the
  `*_with_keys`/`verifier_at` variants with an explicit trust root.
- FFI `ClientConfig` gains `trusted_ed25519_signing_keys`. With
  `demo_provider: false` a non-empty list is required and is installed as the
  exclusive trust root; combining a non-empty list with
  `demo_provider: true` is rejected as ambiguous.

#### RedPill (`chutes_e2ee`) fails closed when a CPU TEE is required

- `chutes_e2ee` evidence no longer reports `cpu_tee` as verified: the path
  parses the TDX quote and compares measurements but does not verify the quote
  signature. Under any policy that requires a CPU TEE — including the default
  `require_attested_e2ee` policy — `cpu_tee` is `Failed` and the verdict is
  denied.
- A new `cpu_measurement_reference` check reports whether the claimed
  measurement matches signed reference values. It never upgrades the `cpu_tee`
  result; a measurement match is not quote verification.
- When the CPU requirement is `NotRequired`, `cpu_tee` is `NotApplicable` and
  the route may still verify on the app-E2EE checks it actually performs. The
  trust tier stays capped at `AppE2ee`/`TeeOnly`, never `HwVerifiedTls`.
- `AttestationVerdict::validate_status_summary` rejects `verified` verdicts
  that contain a required `not_supported` or `unknown` check.

#### Tinfoil SEV-SNP platform expectations are pinned, not hardcoded

- `verify_report_policy` no longer requires PLATFORM_INFO SMT/TSME bits to be
  set: they are platform-generation facts that vary across a provider's fleet
  (Tinfoil's own reference verifier declares them per instance in its policy
  data). Reserved/TIO bits remain enforced structurally. The verified report's
  PLATFORM_INFO is exposed as `VerifiedTinfoilQuote::snp_platform_info`, pinned
  into `RouteReference::accepted_snp_platform_info` by the live reference-values
  generator, and matched at verification time as the `snp_platform_info` check.
  `pin tinfoil`'s two-capture consistency check also compares the platform
  profile. See issue #67.

### Added

- Privatemode Coordinator attestation verifier
  (`verify_privatemode_attestation[_at]`). It takes the Contrast attestation
  document, the verifier's nonce, a pinned manifest digest and AMD's Genoa CRL,
  and requires:
  a raw SEV-SNP document whose embedded ARK and ASK are the pinned Genoa
  certificates and whose report signature and VCEK bindings verify; the active
  manifest to be the pinned one; `report_data` to bind the nonce, the manifest
  history and the coordinator CA certificates; the manifest's SNP reference
  values (measurement, `MinimumTCB`, `GuestPolicy`, `PlatformInfo`, mitigation
  vector, VMPL 0, `AllowedChipIDs`) to hold; the report's reserved policy,
  platform and TCB bits to be well formed and the TCB to meet the AMD-SB-3019
  minimum; every served policy to hash to a
  `Policies` key of a manifest in the attested history; and `host_data` to be
  the active manifest's coordinator-role policy. It performs no network
  requests.
- `verify_privatemode_contrast_attested_evidence` evaluates a Privatemode
  deployment from that verified attestation. Its image check requires every
  policy of the active manifest to be present in the attestation. The existing
  `verify_privatemode_contrast_active_evidence` still accepts a caller-supplied
  `coordinator_attestation_verified` flag and unbound initdata texts.

- Tinfoil streaming: `TinfoilHttpProvider::chat_stream` streams over the
  client pinned to the verified leaf SPKI and re-checks the observed peer
  before yielding a chunk; `pin tinfoil` signs streamable routes. Request
  extras such as `stream_options.include_usage` reach the provider.
- Streaming dispatch: provider failures before the first chunk keep their
  real dispatch outcome (`rejected{status}`, `not_dispatched`, `unknown`)
  instead of always `unknown`, and `streaming()` falls back to the next
  streaming-capable candidate under the same rule as non-streaming sends
  (`not_dispatched` or `rejected` 429/503). FFI stream `error` events carry
  `dispatch` and `http_status`.
- FFI, Go, and Node client configuration accept
  `"verdict_store": {"jsonl_path": "<file>"}` (unknown subfields rejected),
  backed by `JsonlVerdictStore`.
- Trust CLI: `--model a,b --canonical-model x,y` pins several models into one
  registry, reference-values envelope, matrix, and `operator-config.json`;
  mixed Tinfoil attestation formats are rejected; smoke chat runs per model.
- PPQ private live adapter (`PpqPrivateHttpProvider`, family `ppq_ehbp`) and
  `pin ppq`: Tinfoil-enclave bundle with SEV-SNP (VCEK chained to the pinned
  Genoa ARK) or TDX/DCAP quote verification, report data binding the enclave
  TLS SPKI and HPKE key, attestation-document/HPKE certificate SANs, and EHBP
  (HPKE X25519/HKDF-SHA256/AES-256-GCM) request/response encryption validated
  against vectors from the Go reference. Non-streaming; the bundle carries no
  request nonce and model binding is reported unsupported.
- Sigstore-verified release pins: `pin tinfoil` and `pin ppq` verify Tinfoil's
  release attestation offline against an embedded Sigstore public-good
  trusted root (sha256 `6494e21e…6bc0b66`): Fulcio chain valid at the Rekor
  integrated time, GitHub Actions issuer and repository identity pinned to
  `tinfoilsh/confidential-model-router`, SCT, DSSE signature and subject
  digest, Rekor SET, inclusion proof, and checkpoint. Every verified capture's
  SNP measurement must equal the signed release measurement or nothing is
  written; artifacts record `sigstore-verified-release`, repository, and
  digest. TDX pins fail closed; there is no trust-on-first-use fallback for
  these two providers. The trust CLI gains `reqwest` (workspace version).
- RedPill ACI adapter (`RedpillHttpProvider`, family
  `redpill_aci_verified_tls`) and `pin redpill`: DCAP-verified gateway quote
  bound to a nonce-carrying ACI statement and the gateway TLS SPKI, a
  content-addressed (RFC 8785 JCS) model-instance session with its own DCAP
  quote and NVIDIA NRAS evidence for the route's model, dispatch over the
  pinned gateway SPKI with `provider.aci_session_ids` forced to the verified
  session, and signed receipts whose every upstream event must name that
  session. Gateway and model measurements pin `mr_td`, RTMR0-2,
  `mr_config_id`, and the compose-hash, app-id, and KMS key-provider from a
  dstack event-log replay that must equal the DCAP-verified RTMR3 (raw RTMR3
  varies per instance and is not pinned). `pin redpill` also requires
  sha256(app_compose) to equal the replayed compose-hash and refuses composes
  that let the host provision root SSH access (`DSTACK_ROOT_PUBLIC_KEY`,
  `DSTACK_AUTHORIZED_KEYS`, `DSTACK_ROOT_PASSWORD`, `authorized_keys` from env
  or `/dstack/user_config`); RedPill's current gateway and model composes do,
  so they cannot be pinned. The newest listed session is used (30 s skew
  allowed on its establishment time); a session's verification is reused only
  while its id and evidence digest are still listed and before both the
  session and its NRAS token expire. `412 session_not_accepted` (no inference
  ran) is a key rotation with up to 3 fully re-verified attempts; other
  providers keep one retry. Non-streaming; model binding reported
  unsupported. Adds the `serde_json_canonicalizer` dependency.

- Live Tinfoil SEV-SNP verification now validates Genoa VCEK/ASK/ARK trust,
  report signatures, TCB and guest policy, and TLS SPKI report-data binding.
  The trust CLI pins verified SNP measurements and supports smoke chat through
  the AMD KDS VCEK resolver.
- FFI and Go/Python/Node client configuration accept an operator-signed
  `compatibility_matrix` envelope, verified against the exclusive operator
  signing keys; custom executable route compatibility remains explicit.

- Go binding under `bindings/go`. It loads `confidential-inference-ffi` at
  run time through purego (no cgo required by callers), mirrors the Python
  and Node.js API surface (`Client`, `Stream`, JSON-in/JSON-out calls), and
  resolves the shared library from `CONFIDENTIAL_INFERENCE_FFI_LIBRARY` or
  the workspace `target/{debug,release}` directories.

### Fixed

#### `pin chutes` records its verification policy in operator-config.json

- The Chutes operator pin wrote `operator-config.json` without the `policy`
  field the Tinfoil, PPQ and RedPill pins all emit, so integrators that require
  an explicit verification policy could not load Chutes pin output. The pin now
  builds, self-checks and smoke-chats under an explicit
  `VerificationPolicy::require_attested_e2ee()` (the builder default it ran
  under implicitly) and records exactly that policy. All four provider pins now
  write their operator config through one shared shape, so the fields cannot
  drift per provider again.
