// AMD KDS paths support blSPL/teeSPL/snpSPL/ucodeSPL; Turin's FMC SPL is not represented.
use crate::{ProviderError, Result};
use async_trait::async_trait;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_VCEK_BYTES: usize = 1024 * 1024;

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

type CacheKey = (String, [u8; 64], [u8; 4]);

#[async_trait]
pub trait SevSnpVcekResolver: Send + Sync {
    async fn resolve_vcek(&self, product: &str, hwid: &[u8; 64], tcb: [u8; 4]) -> Result<Vec<u8>>;

    /// The AMD certificate revocation list for `product`, DER encoded.
    ///
    /// The SEV-SNP verifier checks it against the pinned ARK and its validity
    /// window, so an implementation only needs to return AMD's current CRL.
    /// Returning an error fails the verification that asked for it.
    async fn resolve_crl(&self, product: &str) -> Result<Vec<u8>>;
}

#[derive(Clone)]
pub struct AmdKdsSevSnpVcekResolver {
    base_url: String,
    client: reqwest::Client,
    cache: Arc<Mutex<HashMap<CacheKey, VcekCacheEntry>>>,
    crl_cache: Arc<Mutex<HashMap<String, CrlCacheEntry>>>,
}

/// A CRL that verified against the pinned ARK.
#[derive(Clone)]
struct VerifiedCrl {
    der: Vec<u8>,
    this_update_ms: u64,
    next_update_ms: u64,
}

#[derive(Clone)]
struct CrlCacheEntry {
    /// The newest CRL that verified.
    verified: Option<VerifiedCrl>,
    /// An authentic CRL revoked the pinned ASK or ARK. This does not expire:
    /// no later list can make a pinned certificate trustworthy again, so the
    /// resolver stops asking and fails until the process is replaced by one
    /// with new pins.
    revoked: bool,
    /// When KDS was last asked, and whether that attempt failed.
    last_attempt: Instant,
    last_error: Option<String>,
}

/// The outcome of one KDS CRL request.
enum CrlFetch {
    Verified(VerifiedCrl),
    /// An authentic CRL that revokes the pinned chain.
    Revoked(ProviderError),
    /// No fresh answer: KDS unreachable, or a body that does not verify.
    Failed(ProviderError),
}

const CRL_REVOKED: &str = "AMD revoked a certificate in the pinned Genoa chain";

/// Verify a fetched CRL body and classify the result.
fn classify_crl(der: Vec<u8>, now_epoch_ms: u64) -> CrlFetch {
    match confidential_inference_attestation::verify_genoa_crl_window_at(&der, now_epoch_ms) {
        Ok((this_update_ms, next_update_ms)) => CrlFetch::Verified(VerifiedCrl {
            der,
            this_update_ms,
            next_update_ms,
        }),
        Err(error) => classify_crl_rejection(error),
    }
}

/// A revocation is a verdict, not an outage: it is reported as an adapter
/// error, which callers do not retry, while every other rejection is a
/// transport-level failure.
fn classify_crl_rejection(error: confidential_inference_attestation::AttestationError) -> CrlFetch {
    match error {
        confidential_inference_attestation::AttestationError::CertificateRevoked(_) => {
            CrlFetch::Revoked(ProviderError::Adapter(format!("{CRL_REVOKED}: {error}")))
        }
        error => CrlFetch::Failed(ProviderError::Http(format!(
            "AMD KDS CRL rejected: {error}"
        ))),
    }
}

/// A verified CRL is served from memory for this long before KDS is asked
/// again, so a newly published revocation is picked up within the hour
/// without a KDS request on every verification.
const CRL_REFRESH_INTERVAL: Duration = Duration::from_secs(60 * 60);
const MAX_CRL_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct VcekCacheEntry {
    result: std::result::Result<Vec<u8>, String>,
    stored_at: Instant,
}

/// Failed KDS lookups are cached briefly so a KDS outage does not turn every
/// verification into a live request, and so transient failures are retried
/// later instead of being remembered forever.
const VCEK_FAILURE_TTL: Duration = Duration::from_secs(300);
const VCEK_CACHE_MAX_ENTRIES: usize = 256;

impl AmdKdsSevSnpVcekResolver {
    pub fn new() -> Result<Self> {
        Self::with_base_url("https://kdsintf.amd.com")
    }

    pub fn with_base_url(base_url: impl Into<String>) -> Result<Self> {
        let client = crate::tls::reqwest_client_builder()
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            client,
            cache: Arc::new(Mutex::new(HashMap::new())),
            crl_cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    #[cfg(test)]
    fn with_timeout(base_url: impl Into<String>, timeout: Duration) -> Result<Self> {
        let mut resolver = Self::with_base_url(base_url)?;
        resolver.client = crate::tls::reqwest_client_builder()
            .timeout(timeout)
            .build()
            .map_err(|error| ProviderError::Http(error.to_string()))?;
        Ok(resolver)
    }

    async fn fetch(&self, product: &str, hwid: &[u8; 64], tcb: [u8; 4]) -> Result<Vec<u8>> {
        let url = format!("{}/vcek/v1/{}/{}", self.base_url, product, encode_hex(hwid));
        let request = self.client.get(url).query(&[
            ("blSPL", tcb[0].to_string()),
            ("teeSPL", tcb[1].to_string()),
            ("snpSPL", tcb[2].to_string()),
            ("ucodeSPL", tcb[3].to_string()),
        ]);
        bounded_body(request, MAX_VCEK_BYTES, "VCEK").await
    }

    /// Resolve the CRL at an explicit Unix time in milliseconds.
    ///
    /// A CRL that verified within [`CRL_REFRESH_INTERVAL`] is reused. When KDS
    /// cannot be reached or returns something that does not verify, the last
    /// verified CRL is used until its `nextUpdate`; after that there is no
    /// revocation information and the lookup fails. A failed attempt is not
    /// repeated for [`VCEK_FAILURE_TTL`].
    ///
    /// A CRL that verifies and revokes the pinned ASK or ARK is the one
    /// exception to the fallback: the retained CRL is discarded and this and
    /// every later lookup fails without asking KDS again. A verified CRL
    /// issued before the one already held is not accepted in its place.
    async fn resolve_crl_at(&self, product: &str, now_epoch_ms: u64) -> Result<Vec<u8>> {
        if product != "Genoa" {
            return Err(ProviderError::Http(format!(
                "no pinned AMD root for SEV-SNP product {product}"
            )));
        }
        let cached = self
            .crl_cache
            .lock()
            .map_err(|_| ProviderError::Http("CRL cache unavailable".into()))?
            .get(product)
            .cloned();
        if let Some(entry) = &cached {
            if entry.revoked {
                return Err(ProviderError::Adapter(CRL_REVOKED.into()));
            }
            let retry_after = if entry.last_error.is_some() {
                VCEK_FAILURE_TTL
            } else {
                CRL_REFRESH_INTERVAL
            };
            // An entry answers from memory only while it can serve a CRL or
            // sits inside the failure TTL. A CRL that passed its nextUpdate
            // with no failure on record is refreshed at once: KDS may already
            // publish its successor.
            let usable = entry.usable(now_epoch_ms);
            let answers = entry.last_error.is_some() || usable.is_some();
            if answers && entry.last_attempt.elapsed() < retry_after {
                return match (usable, &entry.last_error) {
                    (Some(crl), _) => Ok(crl),
                    (None, Some(message)) => Err(ProviderError::Http(format!(
                        "AMD KDS CRL lookup failed recently: {message}"
                    ))),
                    (None, None) => Err(ProviderError::Http(
                        "AMD KDS CRL is past its nextUpdate".into(),
                    )),
                };
            }
        }
        let url = format!("{}/vcek/v1/{}/crl", self.base_url, product);
        let fetched = match bounded_body(self.client.get(url), MAX_CRL_BYTES, "CRL").await {
            Ok(der) => classify_crl(der, now_epoch_ms),
            Err(error) => CrlFetch::Failed(error),
        };
        self.record_crl(product, cached, fetched, now_epoch_ms)
    }

    /// Store the outcome of one KDS CRL request and decide what the caller
    /// gets. `snapshot` is the cache entry as it was before the request.
    fn record_crl(
        &self,
        product: &str,
        snapshot: Option<CrlCacheEntry>,
        fetched: CrlFetch,
        now_epoch_ms: u64,
    ) -> Result<Vec<u8>> {
        let mut cache = self
            .crl_cache
            .lock()
            .map_err(|_| ProviderError::Http("CRL cache unavailable".into()))?;
        // Read the entry again: another lookup may have completed while this
        // one was waiting on KDS.
        let current = cache.get(product).cloned();
        // A revocation recorded meanwhile stands whatever this lookup got: a
        // KDS edge still serving the previous list must not undo it.
        if current.as_ref().is_some_and(|entry| entry.revoked) {
            return Err(ProviderError::Adapter(CRL_REVOKED.into()));
        }
        let held = current.as_ref().and_then(|entry| entry.verified.clone());
        let (entry, outcome) = match fetched {
            CrlFetch::Verified(crl) => match held {
                // KDS answered with a list issued before the one already
                // held. The newer list stays; the stale answer counts as a
                // failed attempt.
                Some(newer) if newer.this_update_ms > crl.this_update_ms => {
                    let error = ProviderError::Http(
                        "AMD KDS served a CRL older than one already verified".into(),
                    );
                    let entry = CrlCacheEntry {
                        verified: Some(newer),
                        revoked: false,
                        last_attempt: Instant::now(),
                        last_error: Some(error.to_string()),
                    };
                    let outcome = entry.usable(now_epoch_ms).ok_or(error);
                    (entry, outcome)
                }
                _ => {
                    let der = crl.der.clone();
                    let entry = CrlCacheEntry {
                        verified: Some(crl),
                        revoked: false,
                        last_attempt: Instant::now(),
                        last_error: None,
                    };
                    (entry, Ok(der))
                }
            },
            // A revocation is never answered with an older CRL: the retained
            // one is dropped and the entry stays revoked.
            CrlFetch::Revoked(error) => (
                CrlCacheEntry {
                    verified: None,
                    revoked: true,
                    last_attempt: Instant::now(),
                    last_error: Some(error.to_string()),
                },
                Err(error),
            ),
            CrlFetch::Failed(error) => {
                let superseded = match (&current, &snapshot) {
                    (Some(now), Some(before)) => now.last_attempt != before.last_attempt,
                    (Some(_), None) => true,
                    (None, _) => false,
                };
                // A concurrent lookup stored a result while this one failed.
                // Its entry stands; this failure must not overwrite it.
                if superseded {
                    if let Some(crl) = current.as_ref().and_then(|e| e.usable(now_epoch_ms)) {
                        return Ok(crl);
                    }
                }
                let entry = CrlCacheEntry {
                    verified: held,
                    revoked: false,
                    last_attempt: Instant::now(),
                    last_error: Some(error.to_string()),
                };
                let outcome = entry.usable(now_epoch_ms).ok_or(error);
                (entry, outcome)
            }
        };
        cache.insert(product.to_owned(), entry);
        outcome
    }
}

impl CrlCacheEntry {
    /// The held CRL, if it has not reached its `nextUpdate`.
    fn usable(&self, now_epoch_ms: u64) -> Option<Vec<u8>> {
        self.verified
            .as_ref()
            .filter(|crl| now_epoch_ms < crl.next_update_ms)
            .map(|crl| crl.der.clone())
    }
}

/// Send `request` and read at most `limit` bytes of a successful response.
async fn bounded_body(
    request: reqwest::RequestBuilder,
    limit: usize,
    what: &str,
) -> Result<Vec<u8>> {
    let response = request
        .send()
        .await
        .map_err(|e| ProviderError::Http(e.to_string()))?;
    if !response.status().is_success() {
        return Err(ProviderError::Http(format!(
            "AMD KDS returned {}",
            response.status()
        )));
    }
    let too_large = || ProviderError::Http(format!("AMD KDS {what} response exceeds size limit"));
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    use futures_util::StreamExt;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| ProviderError::Http(e.to_string()))?;
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[async_trait]
impl SevSnpVcekResolver for AmdKdsSevSnpVcekResolver {
    async fn resolve_crl(&self, product: &str) -> Result<Vec<u8>> {
        let now_epoch_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ProviderError::Http("system clock is before the Unix epoch".into()))?
            .as_millis() as u64;
        self.resolve_crl_at(product, now_epoch_ms).await
    }

    async fn resolve_vcek(&self, product: &str, hwid: &[u8; 64], tcb: [u8; 4]) -> Result<Vec<u8>> {
        let key = (product.to_owned(), *hwid, tcb);
        if let Some(entry) = self
            .cache
            .lock()
            .map_err(|_| ProviderError::Http("VCEK cache unavailable".into()))?
            .get(&key)
            .cloned()
        {
            match &entry.result {
                Ok(cert) => return Ok(cert.clone()),
                Err(message) if entry.stored_at.elapsed() < VCEK_FAILURE_TTL => {
                    return Err(ProviderError::Http(format!(
                        "AMD KDS VCEK lookup failed recently: {message}"
                    )));
                }
                Err(_) => {}
            }
        }
        let result = self.fetch(product, hwid, tcb).await;
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| ProviderError::Http("VCEK cache unavailable".into()))?;
        if !cache.contains_key(&key) && cache.len() >= VCEK_CACHE_MAX_ENTRIES {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.stored_at)
                .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        match result {
            Ok(cert) => {
                cache.insert(
                    key,
                    VcekCacheEntry {
                        result: Ok(cert.clone()),
                        stored_at: Instant::now(),
                    },
                );
                Ok(cert)
            }
            Err(error) => {
                if let Some(VcekCacheEntry {
                    result: Ok(cert), ..
                }) = cache.get(&key)
                {
                    return Ok(cert.clone());
                }
                cache.insert(
                    key,
                    VcekCacheEntry {
                        result: Err(error.to_string()),
                        stored_at: Instant::now(),
                    },
                );
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENOA_CRL: &[u8] = include_bytes!("../../../fixtures/evidence/sev-snp/genoa-crl.der");
    // Inside and at the end of the fixture CRL's validity window.
    const CRL_VALID_AT_MS: u64 = 1_796_083_200_000;
    const CRL_NEXT_UPDATE_MS: u64 = 1_799_456_400_000;
    const CRL_THIS_UPDATE_MS: u64 = 1_795_492_564_000;

    fn counter() -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::new(std::sync::atomic::AtomicUsize::new(0))
    }

    #[tokio::test]
    async fn serves_a_verified_crl_from_memory_between_refreshes() {
        let count = counter();
        let url = server(GENOA_CRL.to_vec(), Duration::ZERO, count.clone()).await;
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
        for _ in 0..3 {
            assert_eq!(
                resolver
                    .resolve_crl_at("Genoa", CRL_VALID_AT_MS)
                    .await
                    .unwrap(),
                GENOA_CRL
            );
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A cached CRL is not served past its nextUpdate.
        assert!(resolver
            .resolve_crl_at("Genoa", CRL_NEXT_UPDATE_MS)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn rejects_a_crl_that_does_not_verify_and_remembers_the_failure() {
        let mut tampered = GENOA_CRL.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        for body in [tampered, vec![0; MAX_CRL_BYTES + 1], Vec::new()] {
            let count = counter();
            let url = server(body, Duration::ZERO, count.clone()).await;
            let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
            assert!(resolver
                .resolve_crl_at("Genoa", CRL_VALID_AT_MS)
                .await
                .is_err());
            let error = resolver
                .resolve_crl_at("Genoa", CRL_VALID_AT_MS)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("failed recently"), "{error}");
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
        // A CRL that is authentic but not yet or no longer valid is rejected.
        for now_ms in [CRL_NEXT_UPDATE_MS, 1] {
            let url = server(GENOA_CRL.to_vec(), Duration::ZERO, counter()).await;
            let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
            assert!(resolver.resolve_crl_at("Genoa", now_ms).await.is_err());
        }
    }

    #[tokio::test]
    async fn keeps_the_last_verified_crl_when_a_refresh_fails() {
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url("http://127.0.0.1:1").unwrap();
        // A verified CRL that is due for a refresh; KDS is unreachable.
        resolver.crl_cache.lock().unwrap().insert(
            "Genoa".into(),
            CrlCacheEntry {
                verified: Some(VerifiedCrl {
                    der: GENOA_CRL.to_vec(),
                    this_update_ms: CRL_THIS_UPDATE_MS,
                    next_update_ms: CRL_NEXT_UPDATE_MS,
                }),
                revoked: false,
                last_attempt: Instant::now() - CRL_REFRESH_INTERVAL,
                last_error: None,
            },
        );
        assert_eq!(
            resolver
                .resolve_crl_at("Genoa", CRL_VALID_AT_MS)
                .await
                .unwrap(),
            GENOA_CRL
        );
        // Once the retained CRL passes its nextUpdate there is no revocation
        // information left, and the lookup fails.
        resolver
            .crl_cache
            .lock()
            .unwrap()
            .get_mut("Genoa")
            .unwrap()
            .last_attempt = Instant::now() - CRL_REFRESH_INTERVAL;
        assert!(resolver
            .resolve_crl_at("Genoa", CRL_NEXT_UPDATE_MS)
            .await
            .is_err());
    }

    fn verified_entry(next_update_ms: u64, last_attempt: Instant) -> CrlCacheEntry {
        CrlCacheEntry {
            verified: Some(VerifiedCrl {
                der: GENOA_CRL.to_vec(),
                this_update_ms: CRL_THIS_UPDATE_MS,
                next_update_ms,
            }),
            revoked: false,
            last_attempt,
            last_error: None,
        }
    }

    #[tokio::test]
    async fn a_revocation_discards_the_retained_crl() {
        let count = counter();
        let url = server(GENOA_CRL.to_vec(), Duration::ZERO, count.clone()).await;
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
        let retained = verified_entry(CRL_NEXT_UPDATE_MS, Instant::now() - CRL_REFRESH_INTERVAL);
        resolver
            .crl_cache
            .lock()
            .unwrap()
            .insert("Genoa".into(), retained.clone());
        // The refresh returns an authentic CRL that revokes the pinned chain.
        // No AMD-signed list revoking the pinned ASK exists, so the fetch
        // outcome is the one `classify_crl_rejection` gives that verdict.
        let revoked = || {
            classify_crl_rejection(
                confidential_inference_attestation::AttestationError::CertificateRevoked(
                    "AMD KDS CRL revokes a certificate in the pinned Genoa chain".into(),
                ),
            )
        };
        assert!(matches!(revoked(), CrlFetch::Revoked(_)));
        let error = resolver
            .record_crl("Genoa", Some(retained.clone()), revoked(), CRL_VALID_AT_MS)
            .unwrap_err();
        // A verdict, not an outage: callers do not retry it.
        assert!(matches!(error, ProviderError::Adapter(_)), "{error}");
        assert!(error.to_string().contains("revoked"), "{error}");
        {
            let cache = resolver.crl_cache.lock().unwrap();
            assert!(cache["Genoa"].verified.is_none() && cache["Genoa"].revoked);
        }
        // The retained CRL is still inside its own validity period, and is
        // not served again. KDS is not asked again either, now or after the
        // failure TTL: a revocation does not expire.
        for age in [Duration::ZERO, VCEK_FAILURE_TTL, CRL_REFRESH_INTERVAL] {
            resolver
                .crl_cache
                .lock()
                .unwrap()
                .get_mut("Genoa")
                .unwrap()
                .last_attempt = Instant::now() - age;
            let error = resolver
                .resolve_crl_at("Genoa", CRL_VALID_AT_MS)
                .await
                .unwrap_err();
            assert!(matches!(error, ProviderError::Adapter(_)), "{error}");
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
        // A KDS edge still serving the previous, non-revoking list does not
        // undo it, whether that answer arrives later or was in flight.
        let stale = classify_crl(GENOA_CRL.to_vec(), CRL_VALID_AT_MS);
        assert!(matches!(stale, CrlFetch::Verified(_)));
        assert!(resolver
            .record_crl("Genoa", Some(retained), stale, CRL_VALID_AT_MS)
            .is_err());
        assert!(resolver.crl_cache.lock().unwrap()["Genoa"].revoked);
        // A cold client gets the same refusal.
        let cold = AmdKdsSevSnpVcekResolver::with_base_url("http://127.0.0.1:1").unwrap();
        assert!(cold
            .record_crl("Genoa", None, revoked(), CRL_VALID_AT_MS)
            .is_err());
    }

    #[test]
    fn crl_rejections_are_classified_by_error_kind() {
        use confidential_inference_attestation::AttestationError;
        // Only the revocation variant is a revocation, whatever the text.
        assert!(matches!(
            classify_crl_rejection(AttestationError::CertificateRevoked("x".into())),
            CrlFetch::Revoked(ProviderError::Adapter(_))
        ));
        assert!(matches!(
            classify_crl_rejection(AttestationError::InvalidCertificate(
                "certificate revoked".into()
            )),
            CrlFetch::Failed(ProviderError::Http(_))
        ));
        // Through the real verifier: the fixture verifies inside its window
        // and is an ordinary failure outside it or when tampered with.
        let verified = classify_crl(GENOA_CRL.to_vec(), CRL_VALID_AT_MS);
        assert!(matches!(
            verified,
            CrlFetch::Verified(VerifiedCrl {
                this_update_ms: CRL_THIS_UPDATE_MS,
                next_update_ms: CRL_NEXT_UPDATE_MS,
                ..
            })
        ));
        for (body, now_ms) in [
            (GENOA_CRL.to_vec(), CRL_NEXT_UPDATE_MS),
            (GENOA_CRL[..GENOA_CRL.len() - 1].to_vec(), CRL_VALID_AT_MS),
        ] {
            assert!(matches!(classify_crl(body, now_ms), CrlFetch::Failed(_)));
        }
    }

    #[tokio::test]
    async fn an_older_crl_does_not_replace_a_newer_one() {
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url("http://127.0.0.1:1").unwrap();
        let newer = VerifiedCrl {
            der: b"newer".to_vec(),
            this_update_ms: CRL_THIS_UPDATE_MS + 1,
            next_update_ms: CRL_NEXT_UPDATE_MS,
        };
        let held = CrlCacheEntry {
            verified: Some(newer),
            revoked: false,
            last_attempt: Instant::now() - CRL_REFRESH_INTERVAL,
            last_error: None,
        };
        resolver
            .crl_cache
            .lock()
            .unwrap()
            .insert("Genoa".into(), held.clone());
        // KDS answers the refresh with the fixture, issued a moment earlier.
        let older = classify_crl(GENOA_CRL.to_vec(), CRL_VALID_AT_MS);
        assert_eq!(
            resolver
                .record_crl("Genoa", Some(held), older, CRL_VALID_AT_MS)
                .unwrap(),
            b"newer"
        );
        let entry = resolver.crl_cache.lock().unwrap()["Genoa"].clone();
        assert_eq!(entry.verified.unwrap().der, b"newer");
        assert!(entry.last_error.unwrap().contains("older than one"));
        // A list issued at the same time or later does replace it.
        let same = VerifiedCrl {
            der: b"same".to_vec(),
            this_update_ms: CRL_THIS_UPDATE_MS + 1,
            next_update_ms: CRL_NEXT_UPDATE_MS,
        };
        assert_eq!(
            resolver
                .record_crl("Genoa", None, CrlFetch::Verified(same), CRL_VALID_AT_MS)
                .unwrap(),
            b"same"
        );
    }

    #[tokio::test]
    async fn a_failed_lookup_does_not_overwrite_a_concurrent_success() {
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url("http://127.0.0.1:1").unwrap();
        let failed = || CrlFetch::Failed(ProviderError::Http("KDS returned 429".into()));
        // Two cold lookups: the other one stored a CRL while this one failed.
        resolver.crl_cache.lock().unwrap().insert(
            "Genoa".into(),
            verified_entry(CRL_NEXT_UPDATE_MS, Instant::now()),
        );
        assert_eq!(
            resolver
                .record_crl("Genoa", None, failed(), CRL_VALID_AT_MS)
                .unwrap(),
            GENOA_CRL
        );
        let entry = resolver.crl_cache.lock().unwrap()["Genoa"].clone();
        assert!(entry.verified.is_some() && entry.last_error.is_none());
        // The same holds for a refresh that raced with a successful one.
        let stale = verified_entry(1, Instant::now() - CRL_REFRESH_INTERVAL);
        assert!(resolver
            .record_crl("Genoa", Some(stale), failed(), CRL_VALID_AT_MS)
            .is_ok());
        assert!(resolver.crl_cache.lock().unwrap()["Genoa"]
            .last_error
            .is_none());
        // With nothing stored meanwhile the failure is remembered.
        let cold = AmdKdsSevSnpVcekResolver::with_base_url("http://127.0.0.1:1").unwrap();
        assert!(cold
            .record_crl("Genoa", None, failed(), CRL_VALID_AT_MS)
            .is_err());
        assert!(cold.crl_cache.lock().unwrap()["Genoa"].last_error.is_some());
    }

    #[tokio::test]
    async fn an_expired_crl_is_refreshed_before_the_hourly_interval() {
        let count = counter();
        let url = server(GENOA_CRL.to_vec(), Duration::ZERO, count.clone()).await;
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
        // Fetched a moment ago, and its nextUpdate has just passed.
        resolver.crl_cache.lock().unwrap().insert(
            "Genoa".into(),
            CrlCacheEntry {
                verified: Some(VerifiedCrl {
                    der: b"superseded".to_vec(),
                    this_update_ms: 1,
                    next_update_ms: CRL_VALID_AT_MS,
                }),
                revoked: false,
                last_attempt: Instant::now(),
                last_error: None,
            },
        );
        assert_eq!(
            resolver
                .resolve_crl_at("Genoa", CRL_VALID_AT_MS)
                .await
                .unwrap(),
            GENOA_CRL
        );
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn refuses_products_without_a_pinned_root() {
        let count = counter();
        let url = server(GENOA_CRL.to_vec(), Duration::ZERO, count.clone()).await;
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
        for product in ["Milan", "Turin", "../Genoa"] {
            assert!(resolver
                .resolve_crl_at(product, CRL_VALID_AT_MS)
                .await
                .is_err());
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn server(
        body: Vec<u8>,
        delay: Duration,
        count: Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = body.clone();
                let count = count.clone();
                tokio::spawn(async move {
                    let mut request = [0; 2048];
                    let _ = stream.read(&mut request).await;
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                });
            }
        });
        format!("http://{address}")
    }

    fn args() -> (&'static str, [u8; 64], [u8; 4]) {
        ("Genoa", [7; 64], [1, 2, 3, 4])
    }

    #[test]
    fn encodes_chip_id_as_lowercase_hex() {
        assert_eq!(encode_hex(&[0xab, 0x01]), "ab01");
    }

    #[tokio::test]
    async fn rejects_oversized_vcek() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let url = server(vec![0; MAX_VCEK_BYTES + 1], Duration::ZERO, count).await;
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
        let (product, hwid, tcb) = args();
        assert!(resolver.resolve_vcek(product, &hwid, tcb).await.is_err());
    }

    #[tokio::test]
    async fn times_out_kds_request() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let url = server(vec![1], Duration::from_millis(100), count).await;
        let resolver =
            AmdKdsSevSnpVcekResolver::with_timeout(url, Duration::from_millis(10)).unwrap();
        let (product, hwid, tcb) = args();
        assert!(resolver.resolve_vcek(product, &hwid, tcb).await.is_err());
    }

    #[tokio::test]
    async fn caches_vcek_by_hwid_and_tcb() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let url = server(vec![1, 2, 3], Duration::ZERO, count.clone()).await;
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
        let (product, hwid, tcb) = args();
        assert_eq!(
            resolver.resolve_vcek(product, &hwid, tcb).await.unwrap(),
            [1, 2, 3]
        );
        assert_eq!(
            resolver.resolve_vcek(product, &hwid, tcb).await.unwrap(),
            [1, 2, 3]
        );
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn caches_failed_lookups_briefly() {
        // The server replies with an oversized body, so every fetch fails;
        // the failure is remembered for VCEK_FAILURE_TTL instead of hitting
        // KDS again on every verification.
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let url = server(vec![0; MAX_VCEK_BYTES + 1], Duration::ZERO, count.clone()).await;
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(url).unwrap();
        let (product, hwid, tcb) = args();
        assert!(resolver.resolve_vcek(product, &hwid, tcb).await.is_err());
        assert!(resolver.resolve_vcek(product, &hwid, tcb).await.is_err());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_failure_preserves_successful_vcek() {
        async fn receive_headers(stream: &mut tokio::net::TcpStream) {
            use tokio::io::AsyncBufReadExt;
            let mut reader = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let resolver = AmdKdsSevSnpVcekResolver::with_base_url(format!(
            "http://{}",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let (first_seen, first_ready) = tokio::sync::oneshot::channel();
        let (release_failure, failure_ready) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut success, _) = listener.accept().await.unwrap();
            receive_headers(&mut success).await;
            first_seen.send(()).unwrap();
            let (mut failure, _) = listener.accept().await.unwrap();
            receive_headers(&mut failure).await;
            success
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n\x01\x02\x03")
                .await
                .unwrap();
            drop(success);
            failure_ready.await.unwrap();
            failure
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let first_resolver = resolver.clone();
        let first = tokio::spawn(async move {
            let (product, hwid, tcb) = args();
            first_resolver.resolve_vcek(product, &hwid, tcb).await
        });
        first_ready.await.unwrap();
        let second_resolver = resolver.clone();
        let second = tokio::spawn(async move {
            let (product, hwid, tcb) = args();
            second_resolver.resolve_vcek(product, &hwid, tcb).await
        });
        assert_eq!(first.await.unwrap().unwrap(), [1, 2, 3]);
        release_failure.send(()).unwrap();
        assert_eq!(second.await.unwrap().unwrap(), [1, 2, 3]);
        server.await.unwrap();
        let (product, hwid, tcb) = args();
        assert_eq!(
            resolver.resolve_vcek(product, &hwid, tcb).await.unwrap(),
            [1, 2, 3]
        );
    }
}
