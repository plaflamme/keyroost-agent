use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use ssh_agent_lib::secrecy::{ExposeSecret, SecretBox};

use crate::pinentry::{
    Applet, PinPromptOptions, PinProvider, PinRequest, PinVerifyResult, Pinentry,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PinCacheKey {
    applet: Applet,
    serial: Option<u128>,
}

struct PinCacheEntry {
    pin: SecretBox<str>,
    created_at: Instant,
    expires_at: Instant,
}

struct PinCacheInner {
    ttl: Duration,
    max_ttl: Option<Duration>,
    entries: HashMap<PinCacheKey, PinCacheEntry>,
}

impl PinCacheInner {
    fn is_expired(&self, entry: &PinCacheEntry, now: Instant) -> bool {
        if now >= entry.expires_at {
            return true;
        }
        if let Some(max_ttl) = self.max_ttl
            && now >= entry.created_at + max_ttl
        {
            return true;
        }
        false
    }
}

#[derive(Clone)]
struct PinCache {
    inner: Arc<Mutex<PinCacheInner>>,
}

impl PinCache {
    fn new(ttl: Duration, max_ttl: Option<Duration>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PinCacheInner {
                ttl,
                max_ttl: max_ttl.filter(|d| !d.is_zero()),
                entries: HashMap::new(),
            })),
        }
    }

    fn get(&self, applet: Applet, serial: Option<u128>) -> Option<SecretBox<str>> {
        self.get_at(applet, serial, Instant::now())
    }

    fn touch(&self, applet: Applet, serial: Option<u128>) {
        self.touch_at(applet, serial, Instant::now());
    }

    fn insert(&self, applet: Applet, serial: Option<u128>, pin: SecretBox<str>) {
        self.insert_at(applet, serial, pin, Instant::now());
    }

    fn evict(&self, applet: Applet, serial: Option<u128>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.entries.remove(&PinCacheKey { applet, serial });
    }

    fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.entries.clear();
    }

    #[cfg(test)]
    fn expires_at(&self, applet: Applet, serial: Option<u128>) -> Option<Instant> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner
            .entries
            .get(&PinCacheKey { applet, serial })
            .map(|entry| entry.expires_at)
    }

    fn get_at(&self, applet: Applet, serial: Option<u128>, now: Instant) -> Option<SecretBox<str>> {
        let key = PinCacheKey { applet, serial };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = inner
            .entries
            .get(&key)
            .is_some_and(|entry| inner.is_expired(entry, now));
        if expired {
            inner.entries.remove(&key);
            return None;
        }
        inner
            .entries
            .get(&key)
            .map(|entry| SecretBox::from(Box::<str>::from(entry.pin.expose_secret())))
    }

    fn touch_at(&self, applet: Applet, serial: Option<u128>, now: Instant) {
        let key = PinCacheKey { applet, serial };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let ttl = inner.ttl;
        let max_ttl = inner.max_ttl;

        if let Some(entry) = inner.entries.get_mut(&key) {
            if let Some(max_ttl) = max_ttl {
                let max_expiry = entry.created_at + max_ttl;
                if now >= max_expiry {
                    inner.entries.remove(&key);
                } else {
                    entry.expires_at = (now + ttl).min(max_expiry);
                }
            } else {
                entry.expires_at = now + ttl;
            }
        }
    }

    fn insert_at(&self, applet: Applet, serial: Option<u128>, pin: SecretBox<str>, now: Instant) {
        let key = PinCacheKey { applet, serial };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let sliding_expiry = now + inner.ttl;
        let expires_at = match inner.max_ttl {
            Some(max_ttl) => sliding_expiry.min(now + max_ttl),
            None => sliding_expiry,
        };
        inner.entries.insert(
            key,
            PinCacheEntry {
                pin,
                created_at: now,
                expires_at,
            },
        );
    }
}

pub(crate) struct MemoryCachedPinProvider<P> {
    pinentry: P,
    cache: PinCache,
}

impl<P> MemoryCachedPinProvider<P> {
    pub(crate) fn new(pinentry: P, ttl: Duration, max_ttl: Option<Duration>) -> Self {
        Self {
            pinentry,
            cache: PinCache::new(ttl, max_ttl),
        }
    }

    #[cfg(test)]
    pub(crate) fn pinentry(&self) -> &P {
        &self.pinentry
    }

    #[cfg(test)]
    pub(crate) fn cached_pin(&self, applet: Applet, serial: Option<u128>) -> Option<SecretBox<str>> {
        self.cache.get(applet, serial)
    }

    #[cfg(test)]
    pub(crate) fn seed_pin(&self, applet: Applet, serial: Option<u128>, pin: SecretBox<str>) {
        self.cache.insert(applet, serial, pin);
    }

    #[cfg(test)]
    pub(crate) fn expires_at(&self, applet: Applet, serial: Option<u128>) -> Option<Instant> {
        self.cache.expires_at(applet, serial)
    }
}

impl<P: Pinentry + Send + Sync> PinProvider for MemoryCachedPinProvider<P> {
    fn verify_pin(
        &self,
        request: PinRequest<'_>,
        verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, crate::Error>,
    ) -> Result<bool, crate::Error> {
        if request.allow_cache
            && let Some(cached_pin) = self.cache.get(request.applet, request.serial)
        {
            match verify(cached_pin.expose_secret().as_bytes()) {
                Ok(PinVerifyResult::Accepted) => {
                    self.cache.touch(request.applet, request.serial);
                    return Ok(true);
                }
                Ok(PinVerifyResult::Rejected(_)) => {
                    tracing::debug!(
                        applet = %request.applet,
                        serial = ?request.serial,
                        "cached PIN rejected by card, evicting and re-prompting"
                    );
                    self.cache.evict(request.applet, request.serial);
                }
                Err(err) => {
                    self.cache.evict(request.applet, request.serial);
                    return Err(err);
                }
            }
        }

        let Some(fresh_pin) = self.pinentry.prompt_pin(
            request.applet,
            request.serial,
            PinPromptOptions {
                allow_external_cache: false,
                error: None,
                description: request.description,
                env: request.env,
            },
        )?
        else {
            return Ok(false);
        };

        match verify(fresh_pin.expose_secret().as_bytes())? {
            PinVerifyResult::Accepted => {
                if request.allow_cache {
                    self.cache.insert(request.applet, request.serial, fresh_pin);
                }
                Ok(true)
            }
            PinVerifyResult::Rejected(err) => Err(err),
        }
    }

    fn clear_cache(&self) {
        self.cache.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(pin: &str) -> SecretBox<str> {
        SecretBox::from(Box::<str>::from(pin))
    }

    fn entry_count(cache: &PinCache) -> usize {
        cache
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    #[test]
    fn miss_on_empty_cache() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let now = Instant::now();
        assert!(cache.get_at(Applet::Piv, Some(1), now).is_none());
        assert!(cache.get_at(Applet::OpenPgp, None, now).is_none());
    }

    #[test]
    fn insert_and_get_hit() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let now = Instant::now();
        cache.insert_at(Applet::Piv, Some(42), secret("123456"), now);

        let hit = cache.get_at(Applet::Piv, Some(42), now);
        assert_eq!(hit.as_ref().map(ExposeSecret::expose_secret), Some("123456"));
    }

    #[test]
    fn get_does_not_refresh_sliding_ttl() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("123456"), t0);

        // Lookup near expiry should succeed but NOT extend TTL.
        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(50))
                .is_some()
        );
        // At t0 + 60s, entry must be expired.
        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(60))
                .is_none()
        );
        assert_eq!(entry_count(&cache), 0);
    }

    #[test]
    fn sliding_ttl_extends_on_touch() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("123456"), t0);

        // Touch at t0 + 40s -> expires_at becomes t0 + 100s.
        cache.touch_at(Applet::Piv, Some(1), t0 + Duration::from_secs(40));

        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(99))
                .is_some()
        );
        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(100))
                .is_none()
        );
        assert_eq!(entry_count(&cache), 0);
    }

    #[test]
    fn expires_after_sliding_ttl_and_lazily_evicts() {
        let cache = PinCache::new(Duration::from_secs(30), None);
        let t0 = Instant::now();
        cache.insert_at(Applet::OpenPgp, Some(7), secret("abcdef"), t0);
        assert_eq!(entry_count(&cache), 1);

        assert!(
            cache
                .get_at(Applet::OpenPgp, Some(7), t0 + Duration::from_secs(29))
                .is_some()
        );
        assert!(
            cache
                .get_at(Applet::OpenPgp, Some(7), t0 + Duration::from_secs(30))
                .is_none()
        );
        assert_eq!(entry_count(&cache), 0);
    }

    #[test]
    fn max_ttl_caps_touch_and_expires_at_created_plus_max_ttl() {
        let cache = PinCache::new(Duration::from_secs(60), Some(Duration::from_secs(100)));
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("123456"), t0);

        // Touch at t0 + 50s would slide to t0 + 110s, but must be capped at t0 + 100s.
        cache.touch_at(Applet::Piv, Some(1), t0 + Duration::from_secs(50));

        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(99))
                .is_some()
        );
        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(100))
                .is_none()
        );
        assert_eq!(entry_count(&cache), 0);
    }

    #[test]
    fn max_ttl_smaller_than_ttl_caps_initial_expiry() {
        let cache = PinCache::new(Duration::from_secs(60), Some(Duration::from_secs(20)));
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("123456"), t0);

        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(19))
                .is_some()
        );
        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(20))
                .is_none()
        );
    }

    #[test]
    fn touch_past_max_ttl_evicts_entry() {
        let cache = PinCache::new(Duration::from_secs(60), Some(Duration::from_secs(100)));
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("123456"), t0);

        cache.touch_at(Applet::Piv, Some(1), t0 + Duration::from_secs(100));
        assert_eq!(entry_count(&cache), 0);
        assert!(
            cache
                .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(100))
                .is_none()
        );
    }

    #[test]
    fn unbounded_sliding_when_max_ttl_is_none_or_zero() {
        for max_ttl in [None, Some(Duration::ZERO)] {
            let cache = PinCache::new(Duration::from_secs(60), max_ttl);
            let t0 = Instant::now();
            cache.insert_at(Applet::Piv, Some(1), secret("123456"), t0);

            for step in 1..=10 {
                let t = t0 + Duration::from_secs(50 * step);
                assert!(cache.get_at(Applet::Piv, Some(1), t).is_some());
                cache.touch_at(Applet::Piv, Some(1), t);
            }

            // Still valid 50s after the 10th touch (t0 + 550s).
            assert!(
                cache
                    .get_at(Applet::Piv, Some(1), t0 + Duration::from_secs(550))
                    .is_some()
            );
        }
    }

    #[test]
    fn evict_removes_only_targeted_entry() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("piv1"), t0);
        cache.insert_at(Applet::Piv, Some(2), secret("piv2"), t0);
        cache.insert_at(Applet::OpenPgp, Some(1), secret("pgp1"), t0);

        cache.evict(Applet::Piv, Some(1));

        assert!(cache.get_at(Applet::Piv, Some(1), t0).is_none());
        assert_eq!(
            cache
                .get_at(Applet::Piv, Some(2), t0)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("piv2")
        );
        assert_eq!(
            cache
                .get_at(Applet::OpenPgp, Some(1), t0)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("pgp1")
        );
    }

    #[test]
    fn clear_removes_all_entries() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("piv1"), t0);
        cache.insert_at(Applet::OpenPgp, None, secret("pgp"), t0);

        cache.clear();

        assert_eq!(entry_count(&cache), 0);
        assert!(cache.get_at(Applet::Piv, Some(1), t0).is_none());
        assert!(cache.get_at(Applet::OpenPgp, None, t0).is_none());
    }

    #[test]
    fn isolation_between_applets_and_serials() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let t0 = Instant::now();

        cache.insert_at(Applet::Piv, None, secret("piv-none"), t0);
        cache.insert_at(Applet::Piv, Some(100), secret("piv-100"), t0);
        cache.insert_at(Applet::OpenPgp, None, secret("pgp-none"), t0);
        cache.insert_at(Applet::OpenPgp, Some(100), secret("pgp-100"), t0);

        assert_eq!(
            cache
                .get_at(Applet::Piv, None, t0)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("piv-none")
        );
        assert_eq!(
            cache
                .get_at(Applet::Piv, Some(100), t0)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("piv-100")
        );
        assert_eq!(
            cache
                .get_at(Applet::OpenPgp, None, t0)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("pgp-none")
        );
        assert_eq!(
            cache
                .get_at(Applet::OpenPgp, Some(100), t0)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("pgp-100")
        );
        assert!(cache.get_at(Applet::Piv, Some(200), t0).is_none());
    }

    #[test]
    fn cloned_cache_shares_state() {
        let cache_a = PinCache::new(Duration::from_secs(60), None);
        let cache_b = cache_a.clone();
        let t0 = Instant::now();

        cache_a.insert_at(Applet::Piv, Some(1), secret("shared"), t0);
        assert_eq!(
            cache_b
                .get_at(Applet::Piv, Some(1), t0)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("shared")
        );

        cache_b.evict(Applet::Piv, Some(1));
        assert!(cache_a.get_at(Applet::Piv, Some(1), t0).is_none());
    }

    struct StubPinentry {
        responses: Mutex<std::collections::VecDeque<Option<&'static str>>>,
        prompts: Mutex<usize>,
    }

    impl StubPinentry {
        fn new(responses: impl IntoIterator<Item = Option<&'static str>>) -> Self {
            Self {
                responses: Mutex::new(responses.into_iter().collect()),
                prompts: Mutex::new(0),
            }
        }

        fn prompts(&self) -> usize {
            *self.prompts.lock().unwrap()
        }
    }

    impl Pinentry for StubPinentry {
        fn prompt_pin(
            &self,
            _applet: Applet,
            _serial: Option<u128>,
            options: PinPromptOptions<'_>,
        ) -> Result<Option<SecretBox<str>>, crate::Error> {
            assert!(!options.allow_external_cache);
            *self.prompts.lock().unwrap() += 1;
            let pin = self.responses.lock().unwrap().pop_front().flatten();
            Ok(pin.map(secret))
        }
    }

    #[test]
    fn memory_cached_pin_provider_caches_hits_evicts_and_clears() {
        let provider = MemoryCachedPinProvider::new(
            StubPinentry::new([Some("123456"), Some("654321"), Some("999999")]),
            Duration::from_secs(60),
            None,
        );
        let req = PinRequest {
            applet: Applet::Piv,
            serial: Some(1),
            allow_cache: true,
            description: None,
            env: None,
        };

        // Miss -> prompt -> cache
        assert!(
            provider
                .verify_pin(req, &mut |pin| {
                    assert_eq!(pin, b"123456");
                    Ok(PinVerifyResult::Accepted)
                })
                .unwrap()
        );
        assert_eq!(provider.pinentry().prompts(), 1);

        // Hit -> no prompt
        assert!(
            provider
                .verify_pin(req, &mut |pin| {
                    assert_eq!(pin, b"123456");
                    Ok(PinVerifyResult::Accepted)
                })
                .unwrap()
        );
        assert_eq!(provider.pinentry().prompts(), 1);

        // Rejected cached PIN -> evict -> prompt -> cache new PIN
        let mut attempts = Vec::new();
        assert!(
            provider
                .verify_pin(req, &mut |pin| {
                    attempts.push(pin.to_vec());
                    if pin == b"654321" {
                        Ok(PinVerifyResult::Accepted)
                    } else {
                        Ok(PinVerifyResult::Rejected(crate::Error::Other("stale".into())))
                    }
                })
                .unwrap()
        );
        assert_eq!(attempts, vec![b"123456".to_vec(), b"654321".to_vec()]);
        assert_eq!(provider.pinentry().prompts(), 2);

        // clear_cache evicts all cached PINs
        provider.clear_cache();
        assert!(provider.cached_pin(Applet::Piv, Some(1)).is_none());

        // Next call prompts again
        assert!(
            provider
                .verify_pin(req, &mut |pin| {
                    assert_eq!(pin, b"999999");
                    Ok(PinVerifyResult::Accepted)
                })
                .unwrap()
        );
        assert_eq!(provider.pinentry().prompts(), 3);
    }

    #[test]
    fn memory_cached_pin_provider_respects_allow_cache_false_and_evicts_on_error() {
        let provider = MemoryCachedPinProvider::new(
            StubPinentry::new([Some("fresh")]),
            Duration::from_secs(60),
            None,
        );
        provider.seed_pin(Applet::OpenPgp, Some(5), secret("cached"));

        // allow_cache=false bypasses cached PIN and does not overwrite it
        assert!(
            provider
                .verify_pin(
                    PinRequest {
                        applet: Applet::OpenPgp,
                        serial: Some(5),
                        allow_cache: false,
                        description: None,
                        env: None,
                    },
                    &mut |pin| {
                        assert_eq!(pin, b"fresh");
                        Ok(PinVerifyResult::Accepted)
                    },
                )
                .unwrap()
        );
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(
            provider
                .cached_pin(Applet::OpenPgp, Some(5))
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("cached")
        );

        // Fatal error on cached PIN evicts without prompting
        let err = provider
            .verify_pin(
                PinRequest {
                    applet: Applet::OpenPgp,
                    serial: Some(5),
                    allow_cache: true,
                    description: None,
                    env: None,
                },
                &mut |_| Err(crate::Error::Other("blocked".into())),
            )
            .unwrap_err();
        assert!(err.to_string().contains("blocked"));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert!(provider.cached_pin(Applet::OpenPgp, Some(5)).is_none());
    }
}
