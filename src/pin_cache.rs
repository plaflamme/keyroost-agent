use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use ssh_agent_lib::secrecy::{ExposeSecret, SecretBox};
use tokio::sync::Notify;

use crate::{
    idle::AbortOnDrop,
    pinentry::{Applet, PinPromptOptions, PinProvider, PinRequest, PinVerifyResult, Pinentry},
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

impl PinCacheEntry {
    fn effective_expiry(&self, max_ttl: Option<Duration>) -> Instant {
        match max_ttl {
            Some(max_ttl) => self.expires_at.min(self.created_at + max_ttl),
            None => self.expires_at,
        }
    }
}

struct PinCacheInner {
    ttl: Duration,
    max_ttl: Option<Duration>,
    entries: HashMap<PinCacheKey, PinCacheEntry>,
}

impl PinCacheInner {
    fn is_expired(&self, entry: &PinCacheEntry, now: Instant) -> bool {
        now >= entry.effective_expiry(self.max_ttl)
    }
}

#[derive(Clone)]
struct PinCache {
    inner: Arc<Mutex<PinCacheInner>>,
    notify: Arc<Notify>,
}

impl PinCache {
    fn new(ttl: Duration, max_ttl: Option<Duration>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PinCacheInner {
                ttl,
                max_ttl: max_ttl.filter(|d| !d.is_zero()),
                entries: HashMap::new(),
            })),
            notify: Arc::new(Notify::new()),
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
        let removed = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner
                .entries
                .remove(&PinCacheKey { applet, serial })
                .is_some()
        };
        if removed {
            self.notify.notify_one();
        }
    }

    fn clear(&self) {
        let had_entries = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let had_entries = !inner.entries.is_empty();
            inner.entries.clear();
            had_entries
        };
        if had_entries {
            self.notify.notify_one();
        }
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
        let (result, evicted) = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let expired = inner
                .entries
                .get(&key)
                .is_some_and(|entry| inner.is_expired(entry, now));
            if expired {
                inner.entries.remove(&key);
                (None, true)
            } else {
                let pin = inner
                    .entries
                    .get(&key)
                    .map(|entry| SecretBox::from(Box::<str>::from(entry.pin.expose_secret())));
                (pin, false)
            }
        };
        if evicted {
            self.notify.notify_one();
        }
        result
    }

    fn touch_at(&self, applet: Applet, serial: Option<u128>, now: Instant) {
        let key = PinCacheKey { applet, serial };
        let changed = {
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
                true
            } else {
                false
            }
        };
        if changed {
            self.notify.notify_one();
        }
    }

    fn insert_at(&self, applet: Applet, serial: Option<u128>, pin: SecretBox<str>, now: Instant) {
        let key = PinCacheKey { applet, serial };
        {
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
        self.notify.notify_one();
    }

    fn evict_expired(&self) -> Option<Instant> {
        self.evict_expired_at(Instant::now())
    }

    fn evict_expired_at(&self, now: Instant) -> Option<Instant> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let max_ttl = inner.max_ttl;
        let before = inner.entries.len();
        inner
            .entries
            .retain(|_, entry| now < entry.effective_expiry(max_ttl));
        let evicted = before - inner.entries.len();
        if evicted > 0 {
            tracing::debug!(
                evicted,
                remaining = inner.entries.len(),
                "evicted expired cached PIN(s)"
            );
        }
        inner
            .entries
            .values()
            .map(|entry| entry.effective_expiry(max_ttl))
            .min()
    }

    async fn run_expiry_loop(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            match self.evict_expired() {
                None => {
                    notified.await;
                }
                Some(next_expiry) => {
                    let delay = next_expiry.saturating_duration_since(Instant::now());
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = &mut notified => {}
                    }
                }
            }
        }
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

    pub(crate) fn spawn_expiry_sweeper(&self) -> AbortOnDrop {
        let cache = self.cache.clone();
        AbortOnDrop(tokio::spawn(async move {
            cache.run_expiry_loop().await;
        }))
    }

    #[cfg(test)]
    pub(crate) fn pinentry(&self) -> &P {
        &self.pinentry
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.cache
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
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

    fn has_raw_entry(cache: &PinCache, applet: Applet, serial: Option<u128>) -> bool {
        cache
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .contains_key(&PinCacheKey { applet, serial })
    }

    async fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if condition() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn evict_expired_at_returns_none_when_empty() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        assert_eq!(cache.evict_expired_at(Instant::now()), None);
    }

    #[test]
    fn evict_expired_at_removes_expired_entries_and_returns_earliest_remaining() {
        let cache = PinCache::new(Duration::from_secs(60), None);
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("piv1"), t0);
        cache.insert_at(
            Applet::Piv,
            Some(2),
            secret("piv2"),
            t0 + Duration::from_secs(10),
        );
        cache.insert_at(
            Applet::OpenPgp,
            Some(3),
            secret("pgp3"),
            t0 + Duration::from_secs(25),
        );

        // Before any entry expires, all remain and earliest expiry is t0 + 60s.
        assert_eq!(
            cache.evict_expired_at(t0 + Duration::from_secs(30)),
            Some(t0 + Duration::from_secs(60))
        );
        assert_eq!(entry_count(&cache), 3);

        // At t0 + 60s, entry 1 expires; earliest remaining is entry 2 at t0 + 70s.
        assert_eq!(
            cache.evict_expired_at(t0 + Duration::from_secs(60)),
            Some(t0 + Duration::from_secs(70))
        );
        assert_eq!(entry_count(&cache), 2);
        assert!(!has_raw_entry(&cache, Applet::Piv, Some(1)));
        assert!(has_raw_entry(&cache, Applet::Piv, Some(2)));
        assert!(has_raw_entry(&cache, Applet::OpenPgp, Some(3)));

        // At t0 + 85s, all remaining entries are expired.
        assert_eq!(cache.evict_expired_at(t0 + Duration::from_secs(85)), None);
        assert_eq!(entry_count(&cache), 0);
    }

    #[test]
    fn evict_expired_at_enforces_max_ttl_cap() {
        let cache = PinCache::new(Duration::from_secs(60), Some(Duration::from_secs(100)));
        let t0 = Instant::now();
        cache.insert_at(Applet::Piv, Some(1), secret("123456"), t0);
        cache.touch_at(Applet::Piv, Some(1), t0 + Duration::from_secs(50));

        assert_eq!(
            cache.evict_expired_at(t0 + Duration::from_secs(99)),
            Some(t0 + Duration::from_secs(100))
        );
        assert_eq!(entry_count(&cache), 1);

        assert_eq!(cache.evict_expired_at(t0 + Duration::from_secs(100)), None);
        assert_eq!(entry_count(&cache), 0);
    }

    #[tokio::test]
    async fn proactive_eviction_on_ttl_expiry_and_rearm_from_empty() {
        let provider =
            MemoryCachedPinProvider::new(StubPinentry::new([]), Duration::from_millis(50), None);
        let _sweeper = provider.spawn_expiry_sweeper();

        // Let the sweeper park on the empty cache first.
        tokio::task::yield_now().await;

        provider.seed_pin(Applet::Piv, Some(1), secret("123456"));
        assert_eq!(provider.entry_count(), 1);

        // No get()/verify_pin()/clear_cache() call — sweeper must evict proactively.
        assert!(
            wait_until(Duration::from_secs(1), || provider.entry_count() == 0).await,
            "expected PIN to be proactively evicted on TTL expiry"
        );

        // Seeding again after cache became empty must wake the sweeper and evict again.
        provider.seed_pin(Applet::OpenPgp, Some(2), secret("654321"));
        assert_eq!(provider.entry_count(), 1);
        assert!(
            wait_until(Duration::from_secs(1), || provider.entry_count() == 0).await,
            "expected subsequent PIN to be proactively evicted after sweeper parked"
        );
    }

    #[tokio::test]
    async fn proactive_eviction_reschedules_on_touch_without_premature_eviction() {
        let provider =
            MemoryCachedPinProvider::new(StubPinentry::new([]), Duration::from_millis(90), None);
        let _sweeper = provider.spawn_expiry_sweeper();

        provider.seed_pin(Applet::Piv, Some(1), secret("123456"));
        assert_eq!(provider.entry_count(), 1);

        // Touch at ~45ms to extend deadline to ~135ms.
        tokio::time::sleep(Duration::from_millis(45)).await;
        assert_eq!(provider.entry_count(), 1);
        provider.cache.touch(Applet::Piv, Some(1));

        // Past the original 90ms TTL (~105ms total): entry must still be present.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            provider.entry_count(),
            1,
            "entry was prematurely evicted despite touch()"
        );

        // Without further touches, sweeper must evict after the extended deadline.
        assert!(
            wait_until(Duration::from_secs(1), || provider.entry_count() == 0).await,
            "expected touched PIN to be proactively evicted after extended TTL"
        );
    }

    #[tokio::test]
    async fn proactive_eviction_enforces_max_ttl_cap() {
        let provider = MemoryCachedPinProvider::new(
            StubPinentry::new([]),
            Duration::from_millis(120),
            Some(Duration::from_millis(150)),
        );
        let _sweeper = provider.spawn_expiry_sweeper();

        // Entry 1 created at t0: expires at min(t0 + 120ms, t0 + 150ms) = t0 + 120ms.
        provider.seed_pin(Applet::Piv, Some(1), secret("first"));

        // At t0 + 70ms: touch entry 1 (sliding would be t0 + 190ms, capped at t0 + 150ms)
        // and insert entry 2 (expires at t0 + 190ms).
        tokio::time::sleep(Duration::from_millis(70)).await;
        provider.cache.touch(Applet::Piv, Some(1));
        provider.seed_pin(Applet::Piv, Some(2), secret("second"));
        assert_eq!(provider.entry_count(), 2);

        // Entry 1 must be proactively evicted at max_ttl while entry 2 is still alive.
        assert!(
            wait_until(Duration::from_secs(1), || {
                !has_raw_entry(&provider.cache, Applet::Piv, Some(1))
            })
            .await,
            "expected entry 1 to be proactively evicted at max_ttl"
        );
        assert!(
            has_raw_entry(&provider.cache, Applet::Piv, Some(2)),
            "expected entry 2 (inserted when entry 1 was touched) to remain until its own expiry"
        );

        // Entry 2 is then proactively evicted on its own TTL.
        assert!(
            wait_until(Duration::from_secs(1), || provider.entry_count() == 0).await,
            "expected entry 2 to be proactively evicted on TTL expiry"
        );
    }

    #[tokio::test]
    async fn sweeper_cancels_cleanly_on_drop() {
        let provider =
            MemoryCachedPinProvider::new(StubPinentry::new([]), Duration::from_millis(40), None);
        assert_eq!(Arc::strong_count(&provider.cache.inner), 1);

        let sweeper = provider.spawn_expiry_sweeper();
        assert_eq!(Arc::strong_count(&provider.cache.inner), 2);

        drop(sweeper);
        assert!(
            wait_until(Duration::from_secs(1), || {
                Arc::strong_count(&provider.cache.inner) == 1
            })
            .await,
            "expected aborted sweeper task to drop its PinCache handle"
        );

        // Verify no sweeper is running anymore: an expired entry stays in the raw map.
        provider.seed_pin(Applet::Piv, Some(1), secret("123456"));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(provider.entry_count(), 1);
    }
}
