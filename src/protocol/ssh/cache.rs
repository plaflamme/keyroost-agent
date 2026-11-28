use std::sync::{Arc, Mutex, PoisonError};

use ssh_agent_lib::{proto::PublicCredential, ssh_key::Signature};

#[derive(Debug)]
pub(crate) enum SignOutcome {
    /// Successfully produced an SSH signature.
    Signed(Signature),
    /// Matching key was found, but the user cancelled the PIN prompt.
    UserCancelled,
    /// No matching key was found on this backend.
    NotFound,
}

pub(crate) struct IdentityCache<M> {
    entries: Arc<Mutex<Vec<(PublicCredential, M)>>>,
}

impl<M> Clone for IdentityCache<M> {
    fn clone(&self) -> Self {
        Self {
            entries: Arc::clone(&self.entries),
        }
    }
}

impl<M> Default for IdentityCache<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M> IdentityCache<M> {
    pub(crate) fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn get(&self, credential: &PublicCredential) -> Option<M>
    where
        M: Copy,
    {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .find(|(cred, _)| cred == credential)
            .map(|(_, cached)| *cached)
    }

    pub(crate) fn replace(&self, items: impl IntoIterator<Item = (PublicCredential, M)>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.clear();
        entries.extend(items);
    }

    pub(crate) fn clear(&self) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::IdentityCache;
    use ssh_agent_lib::{
        proto::PublicCredential,
        ssh_key::public::{Ed25519PublicKey, KeyData},
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestMeta(u32);

    fn cred(byte: u8) -> PublicCredential {
        PublicCredential::Key(KeyData::Ed25519(Ed25519PublicKey([byte; 32])))
    }

    #[test]
    fn empty_cache_returns_none() {
        let cache: IdentityCache<TestMeta> = IdentityCache::new();
        assert_eq!(cache.get(&cred(1)), None);
    }

    #[test]
    fn replace_overwrites_old_entries() {
        let cache = IdentityCache::new();
        let k1 = cred(1);
        let k2 = cred(2);

        cache.replace([(k1.clone(), TestMeta(10))]);
        assert_eq!(cache.get(&k1), Some(TestMeta(10)));

        cache.replace([(k2.clone(), TestMeta(20))]);
        assert_eq!(cache.get(&k1), None);
        assert_eq!(cache.get(&k2), Some(TestMeta(20)));
    }

    #[test]
    fn clear_removes_entries() {
        let cache = IdentityCache::new();
        let k1 = cred(1);
        let k2 = cred(2);

        cache.replace([(k1.clone(), TestMeta(1)), (k2.clone(), TestMeta(2))]);
        assert_eq!(cache.get(&k1), Some(TestMeta(1)));
        assert_eq!(cache.get(&k2), Some(TestMeta(2)));

        cache.clear();
        assert_eq!(cache.get(&k1), None);
        assert_eq!(cache.get(&k2), None);
    }

    #[test]
    fn cloned_cache_shares_state_across_threads() {
        let cache_a = IdentityCache::new();
        let cache_b = cache_a.clone();
        let k1 = cred(9);
        let meta = TestMeta(99);

        let k1_thread = k1.clone();
        std::thread::spawn(move || {
            cache_b.replace([(k1_thread, meta)]);
        })
        .join()
        .unwrap();

        assert_eq!(cache_a.get(&k1), Some(meta));
    }
}
