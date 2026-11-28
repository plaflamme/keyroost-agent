use std::sync::{Arc, Mutex, PoisonError};

pub(super) struct Cache<K, V> {
    entries: Arc<Mutex<Vec<(K, V)>>>,
}

impl<K, V> Clone for Cache<K, V> {
    fn clone(&self) -> Self {
        Self {
            entries: Arc::clone(&self.entries),
        }
    }
}

impl<K, V> Default for Cache<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> Cache<K, V> {
    pub(super) fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(super) fn get(&self, key: &K) -> Option<V>
    where
        K: PartialEq,
        V: Clone,
    {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, value)| value.clone())
    }

    pub(super) fn replace(&self, items: impl IntoIterator<Item = (K, V)>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.clear();
        entries.extend(items);
    }

    pub(super) fn clear(&self) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.clear();
    }

    #[cfg(test)]
    fn all(&self) -> Vec<(K, V)>
    where
        K: Clone,
        V: Clone,
    {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.clone()
    }

    #[cfg(test)]
    fn evict(&self, key: &K)
    where
        K: PartialEq,
    {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|(k, _)| k != key);
    }
}

#[cfg(test)]
mod tests {
    use super::Cache;

    #[test]
    fn empty_cache_returns_none_and_empty_all() {
        let cache: Cache<u32, String> = Cache::new();
        assert_eq!(cache.get(&1), None);
        assert_eq!(cache.all(), Vec::new());
    }

    #[test]
    fn replace_all_evict_and_clear_behave_as_expected() {
        let cache = Cache::new();

        cache.replace([(1, "one".to_owned()), (2, "two".to_owned())]);
        assert_eq!(cache.get(&1), Some("one".to_owned()));
        assert_eq!(cache.get(&2), Some("two".to_owned()));
        assert_eq!(
            cache.all(),
            vec![(1, "one".to_owned()), (2, "two".to_owned())]
        );

        cache.evict(&1);
        assert_eq!(cache.get(&1), None);
        assert_eq!(cache.all(), vec![(2, "two".to_owned())]);

        cache.replace([(3, "three".to_owned())]);
        assert_eq!(cache.get(&2), None);
        assert_eq!(cache.get(&3), Some("three".to_owned()));

        cache.clear();
        assert_eq!(cache.all(), Vec::new());
        assert_eq!(cache.get(&3), None);
    }

    #[test]
    fn cloned_cache_shares_state_across_threads() {
        let cache_a = Cache::new();
        let cache_b = cache_a.clone();

        std::thread::spawn(move || {
            cache_b.replace([(42, "shared".to_owned())]);
        })
        .join()
        .unwrap();

        assert_eq!(cache_a.get(&42), Some("shared".to_owned()));
    }
}
