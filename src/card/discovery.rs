use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use keyroost_transport::{Session, TransportError};

/// Error returned when an operation targets a specific card serial that conflicts
/// with a configured [`CardFilter::serial`] pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SerialMismatch;

/// Filter criteria used to select matching PC/SC readers and smart cards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CardFilter {
    /// Optional case-insensitive PC/SC reader name substring filter.
    pub(crate) reader_filter: Option<String>,
    /// Optional smart-card serial number to pin operations to.
    pub(crate) serial: Option<u128>,
}

impl CardFilter {
    pub(crate) fn new(reader_filter: Option<String>, serial: Option<u128>) -> Self {
        Self {
            reader_filter,
            serial,
        }
    }

    pub(super) fn matches_reader(&self, reader_name: &str) -> bool {
        matches_reader_filter(reader_name, self.reader_filter.as_deref())
    }

    pub(super) fn matches_serial(&self, serial: u128) -> bool {
        self.serial.is_none_or(|pinned| serial == pinned)
    }

    /// Combine this filter's optional pinned serial with a per-operation `expected` serial.
    ///
    /// Returns `Err(SerialMismatch)` if both are set to different values.
    pub(super) fn resolve_expected_serial(
        &self,
        expected: Option<u128>,
    ) -> Result<Option<u128>, SerialMismatch> {
        match (self.serial, expected) {
            (Some(pinned), Some(exp)) if pinned != exp => Err(SerialMismatch),
            (Some(pinned), _) | (None, Some(pinned)) => Ok(Some(pinned)),
            (None, None) => Ok(None),
        }
    }
}

/// Returns `true` when `reader_name` matches the optional case-insensitive substring `filter`.
pub(super) fn matches_reader_filter(reader_name: &str, filter: Option<&str>) -> bool {
    match filter {
        Some(substr) => reader_name.to_lowercase().contains(&substr.to_lowercase()),
        None => true,
    }
}

/// Enumerates connected PC/SC reader names without connecting to any card or issuing `SELECT`.
pub(super) trait ReaderDiscovery: Send + Sync {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error>;

    fn matching_readers(&self, filter: Option<&str>) -> Result<Vec<String>, crate::Error> {
        Ok(self
            .list_readers()?
            .into_iter()
            .filter(|name| matches_reader_filter(name, filter))
            .collect())
    }
}

/// Production [`ReaderDiscovery`] backed by PC/SC `SCardListReaders`.
///
/// Unlike `keyroost_transport::probe_readers()`, this never connects to a card or sends
/// cross-applet `SELECT` APDUs, so active authenticated persistent sessions on any reader
/// remain undisturbed.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SystemReaderDiscovery;

impl ReaderDiscovery for SystemReaderDiscovery {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        match Session::list_readers() {
            Ok(readers) => Ok(readers),
            Err(TransportError::PcscUnavailable(err))
                if format!("{err:?}") == "NoReadersAvailable" =>
            {
                Ok(Vec::new())
            }
            Err(err) => Err(err.into()),
        }
    }
}

/// Thread-safe in-memory mapping from card serial number to its last known PC/SC reader name.
///
/// PIV and `OpenPGP` backends each maintain their own instance because `keyroost-transport`
/// reports `OpenPGP` AID serials as raw BCD hex while PIV reports decimal serials.
#[derive(Clone, Default)]
pub(super) struct SerialReaderMap {
    inner: Arc<Mutex<HashMap<u128, String>>>,
}

impl SerialReaderMap {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn get(&self, serial: u128) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&serial)
            .cloned()
    }

    pub(super) fn record(&self, serial: u128, reader: &str) {
        let mut map = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Remove any other serial previously mapped to `reader` (e.g. after a card swap)
        // so the map stays a 1-to-1 bijection.
        map.retain(|_, existing_reader| existing_reader != reader);
        map.insert(serial, reader.to_owned());
    }

    pub(super) fn invalidate_serial(&self, serial: u128) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&serial);
    }

    pub(super) fn invalidate_reader(&self, reader: &str) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, existing_reader| existing_reader != reader);
    }

    pub(super) fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CardFilter, ReaderDiscovery, SerialMismatch, SerialReaderMap, matches_reader_filter,
    };

    #[test]
    fn card_filter_resolves_expected_serial_and_detects_mismatch() {
        let unpinned = CardFilter::default();
        assert_eq!(unpinned.resolve_expected_serial(None), Ok(None));
        assert_eq!(unpinned.resolve_expected_serial(Some(42)), Ok(Some(42)));
        assert!(unpinned.matches_serial(42));

        let pinned = CardFilter::new(Some("yubikey".to_owned()), Some(42));
        assert_eq!(pinned.resolve_expected_serial(None), Ok(Some(42)));
        assert_eq!(pinned.resolve_expected_serial(Some(42)), Ok(Some(42)));
        assert_eq!(
            pinned.resolve_expected_serial(Some(99)),
            Err(SerialMismatch)
        );
        assert!(pinned.matches_serial(42));
        assert!(!pinned.matches_serial(99));
        assert!(pinned.matches_reader("Yubico YubiKey CCID 00 00"));
        assert!(!pinned.matches_reader("Other Reader 00 00"));
    }

    struct StaticDiscovery(Vec<String>);

    impl ReaderDiscovery for StaticDiscovery {
        fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn matches_reader_filter_is_case_insensitive_substring() {
        assert!(matches_reader_filter("Yubico YubiKey CCID 00 00", None));
        assert!(matches_reader_filter(
            "Yubico YubiKey CCID 00 00",
            Some("yubikey")
        ));
        assert!(matches_reader_filter(
            "Yubico YubiKey CCID 00 00",
            Some("CCID 00")
        ));
        assert!(!matches_reader_filter(
            "Yubico YubiKey CCID 00 00",
            Some("token2")
        ));
    }

    #[test]
    fn matching_readers_filters_in_order() {
        let discovery = StaticDiscovery(vec![
            "Yubico YubiKey CCID 00 00".to_owned(),
            "Generic Smart Card Reader 01 00".to_owned(),
            "Yubico YubiKey CCID 02 00".to_owned(),
        ]);

        assert_eq!(
            discovery.matching_readers(None).unwrap(),
            vec![
                "Yubico YubiKey CCID 00 00",
                "Generic Smart Card Reader 01 00",
                "Yubico YubiKey CCID 02 00",
            ]
        );
        assert_eq!(
            discovery.matching_readers(Some("yubikey")).unwrap(),
            vec!["Yubico YubiKey CCID 00 00", "Yubico YubiKey CCID 02 00"]
        );
        assert_eq!(
            discovery.matching_readers(Some("solo")).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn serial_reader_map_tracks_drift_swaps_and_invalidation() {
        let map = SerialReaderMap::new();
        map.record(100, "Reader 00 00");
        map.record(200, "Reader 01 00");
        assert_eq!(map.get(100).as_deref(), Some("Reader 00 00"));
        assert_eq!(map.get(200).as_deref(), Some("Reader 01 00"));

        // Card 100 moves from Reader 00 00 to Reader 02 00.
        map.record(100, "Reader 02 00");
        assert_eq!(map.get(100).as_deref(), Some("Reader 02 00"));

        // Card 300 is swapped into Reader 01 00 (replacing Card 200).
        map.record(300, "Reader 01 00");
        assert_eq!(map.get(300).as_deref(), Some("Reader 01 00"));
        assert_eq!(map.get(200), None);

        // Invalidate by serial and by reader.
        map.invalidate_serial(100);
        assert_eq!(map.get(100), None);

        map.invalidate_reader("Reader 01 00");
        assert_eq!(map.get(300), None);

        map.record(400, "Reader 03 00");
        map.clear();
        assert_eq!(map.get(400), None);
    }
}
