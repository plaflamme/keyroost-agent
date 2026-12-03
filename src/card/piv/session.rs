use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use keyroost_piv::{KeyAlg, PinPolicy, Slot, fingerprint::AppletFingerprint};
use keyroost_transport::{PivSession, PivSessionState, PivStatus, TransportError};

use crate::card::{
    discovery::{ReaderDiscovery, SystemReaderDiscovery},
    piv::ops::{PivSigner, PivSlotSession},
    worker::TransactionExit,
};

fn parse_yubikey_serial_str(serial: &str) -> Option<u128> {
    let parsed = serial.trim().parse::<u128>().ok()?;
    (parsed != 0).then_some(parsed)
}

/// Probe the `YubiKey` OTP applet for the hardware serial number outside of any
/// active PC/SC transaction.
///
/// `YubiKey` 4 (firmware 4.x) and NEO do not support PIV `GET SERIAL` (`INS 0xF8`),
/// so `keyroost-transport` <= 0.17 returns `PivStatus::serial == None` for them.
/// This manual probe can be removed once `smith-agent` bumps to a
/// `keyroost-transport` version containing
/// <https://github.com/framefilter/keyroost/pull/306>.
pub(super) fn probe_yubikey_otp_serial(reader: &str) -> Option<u128> {
    if !reader.to_ascii_lowercase().contains("yubikey") {
        return None;
    }
    keyroost_transport::yubikey_ccid_serials()
        .ok()?
        .into_iter()
        .find(|entry| entry.reader_name == reader)
        .and_then(|entry| entry.serial)
        .and_then(|serial| parse_yubikey_serial_str(&serial))
}

pub(super) fn resolve_piv_serial(
    status: &PivStatus,
    otp_fallback: Option<u128>,
) -> Result<u128, crate::Error> {
    if let Some(serial) = status.serial {
        return Ok(serial);
    }

    // `keyroost-piv` 0.14 classifies YubiKey 4 (firmware 4.x) as `Generic`
    // because its ATR historical bytes do not match `"yubikey"`. Since
    // `otp_fallback` is already gated on a YubiKey reader name and a
    // successful YubiKey OTP applet query, accept it for both `YubiKey` and
    // `Generic` fingerprints while still rejecting known non-YubiKey cards.
    if matches!(
        status.applet_fingerprint,
        AppletFingerprint::YubiKey | AppletFingerprint::Generic
    ) && let Some(serial) = otp_fallback
    {
        tracing::debug!(
            serial,
            fingerprint = ?status.applet_fingerprint,
            "resolved PIV card serial from YubiKey OTP applet fallback"
        );
        return Ok(serial);
    }

    Err(crate::Error::Other(
        "PIV card did not report a serial number".into(),
    ))
}

pub(super) trait PivSessionOpener: Send + Sync {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error>;

    fn with_session_transaction(
        &self,
        reader: &str,
        f: &mut dyn FnMut(&mut dyn PivSlotSession, u128) -> Result<TransactionExit, crate::Error>,
    ) -> Result<TransactionExit, crate::Error>;

    fn clear_session_states(&self) {}
}

pub(super) struct BoundPivSession<'a, 'b> {
    pub(super) session: &'a mut PivSession<'b>,
    pub(super) otp_fallback: Option<u128>,
}

impl PivSigner for BoundPivSession<'_, '_> {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
        self.session.verify_pin(pin)
    }

    fn sign(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        prepared: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        self.session.sign(slot, alg, prepared)
    }
}

impl PivSlotSession for BoundPivSession<'_, '_> {
    fn refresh(&mut self) -> Result<u128, crate::Error> {
        self.session.refresh()?;
        let status = self.session.status()?;
        resolve_piv_serial(&status, self.otp_fallback)
    }

    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
        self.session.read_certificate(slot)
    }

    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)> {
        self.session.slot_policy(slot)
    }
}

#[derive(Default)]
pub(super) struct SystemPivOpener {
    session_states: Mutex<HashMap<String, Arc<Mutex<PivSessionState>>>>,
}

impl SystemPivOpener {
    fn session_state_for(&self, reader: &str) -> Arc<Mutex<PivSessionState>> {
        let mut guard = self
            .session_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(reader.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(PivSessionState::default()))),
        )
    }
}

impl PivSessionOpener for SystemPivOpener {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        SystemReaderDiscovery.list_readers()
    }

    fn with_session_transaction(
        &self,
        reader: &str,
        f: &mut dyn FnMut(&mut dyn PivSlotSession, u128) -> Result<TransactionExit, crate::Error>,
    ) -> Result<TransactionExit, crate::Error> {
        let session_state = self.session_state_for(reader);
        let otp_serial = probe_yubikey_otp_serial(reader);
        let exit = with_piv_transaction(reader, &session_state, |session| {
            // Read serial ONCE when the transaction opens: on Token2 cards,
            // `status()` performs a cross-applet OTP read which resets PIV PIN state.
            let serial = resolve_piv_serial(&session.status()?, otp_serial)?;
            let mut bound = BoundPivSession {
                session,
                otp_fallback: otp_serial,
            };
            f(&mut bound, serial)
        })?;
        if matches!(exit, TransactionExit::TransportError) {
            *session_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = PivSessionState::default();
        }
        Ok(exit)
    }

    fn clear_session_states(&self) {
        self.session_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

fn with_piv_transaction<R>(
    reader: &str,
    cached_state: &Mutex<PivSessionState>,
    f: impl FnOnce(&mut PivSession<'_>) -> Result<R, crate::Error>,
) -> Result<R, crate::Error> {
    let snapshot = cached_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let result = PivSession::with_cached_transaction(reader, snapshot, |session| {
        let res = f(session);
        let next_state = if res
            .as_ref()
            .err()
            .is_some_and(crate::Error::is_transport_error)
        {
            PivSessionState::default()
        } else {
            session.state()
        };
        *cached_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_state;
        res
    });
    if result
        .as_ref()
        .err()
        .is_some_and(crate::Error::is_transport_error)
    {
        *cached_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = PivSessionState::default();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{parse_yubikey_serial_str, resolve_piv_serial};
    use keyroost_piv::fingerprint::AppletFingerprint;
    use keyroost_transport::PivStatus;

    #[test]
    fn parse_yubikey_serial_str_parses_non_zero_and_rejects_invalid() {
        assert_eq!(parse_yubikey_serial_str("12345678"), Some(12_345_678));
        assert_eq!(parse_yubikey_serial_str(" 42 \n"), Some(42));
        assert_eq!(parse_yubikey_serial_str("0"), None);
        assert_eq!(parse_yubikey_serial_str(""), None);
        assert_eq!(parse_yubikey_serial_str("not-a-number"), None);
    }

    #[test]
    fn resolve_piv_serial_prefers_status_serial_over_otp_fallback() {
        let mut status = PivStatus::default();
        status.applet_fingerprint = AppletFingerprint::YubiKey;
        status.serial = Some(0xDEAD_BEEF);

        assert_eq!(
            resolve_piv_serial(&status, Some(99_999)).unwrap(),
            0xDEAD_BEEF
        );
    }

    #[test]
    fn resolve_piv_serial_uses_otp_fallback_for_yubikey() {
        let mut status = PivStatus::default();
        status.applet_fingerprint = AppletFingerprint::YubiKey;

        assert_eq!(
            resolve_piv_serial(&status, Some(16_909_060)).unwrap(),
            16_909_060
        );
    }

    #[test]
    fn resolve_piv_serial_uses_otp_fallback_for_generic_yubikey4() {
        let mut status = PivStatus::default();
        status.applet_fingerprint = AppletFingerprint::Generic;
        status.version = Some(vec![4, 3, 7]);

        assert_eq!(
            resolve_piv_serial(&status, Some(16_909_060)).unwrap(),
            16_909_060
        );
    }

    #[test]
    fn resolve_piv_serial_rejects_otp_fallback_for_non_yubikey() {
        let mut status = PivStatus::default();
        status.applet_fingerprint = AppletFingerprint::Token2;
        let err = resolve_piv_serial(&status, Some(16_909_060)).unwrap_err();
        assert!(
            err.to_string().contains("did not report a serial number"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_piv_serial_errors_when_no_serial_even_with_chuid() {
        let mut status = PivStatus::default();
        status.applet_fingerprint = AppletFingerprint::YubiKey;
        status.chuid = Some(keyroost_piv::Chuid {
            fasc_n: vec![0x99; 25],
            guid: vec![0x11; 16],
            expiration: Vec::new(),
            signature: Vec::new(),
            lrc: Vec::new(),
        });

        let err = super::resolve_piv_serial(&status, None).unwrap_err();
        assert!(
            err.to_string().contains("did not report a serial number"),
            "unexpected error: {err}"
        );
    }
}
