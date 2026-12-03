use keyroost_transport::{OpenPgpSession, OpenPgpStatus};

use crate::card::{
    Serial,
    discovery::{ReaderDiscovery, SystemReaderDiscovery},
    openpgp::{OpenPgpCardStatus, ops::OpenPgpSlotSession},
};

pub(super) fn resolve_openpgp_serial(status: &OpenPgpStatus) -> Result<Serial, crate::Error> {
    status.full_serial().and_then(Serial::new).ok_or_else(|| {
        crate::Error::Other("OpenPGP card did not report a valid serial number".into())
    })
}

pub(super) struct OpenPgpStatusView<'a> {
    pub(super) aid: &'a [u8],
    pub(super) sig_attrs: &'a [u8],
    pub(super) dec_attrs: &'a [u8],
    pub(super) aut_attrs: &'a [u8],
    pub(super) fingerprint_sig: [u8; 20],
    pub(super) fingerprint_dec: [u8; 20],
    pub(super) fingerprint_aut: [u8; 20],
    pub(super) serial: Option<u32>,
    pub(super) full_serial: Serial,
}

impl<'a> TryFrom<&'a OpenPgpStatus> for OpenPgpStatusView<'a> {
    type Error = crate::Error;

    fn try_from(status: &'a OpenPgpStatus) -> Result<Self, Self::Error> {
        let full_serial = resolve_openpgp_serial(status)?;
        Ok(Self {
            aid: &status.aid,
            sig_attrs: &status.sig_attrs,
            dec_attrs: &status.dec_attrs,
            aut_attrs: &status.aut_attrs,
            fingerprint_sig: status.fingerprint_sig,
            fingerprint_dec: status.fingerprint_dec,
            fingerprint_aut: status.fingerprint_aut,
            serial: status.serial(),
            full_serial,
        })
    }
}

impl<'a> From<&'a OpenPgpCardStatus> for OpenPgpStatusView<'a> {
    fn from(status: &'a OpenPgpCardStatus) -> Self {
        Self {
            aid: &status.aid,
            sig_attrs: &status.sig_attrs,
            dec_attrs: &status.dec_attrs,
            aut_attrs: &status.aut_attrs,
            fingerprint_sig: status.fingerprint_sig,
            fingerprint_dec: status.fingerprint_dec,
            fingerprint_aut: status.fingerprint_aut,
            serial: status.serial,
            full_serial: status.full_serial,
        }
    }
}

pub(super) type BoxedOpenPgpSession = Box<dyn OpenPgpSlotSession + Send>;

pub(super) trait OpenPgpSessionOpener: Send + Sync {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error>;
    fn open(&self, reader: &str) -> Result<(BoxedOpenPgpSession, OpenPgpCardStatus), crate::Error>;
}

#[derive(Clone, Copy, Default)]
pub(super) struct SystemOpenPgpOpener;

impl OpenPgpSessionOpener for SystemOpenPgpOpener {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        SystemReaderDiscovery.list_readers()
    }

    fn open(&self, reader: &str) -> Result<(BoxedOpenPgpSession, OpenPgpCardStatus), crate::Error> {
        let mut session = OpenPgpSession::open(reader)?;
        // Read status ONCE when opening: on Token2 cards, `status()` performs a
        // cross-applet OTP read which resets OpenPGP PIN state.
        let status = session.status()?;
        let card_status = OpenPgpCardStatus::from_status(reader.to_owned(), &status)?;
        Ok((Box::new(session), card_status))
    }
}
