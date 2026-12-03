use keyroost_openpgp::{self as pgp, KeyCrt, PW1_OTHER, PW1_SIGN, PublicKey};
use keyroost_transport::{OpenPgpSession, TransportError};

use crate::{
    card::{
        CardOperationOutcome,
        openpgp::{OpenPgpKeyInfo, session::OpenPgpStatusView},
    },
    pinentry::{Applet, PinProvider, PinRequest, PinVerifyResult, PinentryEnv},
};

pub(super) trait OpenPgpOps {
    fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError>;
}

pub(super) trait OpenPgpSlotSession: OpenPgpOps {
    fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError>;
}

impl OpenPgpOps for OpenPgpSession {
    fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
        Self::verify_pin(self, pw_ref, pin)
    }

    fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::sign(self, digest_info)
    }

    fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::internal_authenticate(self, auth_input)
    }

    fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::decrypt(self, cryptogram)
    }

    fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::decrypt_ecdh(self, ephemeral_point)
    }
}

impl OpenPgpSlotSession for OpenPgpSession {
    fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError> {
        Self::read_public_key(self, crt)
    }
}

fn is_openpgp_stale_apdu_error(err: &crate::Error) -> bool {
    let crate::Error::Other(inner) = err else {
        return false;
    };
    matches!(
        inner.downcast_ref::<TransportError>(),
        Some(TransportError::Apdu {
            sw1: 0x6A,
            sw2: 0x88,
            ..
        })
    )
}

pub(super) fn list_keys_in_session(
    session: &mut (impl OpenPgpSlotSession + ?Sized),
    status: &OpenPgpStatusView<'_>,
    slots: &[KeyCrt],
) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
    let mut keys = Vec::new();
    for &slot in slots {
        match read_slot_key(session, status, slot) {
            Ok(Some(key)) => keys.push(key),
            Ok(None) => {}
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                tracing::warn!("failed to read OpenPGP slot {slot:?}: {err}");
            }
        }
    }
    Ok(keys)
}

fn read_slot_key(
    session: &mut (impl OpenPgpSlotSession + ?Sized),
    status: &OpenPgpStatusView<'_>,
    slot: KeyCrt,
) -> Result<Option<OpenPgpKeyInfo>, crate::Error> {
    let (raw_attrs, fingerprint) = match slot {
        KeyCrt::Sign => (status.sig_attrs, status.fingerprint_sig),
        KeyCrt::Decrypt => (status.dec_attrs, status.fingerprint_dec),
        KeyCrt::Auth => (status.aut_attrs, status.fingerprint_aut),
    };

    if raw_attrs.is_empty() {
        return Ok(None);
    }

    let attrs = match pgp::parse_algorithm_attributes(raw_attrs) {
        Ok(attrs) => attrs,
        Err(pgp::ParseError::UnsupportedAlgorithm) => return Ok(None),
        Err(err) => return Err(crate::Error::Other(Box::new(err))),
    };

    let public_key = match session.read_public_key(slot) {
        Ok(key) => key,
        Err(
            TransportError::OpenPgpParse(_)
            | TransportError::Apdu {
                sw1: 0x6A,
                sw2: 0x88,
                ..
            },
        ) => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    Ok(Some(OpenPgpKeyInfo {
        slot,
        attrs,
        public_key,
        fingerprint,
        aid: status.aid.to_vec(),
        serial: status.serial,
        full_serial: status.full_serial,
    }))
}

fn is_openpgp_wrong_pin(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::OpenPgpPinRejected {
            tries_remaining: Some(1..),
        } | TransportError::Apdu {
            sw1: 0x63,
            sw2: 0xC1..=0xCF,
            ..
        }
    )
}

fn classify_openpgp_verify(
    res: Result<(), TransportError>,
) -> Result<PinVerifyResult, crate::Error> {
    match res {
        Ok(()) => Ok(PinVerifyResult::Accepted),
        Err(err) if is_openpgp_wrong_pin(&err) => Ok(PinVerifyResult::Rejected(err.into())),
        Err(err) => Err(err.into()),
    }
}

pub(super) fn execute_with_pin<S: OpenPgpOps + ?Sized>(
    ops: &mut S,
    pw_ref: u8,
    serial: u128,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
    mut op: impl FnMut(&mut S) -> Result<Vec<u8>, TransportError>,
) -> Result<Option<Vec<u8>>, crate::Error> {
    match op(ops) {
        Ok(out) => Ok(Some(out)),
        Err(TransportError::Apdu {
            sw1: 0x69,
            sw2: 0x82,
            ..
        }) => {
            if !pin_provider.verify_pin(
                PinRequest {
                    applet: Applet::OpenPgp,
                    serial,
                    allow_cache: true,
                    description: prompt_desc,
                    env: prompt_env,
                },
                &mut |pin| classify_openpgp_verify(ops.verify_pin(pw_ref, pin)),
            )? {
                return Ok(None);
            }
            Ok(Some(op(ops)?))
        }
        Err(err) => Err(err.into()),
    }
}

#[expect(clippy::too_many_arguments)]
fn execute_checked<S: OpenPgpOps + ?Sized>(
    ops: &mut S,
    pw_ref: u8,
    current_serial: u128,
    expected_serial: Option<u128>,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
    op: impl FnMut(&mut S) -> Result<Vec<u8>, TransportError>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    if let Some(expected) = expected_serial
        && current_serial != expected
    {
        tracing::debug!(
            expected_serial = expected,
            current_serial,
            "OpenPGP card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    match execute_with_pin(
        ops,
        pw_ref,
        current_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        op,
    ) {
        Ok(Some(output)) => Ok(CardOperationOutcome::Completed(output)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_openpgp_stale_apdu_error(&err) => {
            tracing::debug!("OpenPGP card operation failed with stale APDU error: {err}");
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

#[expect(clippy::too_many_arguments)]
pub(super) fn sign_raw_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    slot: KeyCrt,
    current_serial: u128,
    expected_serial: Option<u128>,
    data: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    let pw_ref = match slot {
        KeyCrt::Sign => PW1_SIGN,
        KeyCrt::Auth => PW1_OTHER,
        KeyCrt::Decrypt => {
            return Err(crate::Error::Other(
                "OpenPGP decrypt slot cannot be used for signing".into(),
            ));
        }
    };

    execute_checked(
        ops,
        pw_ref,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        |s| match slot {
            KeyCrt::Sign => s.sign(data),
            KeyCrt::Auth => s.internal_authenticate(data),
            KeyCrt::Decrypt => unreachable!(),
        },
    )
}

pub(super) fn decrypt_rsa_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    current_serial: u128,
    expected_serial: Option<u128>,
    cryptogram: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    execute_checked(
        ops,
        PW1_OTHER,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        |s| s.decrypt(cryptogram),
    )
}

pub(super) fn decrypt_ecdh_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    current_serial: u128,
    expected_serial: Option<u128>,
    ephemeral_point: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    execute_checked(
        ops,
        PW1_OTHER,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        |s| s.decrypt_ecdh(ephemeral_point),
    )
}
