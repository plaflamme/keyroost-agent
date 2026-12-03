use keyroost_piv::{KeyAlg, PinPolicy, Slot};
use keyroost_transport::TransportError;

use crate::{
    card::{CardOperationOutcome, piv::PivKeyInfo},
    pinentry::{Applet, PinProvider, PinRequest, PinVerifyResult, PinentryEnv},
};

pub(super) trait PivSigner {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, slot: Slot, alg: KeyAlg, prepared: &[u8])
    -> Result<Vec<u8>, TransportError>;
}

pub(super) trait PivSlotSession: PivSigner {
    fn refresh(&mut self) -> Result<u128, crate::Error>;
    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError>;
    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)>;
}

pub(super) fn list_keys_in_session(
    slots: &[Slot],
    session: &mut (impl PivSlotSession + ?Sized),
    serial: u128,
) -> Result<Vec<PivKeyInfo>, crate::Error> {
    let mut keys = Vec::new();
    for &slot in slots {
        match read_slot_key(session, slot, serial) {
            Ok(Some(key)) => keys.push(key),
            Ok(None) => {}
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                tracing::warn!("failed to read PIV slot {slot:?}: {err}");
            }
        }
    }
    Ok(keys)
}

fn read_slot_key(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    serial: u128,
) -> Result<Option<PivKeyInfo>, crate::Error> {
    let Some(cert) = session.read_certificate(slot)? else {
        return Ok(None);
    };

    let (key_alg, public_key) = keyroost_piv::x509_parse::parse_certificate_public_key(&cert)?;

    Ok(Some(PivKeyInfo {
        slot,
        key_alg,
        public_key,
        serial,
    }))
}

fn is_piv_stale_apdu_error(err: &crate::Error) -> bool {
    let crate::Error::Other(inner) = err else {
        return false;
    };
    matches!(
        inner.downcast_ref::<TransportError>(),
        Some(
            TransportError::Apdu {
                sw1: 0x6A,
                sw2: 0x80 | 0x88,
                ..
            } | TransportError::Apdu {
                sw1: 0x69,
                sw2: 0x85,
                ..
            }
        )
    )
}

#[expect(clippy::too_many_arguments)]
pub(super) fn sign_raw_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: u128,
    expected_serial: Option<u128>,
    prepared: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    if let Some(expected) = expected_serial
        && current_serial != expected
    {
        tracing::debug!(
            expected_serial = expected,
            current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    let pin_policy = session.slot_policy(slot).map(|(pin, _touch)| pin);
    tracing::debug!("slot {:?} PIN policy: {:?}", slot, pin_policy);

    match sign_with_policy(
        session,
        slot,
        key_alg,
        prepared,
        pin_policy,
        current_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
    ) {
        Ok(Some(signature)) => Ok(CardOperationOutcome::Completed(signature)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_piv_stale_apdu_error(&err) => {
            tracing::debug!(
                slot = ?slot,
                "PIV slot sign failed with stale APDU error: {err}"
            );
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

fn is_piv_wrong_pin(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::PivPinRejected {
            tries_remaining: Some(1..),
        } | TransportError::PivBadPinLength
    )
}

fn classify_piv_verify(res: Result<(), TransportError>) -> Result<PinVerifyResult, crate::Error> {
    match res {
        Ok(()) => Ok(PinVerifyResult::Accepted),
        Err(err) if is_piv_wrong_pin(&err) => Ok(PinVerifyResult::Rejected(err.into())),
        Err(err) => Err(err.into()),
    }
}

#[expect(clippy::too_many_arguments)]
pub(super) fn sign_with_policy(
    signer: &mut (impl PivSigner + ?Sized),
    slot: Slot,
    alg: KeyAlg,
    prepared: &[u8],
    pin_policy: Option<PinPolicy>,
    serial: u128,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<Option<Vec<u8>>, crate::Error> {
    match pin_policy {
        Some(PinPolicy::Never) => Ok(Some(signer.sign(slot, alg, prepared)?)),
        Some(PinPolicy::Always) => {
            let default_desc = prompt_desc.is_none().then(|| {
                format!(
                    "Please unlock PIV slot {:02x} on card {serial}",
                    slot.key_ref()
                )
            });
            if !pin_provider.verify_pin(
                PinRequest {
                    applet: Applet::Piv,
                    serial,
                    allow_cache: false,
                    description: prompt_desc.or(default_desc.as_deref()),
                    env: prompt_env,
                },
                &mut |pin| classify_piv_verify(signer.verify_pin(pin)),
            )? {
                return Ok(None);
            }
            Ok(Some(signer.sign(slot, alg, prepared)?))
        }
        Some(PinPolicy::Once | PinPolicy::Default) | None => match signer.sign(slot, alg, prepared)
        {
            Ok(signature) => Ok(Some(signature)),
            Err(TransportError::PivSecurityNotSatisfied) => {
                if !pin_provider.verify_pin(
                    PinRequest {
                        applet: Applet::Piv,
                        serial,
                        allow_cache: true,
                        description: prompt_desc,
                        env: prompt_env,
                    },
                    &mut |pin| classify_piv_verify(signer.verify_pin(pin)),
                )? {
                    return Ok(None);
                }
                Ok(Some(signer.sign(slot, alg, prepared)?))
            }
            Err(err) => Err(err.into()),
        },
    }
}
