use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use keyroost_openpgp::KeyCrt;

use crate::{
    card::{CardOperationOutcome, OpenPgpCardStatus, OpenPgpKeyInfo, Serial},
    pinentry::PinentryEnv,
    protocol::gpg::GpgCardBackend,
};

#[derive(Clone)]
pub(super) struct MockCallRecord {
    pub(super) slot: Option<KeyCrt>,
    pub(super) expected_serial: Serial,
    pub(super) input: Vec<u8>,
    pub(super) prompt_desc: Option<String>,
    pub(super) prompt_env: Option<PinentryEnv>,
}

struct MockCardState {
    status: Option<OpenPgpCardStatus>,
    keys: Vec<OpenPgpKeyInfo>,
    list_calls: usize,
    disconnect_calls: usize,
    sign_responses: VecDeque<Result<CardOperationOutcome<Vec<u8>>, crate::Error>>,
    rsa_decrypt_responses: VecDeque<Result<CardOperationOutcome<Vec<u8>>, crate::Error>>,
    ecdh_decrypt_responses: VecDeque<Result<CardOperationOutcome<Vec<u8>>, crate::Error>>,
    sign_calls: Vec<MockCallRecord>,
    rsa_decrypt_calls: Vec<MockCallRecord>,
    ecdh_decrypt_calls: Vec<MockCallRecord>,
}

#[derive(Clone)]
pub(super) struct MockCard {
    state: Arc<Mutex<MockCardState>>,
}

impl MockCard {
    pub(super) fn new(keys: Vec<OpenPgpKeyInfo>) -> Self {
        Self::build(None, keys)
    }

    pub(super) fn with_status(status: OpenPgpCardStatus, keys: Vec<OpenPgpKeyInfo>) -> Self {
        Self::build(Some(status), keys)
    }

    fn build(status: Option<OpenPgpCardStatus>, keys: Vec<OpenPgpKeyInfo>) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockCardState {
                status,
                keys,
                list_calls: 0,
                disconnect_calls: 0,
                sign_responses: VecDeque::new(),
                rsa_decrypt_responses: VecDeque::new(),
                ecdh_decrypt_responses: VecDeque::new(),
                sign_calls: Vec::new(),
                rsa_decrypt_calls: Vec::new(),
                ecdh_decrypt_calls: Vec::new(),
            })),
        }
    }

    pub(super) fn push_sign(&self, resp: Result<CardOperationOutcome<Vec<u8>>, crate::Error>) {
        self.state.lock().unwrap().sign_responses.push_back(resp);
    }

    pub(super) fn push_rsa_decrypt(
        &self,
        resp: Result<CardOperationOutcome<Vec<u8>>, crate::Error>,
    ) {
        self.state
            .lock()
            .unwrap()
            .rsa_decrypt_responses
            .push_back(resp);
    }

    pub(super) fn push_ecdh_decrypt(
        &self,
        resp: Result<CardOperationOutcome<Vec<u8>>, crate::Error>,
    ) {
        self.state
            .lock()
            .unwrap()
            .ecdh_decrypt_responses
            .push_back(resp);
    }

    pub(super) fn set_keys(&self, keys: Vec<OpenPgpKeyInfo>) {
        self.state.lock().unwrap().keys = keys;
    }

    pub(super) fn list_calls(&self) -> usize {
        self.state.lock().unwrap().list_calls
    }

    pub(super) fn disconnect_calls(&self) -> usize {
        self.state.lock().unwrap().disconnect_calls
    }

    pub(super) fn sign_calls(&self) -> Vec<MockCallRecord> {
        self.state.lock().unwrap().sign_calls.clone()
    }

    pub(super) fn rsa_decrypt_calls(&self) -> Vec<MockCallRecord> {
        self.state.lock().unwrap().rsa_decrypt_calls.clone()
    }

    pub(super) fn ecdh_decrypt_calls(&self) -> Vec<MockCallRecord> {
        self.state.lock().unwrap().ecdh_decrypt_calls.clone()
    }
}

fn default_test_aid() -> Vec<u8> {
    vec![0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04]
}

impl GpgCardBackend for MockCard {
    fn card_status(
        &self,
    ) -> impl std::future::Future<Output = Result<OpenPgpCardStatus, crate::Error>> + Send {
        let st = self.state.lock().unwrap();
        if let Some(status) = &st.status {
            return std::future::ready(Ok(status.clone()));
        }
        let aid = st
            .keys
            .first()
            .map_or_else(default_test_aid, |k| k.aid.clone());
        let full_serial = st
            .keys
            .first()
            .map_or_else(|| Serial::new(1).unwrap(), |k| k.full_serial);
        let mut status = OpenPgpCardStatus {
            reader: "Mock Reader 00 00".to_owned(),
            aid,
            sig_attrs: Vec::new(),
            dec_attrs: Vec::new(),
            aut_attrs: Vec::new(),
            fingerprint_sig: [0u8; 20],
            fingerprint_dec: [0u8; 20],
            fingerprint_aut: [0u8; 20],
            tries_pw1: 3,
            tries_rc: 0,
            tries_pw3: 3,
            signature_count: Some(0),
            serial: u32::try_from(full_serial.get()).ok(),
            full_serial,
        };
        for key in &st.keys {
            match key.slot {
                KeyCrt::Sign => status.fingerprint_sig = key.fingerprint,
                KeyCrt::Decrypt => status.fingerprint_dec = key.fingerprint,
                KeyCrt::Auth => status.fingerprint_aut = key.fingerprint,
            }
        }
        std::future::ready(Ok(status))
    }

    fn list_keys(
        &self,
        slots: &[KeyCrt],
    ) -> impl std::future::Future<Output = Result<Vec<OpenPgpKeyInfo>, crate::Error>> + Send {
        let mut st = self.state.lock().unwrap();
        st.list_calls += 1;
        let keys = st
            .keys
            .iter()
            .filter(|k| slots.contains(&k.slot))
            .cloned()
            .collect();
        std::future::ready(Ok(keys))
    }

    fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Serial,
        data: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl std::future::Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send
    {
        let mut st = self.state.lock().unwrap();
        st.sign_calls.push(MockCallRecord {
            slot: Some(slot),
            expected_serial,
            input: data.to_vec(),
            prompt_desc: prompt_desc.map(ToOwned::to_owned),
            prompt_env: prompt_env.cloned(),
        });
        std::future::ready(
            st.sign_responses
                .pop_front()
                .unwrap_or_else(|| Ok(CardOperationOutcome::NotFound)),
        )
    }

    fn decrypt_rsa(
        &self,
        expected_serial: Serial,
        cryptogram: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl std::future::Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send
    {
        let mut st = self.state.lock().unwrap();
        st.rsa_decrypt_calls.push(MockCallRecord {
            slot: None,
            expected_serial,
            input: cryptogram.to_vec(),
            prompt_desc: prompt_desc.map(ToOwned::to_owned),
            prompt_env: prompt_env.cloned(),
        });
        std::future::ready(
            st.rsa_decrypt_responses
                .pop_front()
                .unwrap_or_else(|| Ok(CardOperationOutcome::NotFound)),
        )
    }

    fn decrypt_ecdh(
        &self,
        expected_serial: Serial,
        ephemeral_point: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl std::future::Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send
    {
        let mut st = self.state.lock().unwrap();
        st.ecdh_decrypt_calls.push(MockCallRecord {
            slot: None,
            expected_serial,
            input: ephemeral_point.to_vec(),
            prompt_desc: prompt_desc.map(ToOwned::to_owned),
            prompt_env: prompt_env.cloned(),
        });
        std::future::ready(
            st.ecdh_decrypt_responses
                .pop_front()
                .unwrap_or_else(|| Ok(CardOperationOutcome::NotFound)),
        )
    }

    fn disconnect(&self) -> impl std::future::Future<Output = ()> + Send {
        self.state.lock().unwrap().disconnect_calls += 1;
        std::future::ready(())
    }
}
