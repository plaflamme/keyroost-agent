use std::sync::Mutex;

use ssh_agent_lib::secrecy::SecretBox;

use crate::{
    card::Serial,
    pinentry::{Applet, PinPromptOptions, Pinentry, PinentryEnv},
};

pub(super) fn serial(value: u128) -> Serial {
    Serial::new(value).expect("test serial must be non-zero")
}

pub(super) fn secret(pin: &str) -> SecretBox<str> {
    SecretBox::from(Box::<str>::from(pin))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PromptCall {
    pub(super) allow_external_cache: bool,
    pub(super) error: Option<String>,
    pub(super) description: Option<String>,
    pub(super) env: Option<PinentryEnv>,
}

pub(super) struct MockPinentry {
    default_pin: Option<&'static str>,
    calls: Mutex<Vec<PromptCall>>,
}

impl MockPinentry {
    pub(super) fn new(pin: Option<&'static str>) -> Self {
        Self {
            default_pin: pin,
            calls: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn prompts(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    pub(super) fn descriptions(&self) -> Vec<Option<String>> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.description.clone())
            .collect()
    }

    pub(super) fn full_calls(&self) -> Vec<PromptCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl Pinentry for MockPinentry {
    fn prompt_pin(
        &self,
        _applet: Applet,
        _serial: Serial,
        options: PinPromptOptions<'_>,
    ) -> Result<Option<SecretBox<str>>, crate::Error> {
        self.calls.lock().unwrap().push(PromptCall {
            allow_external_cache: options.allow_external_cache,
            error: options.error.map(ToOwned::to_owned),
            description: options.description.map(ToOwned::to_owned),
            env: options.env.cloned(),
        });
        Ok(self
            .default_pin
            .map(|value| SecretBox::new(value.to_owned().into_boxed_str())))
    }
}
