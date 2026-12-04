use std::{
    borrow::Cow,
    fmt::Display,
    io::{BufRead, BufReader, ErrorKind, Write},
    process::{Command, Stdio},
};

use secrecy::{ExposeSecret, SecretBox};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    assuan::{is_cancelled_err, percent_decode, percent_encode},
    card::Serial,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Applet {
    Piv,
    OpenPgp,
}

impl Applet {
    #[must_use]
    pub fn keyinfo_name(self) -> &'static str {
        match self {
            Self::Piv => "piv",
            Self::OpenPgp => "openpgp",
        }
    }

    #[must_use]
    pub fn format_serial(self, serial: Serial) -> String {
        match self {
            Self::Piv => serial.to_string(),
            Self::OpenPgp => format!("{serial:08X}"),
        }
    }
}

impl Display for Applet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Piv => f.write_str("PIV"),
            Self::OpenPgp => f.write_str("OpenPGP"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinentryEnv {
    pub ttyname: Option<String>,
    pub ttytype: Option<String>,
    pub display: Option<String>,
    pub xauthority: Option<String>,
    pub lc_ctype: Option<String>,
    pub lc_messages: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinPromptOptions<'a> {
    pub allow_external_cache: bool,
    pub error: Option<&'a str>,
    pub description: Option<&'a str>,
    pub env: Option<&'a PinentryEnv>,
}

pub trait Pinentry {
    /// Prompt the user for a PIN for `applet` on card `serial`.
    ///
    /// # Errors
    ///
    /// Returns an error if spawning or communicating with `pinentry` fails.
    fn prompt_pin(
        &self,
        applet: Applet,
        serial: Serial,
        options: PinPromptOptions<'_>,
    ) -> Result<Option<SecretBox<str>>, crate::Error>;
}

#[derive(Clone, Copy, Debug)]
pub struct PinRequest<'a> {
    pub applet: Applet,
    pub serial: Serial,
    pub allow_cache: bool,
    pub description: Option<&'a str>,
    pub env: Option<&'a PinentryEnv>,
}

#[derive(Debug)]
pub enum PinVerifyResult {
    Accepted,
    Rejected(crate::Error),
}

pub trait PinProvider: Send + Sync {
    /// Obtain a PIN (from cache or by prompting) and verify it using `verify`.
    ///
    /// # Errors
    ///
    /// Returns an error if prompting fails, the PIN is rejected, or card verification fails.
    fn verify_pin(
        &self,
        request: PinRequest<'_>,
        verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, crate::Error>,
    ) -> Result<bool, crate::Error>;

    fn clear_cache(&self) {}
}

pub struct DirectPinProvider<P> {
    pinentry: P,
}

impl<P> DirectPinProvider<P> {
    #[must_use]
    pub fn new(pinentry: P) -> Self {
        Self { pinentry }
    }

    #[cfg(test)]
    pub(crate) fn pinentry(&self) -> &P {
        &self.pinentry
    }
}

impl<P: Pinentry + Send + Sync> PinProvider for DirectPinProvider<P> {
    fn verify_pin(
        &self,
        request: PinRequest<'_>,
        verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, crate::Error>,
    ) -> Result<bool, crate::Error> {
        let Some(pin) = self.pinentry.prompt_pin(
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

        match verify(pin.expose_secret().as_bytes())? {
            PinVerifyResult::Accepted => Ok(true),
            PinVerifyResult::Rejected(err) => Err(err),
        }
    }
}

pub struct ExternalCachedPinProvider<P> {
    pinentry: P,
}

impl<P> ExternalCachedPinProvider<P> {
    #[must_use]
    pub fn new(pinentry: P) -> Self {
        Self { pinentry }
    }

    #[cfg(test)]
    pub(crate) fn pinentry(&self) -> &P {
        &self.pinentry
    }
}

impl<P: Pinentry + Send + Sync> PinProvider for ExternalCachedPinProvider<P> {
    fn verify_pin(
        &self,
        request: PinRequest<'_>,
        verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, crate::Error>,
    ) -> Result<bool, crate::Error> {
        let use_external_cache = request.allow_cache;
        let Some(fresh_pin) = self.pinentry.prompt_pin(
            request.applet,
            request.serial,
            PinPromptOptions {
                allow_external_cache: use_external_cache,
                error: None,
                description: request.description,
                env: request.env,
            },
        )?
        else {
            return Ok(false);
        };

        match verify(fresh_pin.expose_secret().as_bytes())? {
            PinVerifyResult::Accepted => Ok(true),
            PinVerifyResult::Rejected(_) if use_external_cache => {
                tracing::debug!(
                    applet = %request.applet,
                    serial = %request.serial,
                    "PIN from external-cache-enabled pinentry rejected by card, retrying once without external cache"
                );
                let Some(retry_pin) = self.pinentry.prompt_pin(
                    request.applet,
                    request.serial,
                    PinPromptOptions {
                        allow_external_cache: false,
                        error: Some("Incorrect PIN"),
                        description: request.description,
                        env: request.env,
                    },
                )?
                else {
                    return Ok(false);
                };
                match verify(retry_pin.expose_secret().as_bytes())? {
                    PinVerifyResult::Accepted => Ok(true),
                    PinVerifyResult::Rejected(err) => Err(err),
                }
            }
            PinVerifyResult::Rejected(err) => Err(err),
        }
    }
}

#[derive(Clone, Default)]
pub struct SystemPinentry {
    binary: Option<String>,
}

impl SystemPinentry {
    #[must_use]
    pub fn new(binary: Option<String>) -> Self {
        Self { binary }
    }
}

impl Pinentry for SystemPinentry {
    fn prompt_pin(
        &self,
        applet: Applet,
        serial: Serial,
        options: PinPromptOptions<'_>,
    ) -> Result<Option<SecretBox<str>>, crate::Error> {
        let binary = self.binary.as_deref().unwrap_or("pinentry");
        let mut child = match Command::new(binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(crate::Error::Pinentry(format!(
                    "pinentry binary '{binary}' not found"
                )));
            }
            Err(err) => {
                return Err(crate::Error::Pinentry(format!(
                    "failed to spawn pinentry binary '{binary}': {err}"
                )));
            }
        };

        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.wait();
            return Err(crate::Error::Pinentry("pinentry stdin unavailable".into()));
        };
        let Some(stdout) = child.stdout.take() else {
            drop(stdin);
            let _ = child.wait();
            return Err(crate::Error::Pinentry("pinentry stdout unavailable".into()));
        };

        let mut reader = BufReader::new(stdout);
        let use_external_cache = options.allow_external_cache;
        let result = interact_assuan(
            &mut reader,
            &mut stdin,
            applet,
            serial,
            use_external_cache,
            options,
        );

        drop(stdin);
        drop(reader);
        let _ = child.wait();

        match result {
            Ok(pin) => Ok(pin),
            Err(other) => {
                tracing::warn!("pinentry failed: {other}");
                Ok(None)
            }
        }
    }
}

#[derive(Debug)]
enum AssuanError {
    Io(std::io::Error),
    Protocol(&'static str),
    Server(String),
}

impl Display for AssuanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error communicating with pinentry: {err}"),
            Self::Protocol(msg) => write!(f, "Assuan protocol error: {msg}"),
            Self::Server(msg) => write!(f, "pinentry returned error: {msg}"),
        }
    }
}

impl From<std::io::Error> for AssuanError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

enum AssuanResponse {
    Ok(Zeroizing<Vec<u8>>),
    Err { code: u32, message: String },
}

fn read_response(reader: &mut impl BufRead) -> Result<AssuanResponse, AssuanError> {
    let mut data = Zeroizing::new(Vec::new());
    let mut line = Zeroizing::new(String::new());

    loop {
        line.zeroize();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Err(AssuanError::Protocol("unexpected EOF from pinentry"));
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed == "S"
            || trimmed.starts_with("S ")
        {
            continue;
        }

        if let Some(payload) = trimmed.strip_prefix("D ") {
            percent_decode(payload, &mut data).map_err(AssuanError::Protocol)?;
        } else if trimmed == "OK" || trimmed.starts_with("OK ") {
            return Ok(AssuanResponse::Ok(data));
        } else if let Some(rest) = trimmed.strip_prefix("ERR ") {
            let code = rest
                .split_whitespace()
                .next()
                .and_then(|token| token.parse::<u32>().ok())
                .unwrap_or(0);
            return Ok(AssuanResponse::Err {
                code,
                message: rest.to_owned(),
            });
        } else if trimmed == "ERR" {
            return Ok(AssuanResponse::Err {
                code: 0,
                message: String::new(),
            });
        } else {
            return Err(AssuanError::Protocol(
                "unexpected response line from pinentry",
            ));
        }
    }
}

fn send_command(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    command: &str,
) -> Result<AssuanResponse, AssuanError> {
    writeln!(writer, "{command}")?;
    writer.flush()?;
    read_response(reader)
}

fn expect_ok(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    command: &str,
) -> Result<(), AssuanError> {
    match send_command(reader, writer, command)? {
        AssuanResponse::Ok(_) => Ok(()),
        AssuanResponse::Err { message, .. } => Err(AssuanError::Server(message)),
    }
}

fn interact_assuan(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    applet: Applet,
    serial: Serial,
    use_external_cache: bool,
    options: PinPromptOptions<'_>,
) -> Result<Option<SecretBox<str>>, AssuanError> {
    match read_response(reader)? {
        AssuanResponse::Ok(_) => {}
        AssuanResponse::Err { message, .. } => return Err(AssuanError::Server(message)),
    }

    let result = (|| {
        if let Some(env) = options.env {
            for (key, value) in [
                ("ttyname", env.ttyname.as_deref()),
                ("ttytype", env.ttytype.as_deref()),
                ("display", env.display.as_deref()),
                ("xauthority", env.xauthority.as_deref()),
                ("lc-ctype", env.lc_ctype.as_deref()),
                ("lc-messages", env.lc_messages.as_deref()),
            ] {
                if let Some(val) = value
                    && let AssuanResponse::Err { message, .. } = send_command(
                        reader,
                        writer,
                        &format!("OPTION {key}={}", percent_encode(val)),
                    )?
                {
                    tracing::debug!("pinentry rejected OPTION {key}: {message}");
                }
            }
        }

        let formatted_serial = applet.format_serial(serial);
        let description = match options.description {
            Some(desc) => Cow::Borrowed(desc),
            None => Cow::Owned(format!("Please unlock {applet} card {formatted_serial}")),
        };
        expect_ok(
            reader,
            writer,
            &format!("SETDESC {}", percent_encode(&description)),
        )?;
        expect_ok(reader, writer, "SETPROMPT PIN")?;

        if let Some(err_msg) = options.error {
            expect_ok(
                reader,
                writer,
                &format!("SETERROR {}", percent_encode(err_msg)),
            )?;
        }

        if use_external_cache {
            if let AssuanResponse::Err { message, .. } =
                send_command(reader, writer, "OPTION allow-external-password-cache")?
            {
                tracing::debug!("pinentry rejected allow-external-password-cache: {message}");
            }
            let keyinfo = format!("smithd-{}-{formatted_serial}", applet.keyinfo_name());
            if let AssuanResponse::Err { message, .. } = send_command(
                reader,
                writer,
                &format!("SETKEYINFO {}", percent_encode(&keyinfo)),
            )? {
                tracing::debug!("pinentry rejected SETKEYINFO: {message}");
            }
        }

        loop {
            match send_command(reader, writer, "GETPIN")? {
                AssuanResponse::Ok(data) => {
                    if data.is_empty() {
                        expect_ok(
                            reader,
                            writer,
                            &format!("SETERROR {}", percent_encode("PIN cannot be empty")),
                        )?;
                        continue;
                    }
                    let pin_str =
                        Zeroizing::new(String::from_utf8(data.to_vec()).map_err(|_| {
                            AssuanError::Protocol("pinentry returned non-UTF-8 PIN")
                        })?);
                    return Ok(Some(SecretBox::from(Box::<str>::from(pin_str.as_str()))));
                }
                AssuanResponse::Err { code, .. } if is_cancelled_err(code) => {
                    return Ok(None);
                }
                AssuanResponse::Err { message, .. } => {
                    return Err(AssuanError::Server(message));
                }
            }
        }
    })();

    if writeln!(writer, "BYE").is_ok() && writer.flush().is_ok() {
        let _ = read_response(reader);
    }

    result
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use secrecy::ExposeSecret;

    use super::{Applet, PinPromptOptions, PinentryEnv, interact_assuan};

    fn run_assuan_with_options(
        server_responses: &str,
        applet: Applet,
        serial: u128,
        use_external_cache: bool,
        options: PinPromptOptions<'_>,
    ) -> (Result<Option<String>, String>, Vec<String>) {
        let mut reader = Cursor::new(server_responses.as_bytes());
        let mut writer = Vec::new();
        let res = interact_assuan(
            &mut reader,
            &mut writer,
            applet,
            crate::card::Serial::new(serial).unwrap(),
            use_external_cache,
            options,
        )
        .map(|opt| opt.map(|pin| pin.expose_secret().to_owned()))
        .map_err(|err| err.to_string());
        let commands = String::from_utf8(writer)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        (res, commands)
    }

    fn run_assuan(
        server_responses: &str,
        applet: Applet,
        serial: u128,
        use_external_cache: bool,
        error: Option<&str>,
    ) -> (Result<Option<String>, String>, Vec<String>) {
        run_assuan_with_options(
            server_responses,
            applet,
            serial,
            use_external_cache,
            PinPromptOptions {
                allow_external_cache: use_external_cache,
                error,
                ..Default::default()
            },
        )
    }

    #[test]
    fn basic_prompt_without_external_cache() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "# comment line ignored\n",
            "S PASSWORD_FROM_CACHE\n",
            "D 12%253456\n",
            "OK\n", // GETPIN
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(responses, Applet::Piv, 87_654_321, false, None);
        assert_eq!(res, Ok(Some("12%3456".to_owned())));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock PIV card 87654321",
                "SETPROMPT PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn external_cache_emits_option_and_keyinfo() {
        for (applet, expected_desc, expected_keyinfo) in [
            (
                Applet::Piv,
                "SETDESC Please unlock PIV card 87654321",
                "SETKEYINFO smithd-piv-87654321",
            ),
            (
                Applet::OpenPgp,
                "SETDESC Please unlock OpenPGP card 05397FB1",
                "SETKEYINFO smithd-openpgp-05397FB1",
            ),
        ] {
            let responses = concat!(
                "OK Pleased to meet you\n",
                "OK\n", // SETDESC
                "OK\n", // SETPROMPT
                "OK\n", // OPTION allow-external-password-cache
                "OK\n", // SETKEYINFO
                "D 123456\n",
                "OK\n", // GETPIN
                "OK closing connection\n",
            );

            let (res, commands) = run_assuan(responses, applet, 87_654_321, true, None);
            assert_eq!(res, Ok(Some("123456".to_owned())));
            assert_eq!(
                commands,
                vec![
                    expected_desc,
                    "SETPROMPT PIN",
                    "OPTION allow-external-password-cache",
                    expected_keyinfo,
                    "GETPIN",
                    "BYE",
                ]
            );
        }
    }

    #[test]
    fn seterror_emitted_when_error_provided() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "OK\n", // SETERROR
            "D 654321\n",
            "OK\n", // GETPIN
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(
            responses,
            Applet::Piv,
            87_654_321,
            false,
            Some("Incorrect PIN"),
        );
        assert_eq!(res, Ok(Some("654321".to_owned())));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock PIV card 87654321",
                "SETPROMPT PIN",
                "SETERROR Incorrect PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn operation_cancelled_returns_none() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "ERR 83886179 Operation cancelled <Pinentry>\n",
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(responses, Applet::OpenPgp, 42, false, None);
        assert_eq!(res, Ok(None));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock OpenPGP card 0000002A",
                "SETPROMPT PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn empty_pin_reprompts_with_seterror() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "OK\n", // first GETPIN (empty)
            "OK\n", // SETERROR PIN cannot be empty
            "D 123456\n",
            "OK\n", // second GETPIN
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan(responses, Applet::Piv, 1, false, None);
        assert_eq!(res, Ok(Some("123456".to_owned())));
        assert_eq!(
            commands,
            vec![
                "SETDESC Please unlock PIV card 1",
                "SETPROMPT PIN",
                "GETPIN",
                "SETERROR PIN cannot be empty",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn custom_description_overrides_default_setdesc() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "D 123456\n",
            "OK\n", // GETPIN
            "OK closing connection\n",
        );

        let (res, commands) = run_assuan_with_options(
            responses,
            Applet::OpenPgp,
            42,
            false,
            PinPromptOptions {
                description: Some("Sign commit\n100% verified"),
                ..Default::default()
            },
        );
        assert_eq!(res, Ok(Some("123456".to_owned())));
        assert_eq!(
            commands,
            vec![
                "SETDESC Sign commit%0A100%25 verified",
                "SETPROMPT PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn pinentry_env_emits_present_options_in_assuan_format() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n",                           // OPTION ttyname
            "OK\n",                           // OPTION ttytype
            "OK\n",                           // OPTION display
            "ERR 536871187 Unknown option\n", // OPTION xauthority (ignored)
            "OK\n",                           // OPTION lc-ctype
            "OK\n",                           // OPTION lc-messages
            "OK\n",                           // SETDESC
            "OK\n",                           // SETPROMPT
            "D 654321\n",
            "OK\n", // GETPIN
            "OK closing connection\n",
        );

        let env = PinentryEnv {
            ttyname: Some("/dev/pts/3".to_owned()),
            ttytype: Some("xterm-256color".to_owned()),
            display: Some(":0".to_owned()),
            xauthority: Some("/tmp/auth%1".to_owned()),
            lc_ctype: Some("en_US.UTF-8".to_owned()),
            lc_messages: Some("C".to_owned()),
        };

        let (res, commands) = run_assuan_with_options(
            responses,
            Applet::Piv,
            99,
            false,
            PinPromptOptions {
                env: Some(&env),
                ..Default::default()
            },
        );
        assert_eq!(res, Ok(Some("654321".to_owned())));
        assert_eq!(
            commands,
            vec![
                "OPTION ttyname=/dev/pts/3",
                "OPTION ttytype=xterm-256color",
                "OPTION display=:0",
                "OPTION xauthority=/tmp/auth%251",
                "OPTION lc-ctype=en_US.UTF-8",
                "OPTION lc-messages=C",
                "SETDESC Please unlock PIV card 99",
                "SETPROMPT PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[test]
    fn pinentry_env_omits_none_fields() {
        let responses = concat!(
            "OK Pleased to meet you\n",
            "OK\n", // OPTION ttyname
            "OK\n", // OPTION lc-messages
            "OK\n", // SETDESC
            "OK\n", // SETPROMPT
            "D 123456\n",
            "OK\n", // GETPIN
            "OK closing connection\n",
        );

        let env = PinentryEnv {
            ttyname: Some("/dev/tty1".to_owned()),
            lc_messages: Some("en_GB.UTF-8".to_owned()),
            ..Default::default()
        };

        let (res, commands) = run_assuan_with_options(
            responses,
            Applet::Piv,
            7,
            false,
            PinPromptOptions {
                env: Some(&env),
                ..Default::default()
            },
        );
        assert_eq!(res, Ok(Some("123456".to_owned())));
        assert_eq!(
            commands,
            vec![
                "OPTION ttyname=/dev/tty1",
                "OPTION lc-messages=en_GB.UTF-8",
                "SETDESC Please unlock PIV card 7",
                "SETPROMPT PIN",
                "GETPIN",
                "BYE",
            ]
        );
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedPrompt {
        applet: Applet,
        serial: crate::card::Serial,
        allow_external_cache: bool,
        error: Option<String>,
        description: Option<String>,
        env: Option<PinentryEnv>,
    }

    struct StubPinentry {
        responses: std::sync::Mutex<std::collections::VecDeque<Option<&'static str>>>,
        calls: std::sync::Mutex<Vec<RecordedPrompt>>,
    }

    impl StubPinentry {
        fn new(responses: impl IntoIterator<Item = Option<&'static str>>) -> Self {
            Self {
                responses: std::sync::Mutex::new(responses.into_iter().collect()),
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<RecordedPrompt> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl super::Pinentry for StubPinentry {
        fn prompt_pin(
            &self,
            applet: Applet,
            serial: crate::card::Serial,
            options: PinPromptOptions<'_>,
        ) -> Result<Option<super::SecretBox<str>>, crate::Error> {
            self.calls.lock().unwrap().push(RecordedPrompt {
                applet,
                serial,
                allow_external_cache: options.allow_external_cache,
                error: options.error.map(ToOwned::to_owned),
                description: options.description.map(ToOwned::to_owned),
                env: options.env.cloned(),
            });
            let pin = self.responses.lock().unwrap().pop_front().flatten();
            Ok(pin.map(|value| super::SecretBox::from(Box::<str>::from(value))))
        }
    }

    #[test]
    fn direct_pin_provider_prompts_once_and_propagates_outcomes() {
        use super::{DirectPinProvider, PinProvider, PinRequest, PinVerifyResult};

        let env = PinentryEnv {
            ttyname: Some("/dev/pts/2".to_owned()),
            ..Default::default()
        };
        let provider =
            DirectPinProvider::new(StubPinentry::new([Some("123456"), Some("wrong"), None]));

        let mut seen = Vec::new();
        let accepted = provider
            .verify_pin(
                PinRequest {
                    applet: Applet::Piv,
                    serial: crate::card::Serial::new(42).unwrap(),
                    allow_cache: true,
                    description: Some("Sign"),
                    env: Some(&env),
                },
                &mut |pin| {
                    seen.push(pin.to_vec());
                    Ok(PinVerifyResult::Accepted)
                },
            )
            .unwrap();
        assert!(accepted);
        assert_eq!(seen, vec![b"123456".to_vec()]);
        assert_eq!(
            provider.pinentry().calls(),
            vec![RecordedPrompt {
                applet: Applet::Piv,
                serial: crate::card::Serial::new(42).unwrap(),
                allow_external_cache: false,
                error: None,
                description: Some("Sign".to_owned()),
                env: Some(env),
            }]
        );

        // Rejected PIN propagates error without retrying.
        let err = provider
            .verify_pin(
                PinRequest {
                    applet: Applet::OpenPgp,
                    serial: crate::card::Serial::new(99).unwrap(),
                    allow_cache: true,
                    description: None,
                    env: None,
                },
                &mut |_| {
                    Ok(PinVerifyResult::Rejected(crate::Error::Card(
                        "bad pin".into(),
                    )))
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("bad pin"));
        assert_eq!(provider.pinentry().calls().len(), 2);

        // Cancelled prompt returns Ok(false) without invoking verify.
        let mut verify_called = false;
        let cancelled = provider
            .verify_pin(
                PinRequest {
                    applet: Applet::Piv,
                    serial: crate::card::Serial::new(1).unwrap(),
                    allow_cache: false,
                    description: None,
                    env: None,
                },
                &mut |_| {
                    verify_called = true;
                    Ok(PinVerifyResult::Accepted)
                },
            )
            .unwrap();
        assert!(!cancelled);
        assert!(!verify_called);
    }

    #[test]
    fn external_cached_pin_provider_retries_once_on_rejected_when_cache_allowed() {
        use super::{ExternalCachedPinProvider, PinProvider, PinRequest, PinVerifyResult};

        let provider =
            ExternalCachedPinProvider::new(StubPinentry::new([Some("stale"), Some("123456")]));

        let mut verified = Vec::new();
        let ok = provider
            .verify_pin(
                PinRequest {
                    applet: Applet::Piv,
                    serial: crate::card::Serial::new(7).unwrap(),
                    allow_cache: true,
                    description: Some("Unlock"),
                    env: None,
                },
                &mut |pin| {
                    verified.push(pin.to_vec());
                    if pin == b"123456" {
                        Ok(PinVerifyResult::Accepted)
                    } else {
                        Ok(PinVerifyResult::Rejected(crate::Error::Card(
                            "wrong".into(),
                        )))
                    }
                },
            )
            .unwrap();

        assert!(ok);
        assert_eq!(verified, vec![b"stale".to_vec(), b"123456".to_vec()]);
        assert_eq!(
            provider.pinentry().calls(),
            vec![
                RecordedPrompt {
                    applet: Applet::Piv,
                    serial: crate::card::Serial::new(7).unwrap(),
                    allow_external_cache: true,
                    error: None,
                    description: Some("Unlock".to_owned()),
                    env: None,
                },
                RecordedPrompt {
                    applet: Applet::Piv,
                    serial: crate::card::Serial::new(7).unwrap(),
                    allow_external_cache: false,
                    error: Some("Incorrect PIN".to_owned()),
                    description: Some("Unlock".to_owned()),
                    env: None,
                },
            ]
        );
    }

    #[test]
    fn external_cached_pin_provider_handles_retry_cancel_and_no_cache_cases() {
        use super::{ExternalCachedPinProvider, PinProvider, PinRequest, PinVerifyResult};

        // Cancelled retry returns Ok(false).
        let cancel_retry = ExternalCachedPinProvider::new(StubPinentry::new([Some("stale"), None]));
        let res = cancel_retry
            .verify_pin(
                PinRequest {
                    applet: Applet::OpenPgp,
                    serial: crate::card::Serial::new(11).unwrap(),
                    allow_cache: true,
                    description: None,
                    env: None,
                },
                &mut |_| {
                    Ok(PinVerifyResult::Rejected(crate::Error::Card(
                        "wrong".into(),
                    )))
                },
            )
            .unwrap();
        assert!(!res);
        assert_eq!(cancel_retry.pinentry().calls().len(), 2);

        // Fatal error does not retry.
        let fatal =
            ExternalCachedPinProvider::new(StubPinentry::new([Some("123456"), Some("999999")]));
        let err = fatal
            .verify_pin(
                PinRequest {
                    applet: Applet::OpenPgp,
                    serial: crate::card::Serial::new(11).unwrap(),
                    allow_cache: true,
                    description: None,
                    env: None,
                },
                &mut |_| Err(crate::Error::Card("blocked".into())),
            )
            .unwrap_err();
        assert!(err.to_string().contains("blocked"));
        assert_eq!(fatal.pinentry().calls().len(), 1);

        // allow_cache=false disables external cache and never retries.
        let provider =
            ExternalCachedPinProvider::new(StubPinentry::new([Some("wrong"), Some("123456")]));
        let err = provider
            .verify_pin(
                PinRequest {
                    applet: Applet::Piv,
                    serial: crate::card::Serial::new(11).unwrap(),
                    allow_cache: false,
                    description: None,
                    env: None,
                },
                &mut |_| {
                    Ok(PinVerifyResult::Rejected(crate::Error::Card(
                        "wrong".into(),
                    )))
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("wrong"));
        assert_eq!(provider.pinentry().calls().len(), 1);
        assert!(!provider.pinentry().calls()[0].allow_external_cache);
    }

    #[test]
    fn format_serial_uses_decimal_for_piv_and_8_digit_hex_for_openpgp() {
        assert_eq!(
            Applet::Piv.format_serial(crate::card::Serial::new(126_059_362).unwrap()),
            "126059362"
        );
        assert_eq!(
            Applet::OpenPgp.format_serial(crate::card::Serial::new(0x0783_8362).unwrap()),
            "07838362"
        );
        assert_eq!(
            Applet::OpenPgp.format_serial(crate::card::Serial::new(0xDEAD_BEEF).unwrap()),
            "DEADBEEF"
        );
        assert_eq!(
            Applet::OpenPgp.format_serial(crate::card::Serial::new(42).unwrap()),
            "0000002A"
        );
    }
}
