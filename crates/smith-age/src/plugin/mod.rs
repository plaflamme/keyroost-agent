pub mod identity;
pub mod recipient;

use std::io::{self, BufRead, BufReader, Read, Write};

use age_core::{
    format::{Stanza, is_arbitrary_string},
    secrecy::{SecretString, zeroize::Zeroizing},
};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};

pub use identity::AgeIdentityPlugin;
pub(crate) use identity::run_identity_v1;
pub use recipient::AgeRecipientPlugin;
pub(crate) use recipient::run_recipient_v1;

pub(super) const PLUGIN_IDENTITY_PREFIX: &str = "AGE-PLUGIN-";

pub(super) const ADD_IDENTITY: &str = "add-identity";
pub(super) const RECIPIENT_STANZA: &str = "recipient-stanza";

pub(super) const COMMAND_DONE: &str = "done";
const RESPONSE_OK: &str = "ok";
const RESPONSE_FAIL: &str = "fail";
const RESPONSE_UNSUPPORTED: &str = "unsupported";

const STANZA_BODY_BYTES_PER_LINE: usize = 48;
const STANZA_BODY_COLUMNS_PER_LINE: usize = 64;

pub(super) fn parse_identity_hrp(hrp: &str) -> Option<String> {
    if hrp.len() > PLUGIN_IDENTITY_PREFIX.len()
        && hrp.starts_with(PLUGIN_IDENTITY_PREFIX)
        && hrp.ends_with('-')
    {
        Some(
            hrp.split_at(PLUGIN_IDENTITY_PREFIX.len())
                .1
                .trim_end_matches('-')
                .to_lowercase(),
        )
    } else {
        None
    }
}

pub(super) fn push_validated<T, E>(val: Result<T, E>, target: &mut Result<Vec<T>, Vec<E>>) {
    match val {
        Ok(item) => {
            if let Ok(items) = target {
                items.push(item);
            }
        }
        Err(err) => match target {
            Ok(_) => *target = Err(vec![err]),
            Err(errors) => errors.push(err),
        },
    }
}

pub(super) struct IoConnection<R: Read, W: Write> {
    input: BufReader<R>,
    output: W,
}

impl<R: Read, W: Write> IoConnection<R, W> {
    pub(super) fn new(reader: R, writer: W) -> Self {
        Self {
            input: BufReader::new(reader),
            output: writer,
        }
    }

    fn send(&mut self, command: &str, metadata: &[&str], data: &[u8]) -> io::Result<()> {
        write!(self.output, "-> {command}")?;
        for arg in metadata {
            write!(self.output, " {arg}")?;
        }
        writeln!(self.output)?;

        let mut encoded = Zeroizing::new([0u8; STANZA_BODY_COLUMNS_PER_LINE]);
        let (chunks, remainder) = data.as_chunks::<STANZA_BODY_BYTES_PER_LINE>();
        for chunk in chunks {
            let line = STANDARD_NO_PAD
                .encode_slice(chunk, &mut *encoded)
                .map_err(|err| io::Error::other(format!("base64 encode error: {err}")))?;
            self.output.write_all(&encoded[..line])?;
            self.output.write_all(b"\n")?;
        }
        let rem_len = STANDARD_NO_PAD
            .encode_slice(remainder, &mut *encoded)
            .map_err(|err| io::Error::other(format!("base64 encode error: {err}")))?;
        self.output.write_all(&encoded[..rem_len])?;
        self.output.write_all(b"\n")?;
        self.output.flush()
    }

    fn send_stanza(&mut self, command: &str, metadata: &[&str], stanza: &Stanza) -> io::Result<()> {
        let mut full_meta = Vec::with_capacity(metadata.len() + 1 + stanza.args.len());
        full_meta.extend_from_slice(metadata);
        full_meta.push(stanza.tag.as_str());
        for arg in &stanza.args {
            full_meta.push(arg.as_str());
        }
        self.send(command, &full_meta, &stanza.body)
    }

    pub(super) fn receive(&mut self) -> io::Result<Stanza> {
        let mut header = Zeroizing::new(String::new());
        if self.input.read_line(&mut header)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading stanza header",
            ));
        }

        let trimmed = header.strip_suffix('\n').ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated stanza header")
        })?;
        let rest = trimmed
            .strip_prefix("-> ")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid stanza prefix"))?;

        let mut parts = rest.split(' ');
        let tag = parts
            .next()
            .filter(is_arbitrary_string)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid stanza tag"))?
            .to_owned();
        let mut args = Vec::new();
        for part in parts {
            if !is_arbitrary_string(&part) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stanza argument",
                ));
            }
            args.push(part.to_owned());
        }

        let mut body = Vec::new();
        let mut line = Zeroizing::new(String::new());
        loop {
            line.clear();
            if self.input.read_line(&mut line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading stanza body",
                ));
            }
            let b64 = line.strip_suffix('\n').ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated stanza body line")
            })?;
            if b64.len() > STANZA_BODY_COLUMNS_PER_LINE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stanza body line exceeds 64 columns",
                ));
            }
            if b64.len() == STANZA_BODY_COLUMNS_PER_LINE {
                let decoded = STANDARD_NO_PAD.decode(b64).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid stanza base64")
                })?;
                body.extend_from_slice(&decoded);
            } else {
                if !b64.is_empty() {
                    let decoded = STANDARD_NO_PAD.decode(b64).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid stanza base64")
                    })?;
                    body.extend_from_slice(&decoded);
                }
                break;
            }
        }

        Ok(Stanza { tag, args, body })
    }

    pub(super) fn bidir_command(
        &mut self,
        command: &str,
        metadata: &[&str],
        data: &[u8],
    ) -> age_core::plugin::Result<Stanza> {
        self.send(command, metadata, data)?;
        self.receive_response()
    }

    pub(super) fn bidir_stanza(
        &mut self,
        command: &str,
        metadata: &[&str],
        stanza: &Stanza,
    ) -> age_core::plugin::Result<Stanza> {
        self.send_stanza(command, metadata, stanza)?;
        self.receive_response()
    }

    fn receive_response(&mut self) -> age_core::plugin::Result<Stanza> {
        let s = self.receive()?;
        match s.tag.as_str() {
            RESPONSE_OK => Ok(Ok(s)),
            RESPONSE_FAIL => Ok(Err(age_core::plugin::Error::Fail)),
            RESPONSE_UNSUPPORTED => Ok(Err(age_core::plugin::Error::Unsupported)),
            tag => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected response: {tag}"),
            )),
        }
    }

    pub(super) fn done(&mut self) -> io::Result<()> {
        self.send(COMMAND_DONE, &[], &[])
    }
}

pub(super) fn send_confirm<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    message: &str,
    yes_string: &str,
    no_string: Option<&str>,
) -> age_core::plugin::Result<bool> {
    let encoded: Vec<String> = Some(yes_string)
        .into_iter()
        .chain(no_string)
        .map(|s| STANDARD_NO_PAD.encode(s))
        .collect();
    let metadata: Vec<&str> = encoded.iter().map(String::as_str).collect();
    conn.bidir_command("confirm", &metadata, message.as_bytes())
        .and_then(|res| match res {
            Ok(s) => match &s.args[..] {
                [x] if x == "yes" => Ok(Ok(true)),
                [x] if x == "no" => Ok(Ok(false)),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid response to confirm command",
                )),
            },
            Err(e) => Ok(Err(e)),
        })
}

pub(super) fn send_request_public<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    message: &str,
) -> age_core::plugin::Result<String> {
    conn.bidir_command("request-public", &[], message.as_bytes())
        .and_then(|res| match res {
            Ok(s) => String::from_utf8(s.body)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response is not UTF-8"))
                .map(Ok),
            Err(e) => Ok(Err(e)),
        })
}

pub(super) fn send_request_secret<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    message: &str,
) -> age_core::plugin::Result<SecretString> {
    conn.bidir_command("request-secret", &[], message.as_bytes())
        .and_then(|res| match res {
            Ok(s) => String::from_utf8(s.body)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "secret is not UTF-8"))
                .map(|s| Ok(SecretString::from(s))),
            Err(e) => Ok(Err(e)),
        })
}
