use std::{
    collections::HashMap,
    io::{self, Read, Write},
    sync::Arc,
};

use age_core::{
    format::{FileKey, Stanza},
    primitives::bech32_decode,
    secrecy::{ExposeSecret, SecretSlice, SecretString},
};
use age_plugin::{
    Callbacks,
    identity::{self, IdentityPluginV1},
};
use smith_core::card::{CardOperationOutcome, Serial};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    backend::{AgePivBackend, parse_piv_p256_certificate, retired_slot_to_byte},
    error::AgeError,
    p256tag::{Recipient, RecipientLine, STANZA_TAG},
    stub::{PLUGIN_NAME, Stub, StubBinding},
};

use super::{
    ADD_IDENTITY, COMMAND_DONE, IoConnection, RECIPIENT_STANZA, parse_identity_hrp, push_validated,
    send_confirm, send_request_public, send_request_secret,
};

/// `age-plugin` `identity-v1` implementation backed by [`AgePivBackend`].
pub(crate) struct AgeIdentityPlugin {
    backend: Arc<dyn AgePivBackend>,
    rt: tokio::runtime::Handle,
    stubs: Vec<(usize, Stub)>,
}

impl AgeIdentityPlugin {
    /// Construct a new identity plugin handler using `backend` and `rt` for async PIV calls.
    #[must_use]
    pub(crate) fn new(backend: Arc<dyn AgePivBackend>, rt: tokio::runtime::Handle) -> Self {
        Self {
            backend,
            rt,
            stubs: Vec::new(),
        }
    }

    fn resolve_stub_recipient(
        &self,
        stub: &Stub,
        cache: &mut HashMap<(Serial, u8), Result<Recipient, String>>,
    ) -> Result<Recipient, String> {
        let slot_byte = retired_slot_to_byte(stub.slot)
            .ok_or_else(|| "slot is not a PIV retired slot".to_owned())?;
        let key = (stub.serial, slot_byte);

        if let Some(cached) = cache.get(&key) {
            return cached.clone();
        }

        let StubBinding::Tag(expected_tag) = stub.binding;
        let result = match self
            .rt
            .block_on(self.backend.read_certificate(stub.serial, stub.slot))
        {
            Ok(CardOperationOutcome::Completed(cert)) => parse_piv_p256_certificate(&cert.cert_der)
                .map(|parsed| Recipient::from_public_key(parsed.public_key))
                .map_err(|err| err.to_string())
                .and_then(|recipient| {
                    if bool::from(recipient.pk_sha256().ct_eq(&expected_tag)) {
                        Ok(recipient)
                    } else {
                        Err("PIV slot certificate public key does not match identity stub".into())
                    }
                }),
            Ok(CardOperationOutcome::NotFound) => Err("smart card or PIV slot not found".into()),
            Ok(CardOperationOutcome::UserCancelled) => Err("PIN entry cancelled by user".into()),
            Err(err) => Err(err.to_string()),
        };

        cache.insert(key, result.clone());
        result
    }

    fn ecdh_p256(
        &self,
        stub: &Stub,
        peer_public_key: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AgeError> {
        match self.rt.block_on(self.backend.key_agree(
            stub.serial,
            stub.slot,
            peer_public_key,
            None,
            None,
        ))? {
            CardOperationOutcome::Completed(dh) => Ok(dh),
            CardOperationOutcome::UserCancelled => Err(AgeError::UserCancelled),
            CardOperationOutcome::NotFound => Err(AgeError::NotFound),
        }
    }
}

impl IdentityPluginV1 for AgeIdentityPlugin {
    fn add_identity(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), identity::Error> {
        if plugin_name != PLUGIN_NAME {
            return Err(identity::Error::Identity {
                index,
                message: format!("unsupported identity plugin '{plugin_name}'"),
            });
        }

        let stub = Stub::from_bytes(bytes).map_err(|err| identity::Error::Identity {
            index,
            message: err.to_string(),
        })?;
        self.stubs.push((index, stub));
        Ok(())
    }

    fn unwrap_file_keys(
        &mut self,
        files: Vec<Vec<Stanza>>,
        _callbacks: impl Callbacks<identity::Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut results = HashMap::new();
        let mut cert_cache: HashMap<(Serial, u8), Result<Recipient, String>> = HashMap::new();

        for (file_index, stanzas) in files.into_iter().enumerate() {
            let mut file_errors = Vec::new();
            let mut unwrapped: Option<FileKey> = None;
            let mut user_cancelled = false;

            for (stanza_index, stanza) in stanzas.iter().enumerate() {
                if stanza.tag != STANZA_TAG {
                    continue;
                }

                let line = match RecipientLine::from_stanza(stanza) {
                    Ok(line) => line,
                    Err(err) => {
                        file_errors.push(identity::Error::Stanza {
                            file_index,
                            stanza_index,
                            message: err.to_string(),
                        });
                        continue;
                    }
                };

                // Filter candidate stubs using the 4-byte tag before any smart-card I/O.
                let matching_stubs: Vec<(usize, Stub)> = self
                    .stubs
                    .iter()
                    .filter(|(_, stub)| {
                        let StubBinding::Tag(stub_tag) = stub.binding;
                        line.matches_pk_sha256(&stub_tag)
                    })
                    .copied()
                    .collect();

                for (stub_index, stub) in matching_stubs {
                    let recipient = match self.resolve_stub_recipient(&stub, &mut cert_cache) {
                        Ok(recipient) => recipient,
                        Err(message) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message,
                            });
                            continue;
                        }
                    };

                    match line.unwrap_file_key(&recipient, |peer_public_key| {
                        self.ecdh_p256(&stub, peer_public_key)
                    }) {
                        Ok(file_key) => {
                            unwrapped = Some(file_key);
                            break;
                        }
                        Err(AgeError::UserCancelled) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message: "PIN entry cancelled by user".into(),
                            });
                            user_cancelled = true;
                            break;
                        }
                        Err(AgeError::NotFound) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message: "smart card or PIV slot not found".into(),
                            });
                        }
                        Err(err) => {
                            file_errors.push(identity::Error::Stanza {
                                file_index,
                                stanza_index,
                                message: err.to_string(),
                            });
                        }
                    }
                }

                if unwrapped.is_some() || user_cancelled {
                    break;
                }
            }

            if let Some(file_key) = unwrapped {
                results.insert(file_index, Ok(file_key));
            } else if !file_errors.is_empty() {
                results.insert(file_index, Err(file_errors));
            }
        }

        Ok(results)
    }
}

/// Run the C2SP `age-plugin` `identity-v1` state machine over arbitrary `Read`/`Write` streams.
///
/// # Errors
///
/// Returns an `io::Error` if reading from `reader` or writing to `writer` fails,
/// or if the peer sends malformed plugin protocol stanzas.
pub(crate) fn run_identity_v1<R: Read, W: Write>(
    reader: R,
    writer: W,
    mut plugin: impl IdentityPluginV1,
) -> io::Result<()> {
    let mut conn = IoConnection::new(reader, writer);

    let (identities, stanzas) = receive_identity_phase1(&mut conn)?;

    let identities = identities.and_then(|items| {
        let errors: Vec<_> = items
            .into_iter()
            .enumerate()
            .filter_map(|(index, item)| {
                bech32_decode(
                    &item,
                    |_| "invalid Bech32 encoding",
                    |hrp| {
                        parse_identity_hrp(hrp.as_str())
                            .map(|_| ())
                            .ok_or("invalid HRP")
                    },
                    |hrp, bytes| Ok((hrp, SecretSlice::from(bytes.collect::<Vec<_>>()))),
                )
                .map_err(|message| identity::Error::Identity {
                    index,
                    message: message.to_owned(),
                })
                .and_then(|(hrp, bytes)| {
                    let name = parse_identity_hrp(hrp.as_str()).unwrap_or_default();
                    plugin.add_identity(index, &name, bytes.expose_secret())
                })
                .err()
            })
            .collect();

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    });

    let stanzas = stanzas.and_then(|recipient_stanzas| {
        let mut grouped: Vec<Vec<Stanza>> = Vec::new();
        let mut errors = Vec::new();
        for (file_index, stanza) in recipient_stanzas {
            if let Some(file) = grouped.get_mut(file_index) {
                file.push(stanza);
            } else if grouped.len() == file_index {
                grouped.push(vec![stanza]);
            } else {
                errors.push(identity::Error::Internal {
                    message: format!(
                        "{RECIPIENT_STANZA} file indices are not ordered and monotonically increasing"
                    ),
                });
            }
        }
        if errors.is_empty() {
            Ok(grouped)
        } else {
            Err(errors)
        }
    });

    let result = (|| -> io::Result<()> {
        let stanzas = match (identities, stanzas) {
            (Ok(()), Ok(stanzas)) => stanzas,
            (Err(e1), Err(e2)) => {
                for error in e1.into_iter().chain(e2) {
                    send_identity_error(&mut conn, &error)?;
                }
                return Ok(());
            }
            (Err(errors), _) | (_, Err(errors)) => {
                for error in errors {
                    send_identity_error(&mut conn, &error)?;
                }
                return Ok(());
            }
        };

        let unwrapped = plugin.unwrap_file_keys(stanzas, IoIdentityCallbacks(&mut conn))?;
        for (file_index, file_key) in unwrapped {
            match file_key {
                Ok(file_key) => {
                    let idx_str = file_index.to_string();
                    conn.bidir_command("file-key", &[&idx_str], file_key.expose_secret())?
                        .map_err(|e| io::Error::other(format!("unexpected error: {e}")))?;
                }
                Err(errors) => {
                    for error in errors {
                        send_identity_error(&mut conn, &error)?;
                    }
                }
            }
        }

        Ok(())
    })();

    result?;
    conn.done()
}

type IdentityPhase1Result = (
    Result<Vec<String>, Vec<identity::Error>>,
    Result<Vec<(usize, Stanza)>, Vec<identity::Error>>,
);

fn receive_identity_phase1<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
) -> io::Result<IdentityPhase1Result> {
    let mut identities: Result<Vec<String>, Vec<identity::Error>> = Ok(Vec::new());
    let mut stanzas: Result<Vec<(usize, Stanza)>, Vec<identity::Error>> = Ok(Vec::new());

    loop {
        let mut stanza = conn.receive()?;
        if stanza.tag == COMMAND_DONE {
            break;
        }
        match stanza.tag.as_str() {
            ADD_IDENTITY => {
                let res = match (&stanza.args[..], &stanza.body[..]) {
                    ([identity], []) => Ok(identity.clone()),
                    _ => Err(identity::Error::Internal {
                        message: format!(
                            "{ADD_IDENTITY} command must have exactly one metadata argument and no data"
                        ),
                    }),
                };
                push_validated(res, &mut identities);
            }
            RECIPIENT_STANZA => {
                let res = if stanza.args.len() >= 2 {
                    let file_index = stanza.args.remove(0);
                    stanza.tag = stanza.args.remove(0);
                    file_index
                        .parse::<usize>()
                        .map(|i| (i, stanza))
                        .map_err(|_| identity::Error::Internal {
                            message: format!(
                                "first metadata argument to {RECIPIENT_STANZA} must be an integer"
                            ),
                        })
                } else {
                    Err(identity::Error::Internal {
                        message: format!(
                            "{RECIPIENT_STANZA} command must have at least two metadata arguments"
                        ),
                    })
                };
                push_validated(res, &mut stanzas);
            }
            _ => {}
        }
    }

    Ok((identities, stanzas))
}

fn send_identity_error<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    error: &identity::Error,
) -> io::Result<()> {
    let (kind, first, second, message) = match error {
        identity::Error::Identity { index, message } => {
            ("identity", Some(index.to_string()), None, message.as_str())
        }
        identity::Error::Internal { message } => ("internal", None, None, message.as_str()),
        identity::Error::Stanza {
            file_index,
            stanza_index,
            message,
        } => (
            "stanza",
            Some(file_index.to_string()),
            Some(stanza_index.to_string()),
            message.as_str(),
        ),
    };
    let metadata: Vec<&str> = match (&first, &second) {
        (Some(a), Some(b)) => vec![kind, a.as_str(), b.as_str()],
        (Some(a), None) => vec![kind, a.as_str()],
        _ => vec![kind],
    };
    conn.bidir_command("error", &metadata, message.as_bytes())?
        .map_err(|e| io::Error::other(format!("unexpected error response: {e}")))?;
    Ok(())
}

struct IoIdentityCallbacks<'a, R: Read, W: Write>(&'a mut IoConnection<R, W>);

impl<R: Read, W: Write> Callbacks<identity::Error> for IoIdentityCallbacks<'_, R, W> {
    fn message(&mut self, message: &str) -> age_core::plugin::Result<()> {
        self.0
            .bidir_command("msg", &[], message.as_bytes())
            .map(|res| res.map(|_| ()))
    }

    fn confirm(
        &mut self,
        message: &str,
        yes_string: &str,
        no_string: Option<&str>,
    ) -> age_core::plugin::Result<bool> {
        send_confirm(self.0, message, yes_string, no_string)
    }

    fn request_public(&mut self, message: &str) -> age_core::plugin::Result<String> {
        send_request_public(self.0, message)
    }

    fn request_secret(&mut self, message: &str) -> age_core::plugin::Result<SecretString> {
        send_request_secret(self.0, message)
    }

    fn error(&mut self, error: identity::Error) -> age_core::plugin::Result<()> {
        send_identity_error(self.0, &error)?;
        Ok(Ok(()))
    }
}
