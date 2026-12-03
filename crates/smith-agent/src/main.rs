use std::collections::BTreeSet;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::io::FromRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::io::IntoRawFd;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use smith_agent::{
    AgentOptions, ConnectionMode, OpenPgpOptions, PinCacheStrategy, PivOptions, PivSlot, Protocol,
    ProtocolListeners, ProtocolSockets, Serial,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum AppletSelection {
    #[default]
    Auto,
    Piv,
    #[value(name = "openpgp")]
    OpenPgp,
    Both,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum ConnectionSelection {
    #[default]
    Auto,
    Persistent,
    Ephemeral,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum PinCacheMode {
    #[default]
    None,
    Memory,
    Pinentry,
}

fn resolve_pin_cache(
    mode: PinCacheMode,
    ttl: Duration,
    max_ttl: Duration,
) -> Result<PinCacheStrategy, String> {
    match mode {
        PinCacheMode::None => Ok(PinCacheStrategy::None),
        PinCacheMode::Memory => {
            if ttl.is_zero() {
                return Err(
                    "--pin-cache-ttl must be greater than 0 when --pin-cache=memory is enabled."
                        .to_owned(),
                );
            }
            let max_ttl = (!max_ttl.is_zero()).then_some(max_ttl);
            Ok(PinCacheStrategy::Memory { ttl, max_ttl })
        }
        PinCacheMode::Pinentry => Ok(PinCacheStrategy::Pinentry),
    }
}

#[cfg(unix)]
fn harden_process_memory() {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, initialized `libc::rlimit` passed by const pointer
    // for the duration of the `setrlimit` call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) } != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "failed to disable core dumps (RLIMIT_CORE=0)"
        );
    }

    #[cfg(target_os = "linux")]
    if let Err(errno) = prctl::set_dumpable(false) {
        tracing::warn!(
            error = %std::io::Error::from_raw_os_error(errno),
            "failed to disable process dumpability (PR_SET_DUMPABLE=0)"
        );
    }
}

#[cfg(not(unix))]
fn harden_process_memory() {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AppletProbe {
    present: bool,
    has_keys: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReaderProbe {
    piv: AppletProbe,
    openpgp: AppletProbe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResolvedConfig {
    use_piv: bool,
    use_openpgp: bool,
    connection_mode: ConnectionMode,
}

fn resolve_applets(
    applet: AppletSelection,
    enabled: &BTreeSet<Protocol>,
    probe: ReaderProbe,
) -> Result<(bool, bool), String> {
    let supports_piv = enabled.iter().any(|proto| proto.supported_applets().piv);
    let supports_openpgp = enabled
        .iter()
        .any(|proto| proto.supported_applets().openpgp);
    let requires_piv_proto = enabled
        .iter()
        .copied()
        .find(|proto| proto.supported_applets().requires_piv());
    let requires_openpgp_proto = enabled
        .iter()
        .copied()
        .find(|proto| proto.supported_applets().requires_openpgp());

    match applet {
        AppletSelection::Piv => {
            if let Some(proto) = requires_openpgp_proto {
                return Err(format!(
                    "{} protocol requires the OpenPGP applet and cannot be used with --applet=piv.",
                    proto.name()
                ));
            }
            if !probe.piv.present {
                return Err(
                    "PIV applet requested (--applet=piv), but no PIV applet was found on the reader."
                        .to_owned(),
                );
            }
            Ok((true, false))
        }
        AppletSelection::OpenPgp => {
            if let Some(proto) = requires_piv_proto {
                return Err(format!(
                    "{} protocol requires the PIV applet and cannot be used with --applet=openpgp.",
                    proto.name()
                ));
            }
            if !probe.openpgp.present {
                return Err(
                    "OpenPGP applet requested (--applet=openpgp), but no OpenPGP applet was found on the reader."
                        .to_owned(),
                );
            }
            Ok((false, true))
        }
        AppletSelection::Both => match (probe.piv.present, probe.openpgp.present) {
            (true, true) => Ok((true, true)),
            (false, false) => Err(
                "Both applets requested (--applet=both), but neither PIV nor OpenPGP applet was found on the reader."
                    .to_owned(),
            ),
            (false, true) => Err(
                "Both applets requested (--applet=both), but no PIV applet was found on the reader."
                    .to_owned(),
            ),
            (true, false) => Err(
                "Both applets requested (--applet=both), but no OpenPGP applet was found on the reader."
                    .to_owned(),
            ),
        },
        AppletSelection::Auto => {
            if let Some(proto) = requires_piv_proto
                && !probe.piv.present
            {
                return Err(format!(
                    "{} protocol requires a PIV applet, but no PIV applet was found on the reader.",
                    proto.name()
                ));
            }
            if let Some(proto) = requires_openpgp_proto
                && !probe.openpgp.present
            {
                return Err(format!(
                    "{} protocol requires an OpenPGP applet, but no OpenPGP applet was found on the reader.",
                    proto.name()
                ));
            }

            let use_piv = requires_piv_proto.is_some()
                || (supports_piv && probe.piv.present && probe.piv.has_keys);
            let use_openpgp = requires_openpgp_proto.is_some()
                || (supports_openpgp && probe.openpgp.present && probe.openpgp.has_keys);

            if use_piv || use_openpgp {
                Ok((use_piv, use_openpgp))
            } else {
                let fallback_piv = supports_piv && probe.piv.present;
                let fallback_openpgp = supports_openpgp && probe.openpgp.present;
                if !fallback_piv && !fallback_openpgp {
                    return Err("No PIV or OpenPGP applet found on the reader.".to_owned());
                }
                Ok((fallback_piv, fallback_openpgp))
            }
        }
    }
}

fn resolve_config(
    applet: AppletSelection,
    connection: ConnectionSelection,
    enabled: &BTreeSet<Protocol>,
    probe: ReaderProbe,
) -> Result<ResolvedConfig, String> {
    if enabled.is_empty() {
        return Err(format!(
            "At least one protocol ({}) must be enabled.",
            supported_protocol_names()
        ));
    }

    let (use_piv, use_openpgp) = resolve_applets(applet, enabled, probe)?;

    let both_active = use_piv && use_openpgp;
    let connection_mode = match connection {
        ConnectionSelection::Auto => {
            if both_active {
                ConnectionMode::Ephemeral
            } else {
                ConnectionMode::Persistent
            }
        }
        ConnectionSelection::Persistent => {
            if both_active {
                return Err(
                    "Persistent connection (--connection=persistent) cannot be used when both PIV and OpenPGP applets are active because switching between applets resets on-card PIN verification. Use --applet=piv, --applet=openpgp, or --connection=ephemeral."
                        .to_owned(),
                );
            }
            ConnectionMode::Persistent
        }
        ConnectionSelection::Ephemeral => ConnectionMode::Ephemeral,
    };

    Ok(ResolvedConfig {
        use_piv,
        use_openpgp,
        connection_mode,
    })
}

fn resolve_piv_slots(
    applet: AppletSelection,
    slots: Vec<PivSlot>,
) -> Result<Option<Vec<PivSlot>>, String> {
    if slots.is_empty() {
        return Ok(None);
    }
    if applet == AppletSelection::OpenPgp {
        return Err("--piv-slot cannot be used with --applet=openpgp.".to_owned());
    }
    let mut deduped = Vec::with_capacity(slots.len());
    for slot in slots {
        if !deduped.contains(&slot) {
            deduped.push(slot);
        }
    }
    Ok(Some(deduped))
}

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    verbosity: clap_verbosity_flag::Verbosity,

    /// Bind the SSH agent to the specified Unix-domain socket.
    #[arg(
        short = 's',
        long = "ssh-socket",
        alias = "socket",
        value_name = "PATH"
    )]
    ssh_socket: Option<PathBuf>,

    /// Bind the GPG agent to the specified Unix-domain socket.
    #[arg(long = "gpg-socket", value_name = "PATH")]
    gpg_socket: Option<PathBuf>,

    /// Bind the age plugin agent to the specified Unix-domain socket.
    #[arg(long = "age-socket", value_name = "PATH")]
    age_socket: Option<PathBuf>,

    /// Version reported by the GPG agent for `GETINFO version` and `SCD GETINFO version` (e.g. 2.4.9)
    #[arg(
        long = "gpg-version",
        value_name = "VERSION",
        value_parser = smith_agent::parse_gpg_version
    )]
    gpg_version: Option<String>,

    /// Smart-card reader whose name contains this text (case-insensitive)
    #[arg(short = 'r', long)]
    reader: Option<String>,

    /// Pin to a specific smart-card serial number (decimal or 0x-prefixed hex; e.g. 12345678 or 0x37806840)
    #[arg(long, value_name = "SERIAL")]
    serial: Option<Serial>,

    /// Path or name of the pinentry binary to use for PIN prompts
    #[arg(short = 'p', long)]
    pinentry: Option<String>,

    /// Smart-card applet to expose
    #[arg(long, value_enum, default_value_t = AppletSelection::Auto)]
    applet: AppletSelection,

    /// PIV slot(s) to expose (repeatable or comma-separated; e.g. 9a,9c,9d,9e,82-95,auth,sig,key-management,card-auth,retired1-retired20)
    #[arg(
        long = "piv-slot",
        value_name = "SLOT",
        value_delimiter = ',',
        value_parser = smith_agent::parse_piv_slot
    )]
    piv_slots: Vec<PivSlot>,

    /// Smart-card connection mode
    #[arg(long, value_enum, default_value_t = ConnectionSelection::Auto)]
    connection: ConnectionSelection,

    /// Idle timeout after which persistent smart-card sessions are released (0 disables; e.g. 30s, 30m, 1h)
    #[arg(
        long,
        value_name = "DURATION",
        default_value = "30m",
        value_parser = smith_agent::parse_duration
    )]
    idle_timeout: Duration,

    /// PIN caching strategy
    #[arg(long, value_enum, default_value_t = PinCacheMode::None)]
    pin_cache: PinCacheMode,

    /// Sliding TTL for cached PINs (e.g. 30s, 10m, 1h)
    #[arg(long, value_parser = smith_agent::parse_duration, default_value = "10m")]
    pin_cache_ttl: Duration,

    /// Optional absolute maximum lifetime for cached PINs (0 disables the cap)
    #[arg(long, value_parser = smith_agent::parse_duration, default_value = "0")]
    pin_cache_max_ttl: Duration,
}

impl Cli {
    fn protocol_sockets(&self) -> ProtocolSockets {
        let mut sockets = ProtocolSockets::new();
        if let Some(path) = &self.ssh_socket {
            sockets.insert(Protocol::Ssh, path);
        }
        if let Some(path) = &self.gpg_socket {
            sockets.insert(Protocol::Gpg, path);
        }
        if let Some(path) = &self.age_socket {
            sockets.insert(Protocol::Age, path);
        }
        sockets
    }
}

fn supported_protocol_names() -> String {
    Protocol::ALL
        .iter()
        .map(|proto| proto.name())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(any(target_os = "linux", test))]
fn resolve_systemd_protocol(name: &str) -> Result<Protocol, String> {
    if name.is_empty() {
        return Err(format!(
            "Unnamed systemd socket in LISTEN_FDNAMES; set FileDescriptorName to one of: {}",
            supported_protocol_names()
        ));
    }
    Protocol::from_name(name).ok_or_else(|| {
        format!(
            "Unrecognized systemd socket name '{name}' in LISTEN_FDNAMES; set FileDescriptorName to one of: {}",
            supported_protocol_names()
        )
    })
}

/// Converts an owned Unix-domain socket file descriptor into a nonblocking Tokio listener.
///
/// # Safety
///
/// `raw_fd` must be a valid, open, uniquely owned `PF_UNIX` socket file descriptor.
#[cfg(any(target_os = "linux", target_os = "macos"))]
unsafe fn unix_listener_from_raw_fd(
    raw_fd: std::os::unix::io::RawFd,
) -> std::io::Result<tokio::net::UnixListener> {
    // SAFETY: Caller guarantees `raw_fd` is a valid, uniquely owned `PF_UNIX` socket fd.
    let std_listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(raw_fd) };
    std_listener.set_nonblocking(true)?;
    tokio::net::UnixListener::from_std(std_listener)
}

#[cfg(target_os = "linux")]
fn systemd_listeners() -> Result<Option<ProtocolListeners>, Box<dyn std::error::Error>> {
    use libsystemd::activation::{IsType as _, receive_descriptors_with_names};

    let descriptors = receive_descriptors_with_names(true)?;
    if descriptors.is_empty() {
        return Ok(None);
    }

    let max_fds = Protocol::ALL.len();
    if descriptors.len() > max_fds {
        return Err(format!(
            "Expected at most {max_fds} systemd socket fds ({}), got {}",
            supported_protocol_names(),
            descriptors.len()
        )
        .into());
    }

    let mut listeners = ProtocolListeners::new();
    for (fd, name) in descriptors {
        let proto = resolve_systemd_protocol(&name)?;
        if !fd.is_unix() {
            return Err(format!(
                "Expected Unix-domain socket for systemd fd '{name}' (protocol '{}')",
                proto.name()
            )
            .into());
        }
        let raw_fd = fd.into_raw_fd();
        // SAFETY: `receive_descriptors_with_names` validated and transferred
        // ownership of this `PF_UNIX` file descriptor.
        let listener = unsafe { unix_listener_from_raw_fd(raw_fd) }?;
        if listeners.insert(proto, listener).is_some() {
            return Err(format!(
                "Duplicate systemd socket protocol '{}' in LISTEN_FDNAMES",
                proto.name()
            )
            .into());
        }
    }

    Ok(Some(listeners))
}

#[cfg(target_os = "macos")]
fn launchd_listeners() -> Result<Option<ProtocolListeners>, Box<dyn std::error::Error>> {
    let mut listeners = ProtocolListeners::new();

    for &proto in Protocol::ALL {
        let fds = match raunch::activate_socket(proto.name()) {
            Ok(fds) => fds,
            Err(raunch::Error::NotManaged | raunch::Error::NotInPlist) => continue,
            Err(err) => {
                return Err(format!(
                    "Failed to activate launchd socket '{}': {err}",
                    proto.name()
                )
                .into());
            }
        };

        let [raw_fd] = *fds.as_slice() else {
            return Err(format!(
                "Expected exactly 1 launchd socket fd for '{}', got {}",
                proto.name(),
                fds.len()
            )
            .into());
        };

        // SAFETY: `raunch::activate_socket` returned a valid, newly activated
        // file descriptor owned by this process for the named launchd socket.
        let listener = unsafe { unix_listener_from_raw_fd(raw_fd) }?;
        listeners.insert(proto, listener);
    }

    if listeners.is_empty() {
        return Ok(None);
    }

    Ok(Some(listeners))
}

#[cfg(target_os = "linux")]
fn activated_listeners() -> Result<Option<ProtocolListeners>, Box<dyn std::error::Error>> {
    systemd_listeners()
}

#[cfg(target_os = "macos")]
fn activated_listeners() -> Result<Option<ProtocolListeners>, Box<dyn std::error::Error>> {
    launchd_listeners()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn activated_listeners() -> Result<Option<ProtocolListeners>, Box<dyn std::error::Error>> {
    Ok(None)
}

fn select_readers(
    filter: Option<&str>,
) -> Result<Vec<keyroost_transport::ReaderProbe>, Box<dyn std::error::Error>> {
    let filter_lower = filter.map(str::to_lowercase);
    let readers: Vec<_> = keyroost_transport::probe_readers()?
        .into_iter()
        .filter(|reader| reader.has_piv || reader.has_openpgp)
        .filter(|reader| match &filter_lower {
            Some(name) => reader.reader_name.to_lowercase().contains(name),
            None => true,
        })
        .collect();
    if readers.is_empty() {
        return Err("No PC/SC reader found.".into());
    }
    Ok(readers)
}

enum SocketSource {
    Cli(ProtocolSockets),
    Activated(ProtocolListeners),
}

impl SocketSource {
    fn enabled_protocols(&self) -> BTreeSet<Protocol> {
        match self {
            Self::Cli(sockets) => sockets.protocols(),
            Self::Activated(listeners) => listeners.protocols(),
        }
    }
}

fn resolve_socket_source(
    sockets: ProtocolSockets,
) -> Result<SocketSource, Box<dyn std::error::Error>> {
    if !sockets.is_empty() {
        Ok(SocketSource::Cli(sockets))
    } else if let Some(listeners) = activated_listeners()? {
        Ok(SocketSource::Activated(listeners))
    } else {
        Err(
            "Either --ssh-socket, --gpg-socket, --age-socket, or systemd (LISTEN_FDS) / launchd socket activation is required."
                .into(),
        )
    }
}

fn probe_readers(
    readers: &[keyroost_transport::ReaderProbe],
    applet: AppletSelection,
    enabled: &BTreeSet<Protocol>,
    piv_options: &PivOptions,
    openpgp_options: &OpenPgpOptions,
) -> ReaderProbe {
    let supports_piv = enabled.iter().any(|proto| proto.supported_applets().piv);
    let supports_openpgp = enabled
        .iter()
        .any(|proto| proto.supported_applets().openpgp);
    let mut has_piv = readers.iter().any(|reader| reader.has_piv);
    let mut has_openpgp = readers.iter().any(|reader| reader.has_openpgp);

    if piv_options.serial.is_some() {
        has_piv = has_piv
            && smith_agent::probe_piv_card(piv_options).unwrap_or_else(|err| {
                tracing::warn!("failed to probe PIV card serial: {err}");
                false
            });
    }
    if openpgp_options.serial.is_some() {
        has_openpgp = has_openpgp
            && smith_agent::probe_openpgp_card(openpgp_options).unwrap_or_else(|err| {
                tracing::warn!("failed to probe OpenPGP card serial: {err}");
                false
            });
    }

    let piv_has_keys = supports_piv
        && has_piv
        && applet != AppletSelection::OpenPgp
        && smith_agent::probe_piv_identities(piv_options).unwrap_or_else(|err| {
            tracing::warn!("failed to probe PIV identities: {err}");
            false
        });

    let openpgp_has_keys = supports_openpgp
        && has_openpgp
        && applet != AppletSelection::Piv
        && if enabled.contains(&Protocol::Gpg) {
            smith_agent::probe_openpgp_gpg_keys(openpgp_options)
        } else {
            smith_agent::probe_openpgp_identities(openpgp_options)
        }
        .unwrap_or_else(|err| {
            tracing::warn!("failed to probe OpenPGP keys: {err}");
            false
        });

    ReaderProbe {
        piv: AppletProbe {
            present: has_piv,
            has_keys: piv_has_keys,
        },
        openpgp: AppletProbe {
            present: has_openpgp,
            has_keys: openpgp_has_keys,
        },
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = Cli::parse();

    tracing_subscriber::fmt()
        .with_max_level(opts.verbosity)
        .init();

    let pin_cache_strategy =
        resolve_pin_cache(opts.pin_cache, opts.pin_cache_ttl, opts.pin_cache_max_ttl)?;
    let piv_slots = resolve_piv_slots(opts.applet, opts.piv_slots.clone())?;
    if matches!(pin_cache_strategy, PinCacheStrategy::Memory { .. }) {
        harden_process_memory();
    }

    let source = resolve_socket_source(opts.protocol_sockets())?;
    let enabled = source.enabled_protocols();
    let readers = select_readers(opts.reader.as_deref())?;
    let reader_names: Vec<&str> = readers
        .iter()
        .map(|reader| reader.reader_name.as_str())
        .collect();

    let piv_options = PivOptions {
        reader_filter: opts.reader.clone(),
        serial: opts.serial,
        slots: piv_slots.clone(),
    };
    let openpgp_options = OpenPgpOptions {
        reader_filter: opts.reader.clone(),
        serial: opts.serial,
    };

    let probe = probe_readers(
        &readers,
        opts.applet,
        &enabled,
        &piv_options,
        &openpgp_options,
    );

    if let Some(serial) = opts.serial
        && !probe.piv.present
        && !probe.openpgp.present
    {
        return Err(format!("No PC/SC card found with serial {serial} (0x{serial:x}).").into());
    }

    if opts.applet == AppletSelection::Auto && !probe.piv.has_keys && !probe.openpgp.has_keys {
        tracing::warn!(
            readers = ?reader_names,
            "no usable keys found on matching readers; keeping available applets"
        );
    }

    let resolved = resolve_config(opts.applet, opts.connection, &enabled, probe)?;

    tracing::info!(
        readers = ?reader_names,
        reader_filter = ?opts.reader,
        serial = ?opts.serial,
        protocols = ?enabled,
        piv = resolved.use_piv,
        piv_slots = ?piv_slots,
        openpgp = resolved.use_openpgp,
        connection = ?resolved.connection_mode,
        pin_cache = ?opts.pin_cache,
        "resolved agent configuration"
    );

    if resolved.use_piv && resolved.use_openpgp && opts.pin_cache == PinCacheMode::None {
        tracing::info!(
            "both PIV and OpenPGP applets are active in ephemeral mode; consider --pin-cache=memory or --pin-cache=pinentry to avoid repeated PIN prompts when switching applets"
        );
    }

    let agent_options = AgentOptions {
        piv: resolved.use_piv.then_some(piv_options),
        openpgp: resolved.use_openpgp.then_some(openpgp_options),
        pinentry_binary: opts.pinentry,
        connection_mode: resolved.connection_mode,
        idle_timeout: (!opts.idle_timeout.is_zero()).then_some(opts.idle_timeout),
        exit_on_idle: false,
        pin_cache: pin_cache_strategy,
        gpg_version: opts.gpg_version,
    };

    match source {
        SocketSource::Cli(sockets) => {
            smith_agent::run_protocols(sockets, agent_options).await?;
        }
        SocketSource::Activated(listeners) => {
            smith_agent::run_with_listeners(
                listeners,
                AgentOptions {
                    exit_on_idle: true,
                    ..agent_options
                },
            )
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        AppletProbe, AppletSelection, Cli, ConnectionSelection, PinCacheMode, ReaderProbe,
        ResolvedConfig, resolve_config, resolve_pin_cache, resolve_piv_slots,
        resolve_systemd_protocol,
    };
    use clap::Parser;
    use smith_agent::Serial;
    use smith_agent::{ConnectionMode, PinCacheStrategy, PivSlot, Protocol};
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::time::Duration;

    fn protocols(items: &[Protocol]) -> BTreeSet<Protocol> {
        items.iter().copied().collect()
    }

    #[expect(clippy::fn_params_excessive_bools)]
    fn reader_probe(
        has_piv: bool,
        has_openpgp: bool,
        piv_has_keys: bool,
        openpgp_has_keys: bool,
    ) -> ReaderProbe {
        ReaderProbe {
            piv: AppletProbe {
                present: has_piv,
                has_keys: piv_has_keys,
            },
            openpgp: AppletProbe {
                present: has_openpgp,
                has_keys: openpgp_has_keys,
            },
        }
    }

    #[expect(clippy::fn_params_excessive_bools)]
    fn resolve_ssh_only(
        applet: AppletSelection,
        connection: ConnectionSelection,
        has_piv: bool,
        has_openpgp: bool,
        piv_has_keys: bool,
        openpgp_has_keys: bool,
    ) -> Result<ResolvedConfig, String> {
        resolve_config(
            applet,
            connection,
            &protocols(&[Protocol::Ssh]),
            reader_probe(has_piv, has_openpgp, piv_has_keys, openpgp_has_keys),
        )
    }

    #[test]
    fn cli_parses_serial_and_rejects_invalid() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.serial, None);

        let dec = Cli::try_parse_from(["smithd", "--serial", "12345678"]).unwrap();
        assert_eq!(dec.serial, Serial::new(12_345_678));

        let hex = Cli::try_parse_from(["smithd", "--serial=0x37806840"]).unwrap();
        assert_eq!(hex.serial, Serial::new(0x3780_6840));

        let hex_upper =
            Cli::try_parse_from(["smithd", "--serial", "0X0102030405060708090A0B0C0D0E0F10"])
                .unwrap();
        assert_eq!(
            hex_upper.serial,
            Serial::new(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10)
        );

        for invalid in ["", "0", "0x0", "0x", "not-a-serial", "-42"] {
            assert!(
                Cli::try_parse_from(["smithd", "--serial", invalid]).is_err(),
                "expected --serial {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn cli_parses_ssh_gpg_and_age_socket_flags() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.ssh_socket, None);
        assert_eq!(default_cli.gpg_socket, None);
        assert_eq!(default_cli.age_socket, None);
        assert!(default_cli.protocol_sockets().is_empty());

        let ssh_long = Cli::try_parse_from(["smithd", "--ssh-socket", "/tmp/ssh.sock"]).unwrap();
        assert_eq!(ssh_long.ssh_socket, Some(PathBuf::from("/tmp/ssh.sock")));
        assert_eq!(ssh_long.gpg_socket, None);
        assert_eq!(ssh_long.age_socket, None);

        let ssh_alias = Cli::try_parse_from(["smithd", "--socket", "/tmp/legacy.sock"]).unwrap();
        assert_eq!(
            ssh_alias.ssh_socket,
            Some(PathBuf::from("/tmp/legacy.sock"))
        );
        assert_eq!(ssh_alias.gpg_socket, None);
        assert_eq!(ssh_alias.age_socket, None);

        let ssh_short = Cli::try_parse_from(["smithd", "-s", "/tmp/short.sock"]).unwrap();
        assert_eq!(ssh_short.ssh_socket, Some(PathBuf::from("/tmp/short.sock")));
        assert_eq!(ssh_short.gpg_socket, None);
        assert_eq!(ssh_short.age_socket, None);

        let gpg_only = Cli::try_parse_from(["smithd", "--gpg-socket", "/tmp/gpg.sock"]).unwrap();
        assert_eq!(gpg_only.ssh_socket, None);
        assert_eq!(gpg_only.gpg_socket, Some(PathBuf::from("/tmp/gpg.sock")));
        assert_eq!(gpg_only.age_socket, None);

        let age_only = Cli::try_parse_from(["smithd", "--age-socket", "/tmp/age.sock"]).unwrap();
        assert_eq!(age_only.ssh_socket, None);
        assert_eq!(age_only.gpg_socket, None);
        assert_eq!(age_only.age_socket, Some(PathBuf::from("/tmp/age.sock")));
        assert_eq!(
            age_only.protocol_sockets(),
            smith_agent::ProtocolSockets::new().with(Protocol::Age, "/tmp/age.sock")
        );

        let all = Cli::try_parse_from([
            "smithd",
            "--ssh-socket",
            "/tmp/ssh.sock",
            "--gpg-socket",
            "/tmp/gpg.sock",
            "--age-socket",
            "/tmp/age.sock",
        ])
        .unwrap();
        assert_eq!(all.ssh_socket, Some(PathBuf::from("/tmp/ssh.sock")));
        assert_eq!(all.gpg_socket, Some(PathBuf::from("/tmp/gpg.sock")));
        assert_eq!(all.age_socket, Some(PathBuf::from("/tmp/age.sock")));
        assert_eq!(
            all.protocol_sockets(),
            smith_agent::ProtocolSockets::new()
                .with(Protocol::Ssh, "/tmp/ssh.sock")
                .with(Protocol::Gpg, "/tmp/gpg.sock")
                .with(Protocol::Age, "/tmp/age.sock")
        );
    }

    #[test]
    fn cli_parses_gpg_version_and_rejects_invalid() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.gpg_version, None);

        let custom = Cli::try_parse_from(["smithd", "--gpg-version", "2.4.9"]).unwrap();
        assert_eq!(custom.gpg_version.as_deref(), Some("2.4.9"));

        let beta = Cli::try_parse_from(["smithd", "--gpg-version=2.5.1-beta1"]).unwrap();
        assert_eq!(beta.gpg_version.as_deref(), Some("2.5.1-beta1"));

        assert!(Cli::try_parse_from(["smithd", "--gpg-version", "2.4"]).is_err());
        assert!(Cli::try_parse_from(["smithd", "--gpg-version", ""]).is_err());
    }

    #[test]
    fn resolve_systemd_protocol_validates_names() {
        assert_eq!(resolve_systemd_protocol("ssh"), Ok(Protocol::Ssh));
        assert_eq!(resolve_systemd_protocol("SSH"), Ok(Protocol::Ssh));
        assert_eq!(resolve_systemd_protocol("gpg"), Ok(Protocol::Gpg));
        assert_eq!(resolve_systemd_protocol("GPG"), Ok(Protocol::Gpg));
        assert_eq!(resolve_systemd_protocol("age"), Ok(Protocol::Age));
        assert_eq!(resolve_systemd_protocol("AGE"), Ok(Protocol::Age));

        let empty_err = resolve_systemd_protocol("").unwrap_err();
        assert!(empty_err.contains("FileDescriptorName"));
        assert!(empty_err.contains("ssh, gpg, age"));

        let unit_err = resolve_systemd_protocol("smithd.socket").unwrap_err();
        assert!(unit_err.contains("FileDescriptorName"));
        assert!(unit_err.contains("ssh, gpg, age"));

        let other_err = resolve_systemd_protocol("other").unwrap_err();
        assert!(other_err.contains("FileDescriptorName"));
    }

    #[test]
    fn cli_parses_piv_slots_and_rejects_invalid() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.piv_slots, Vec::<PivSlot>::new());

        let cli = Cli::try_parse_from([
            "smithd",
            "--piv-slot",
            "9c,9d",
            "--piv-slot",
            "auth",
            "--piv-slot",
            "retired1,9c",
        ])
        .unwrap();
        assert_eq!(
            cli.piv_slots,
            vec![
                PivSlot::Signature,
                PivSlot::KeyManagement,
                PivSlot::Authentication,
                PivSlot::Retired(1),
                PivSlot::Signature,
            ]
        );

        assert!(Cli::try_parse_from(["smithd", "--piv-slot", "bogus"]).is_err());
    }

    #[test]
    fn resolve_piv_slots_deduplicates_and_rejects_openpgp_applet() {
        assert_eq!(resolve_piv_slots(AppletSelection::Auto, vec![]), Ok(None));
        assert_eq!(
            resolve_piv_slots(AppletSelection::OpenPgp, vec![]),
            Ok(None)
        );
        assert_eq!(
            resolve_piv_slots(
                AppletSelection::Piv,
                vec![
                    PivSlot::Signature,
                    PivSlot::KeyManagement,
                    PivSlot::Signature,
                ]
            ),
            Ok(Some(vec![PivSlot::Signature, PivSlot::KeyManagement]))
        );
        assert_eq!(
            resolve_piv_slots(AppletSelection::Auto, vec![PivSlot::Authentication]),
            Ok(Some(vec![PivSlot::Authentication]))
        );
        assert_eq!(
            resolve_piv_slots(AppletSelection::Both, vec![PivSlot::Retired(2)]),
            Ok(Some(vec![PivSlot::Retired(2)]))
        );

        let err =
            resolve_piv_slots(AppletSelection::OpenPgp, vec![PivSlot::Authentication]).unwrap_err();
        assert!(err.contains("--piv-slot"));
        assert!(err.contains("--applet=openpgp"));
    }

    #[test]
    fn cli_defaults_applet_connection_and_pin_cache() {
        let cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(cli.applet, AppletSelection::Auto);
        assert_eq!(cli.connection, ConnectionSelection::Auto);
        assert_eq!(cli.idle_timeout, Duration::from_mins(30));
        assert_eq!(cli.pin_cache, PinCacheMode::None);
        assert_eq!(cli.pin_cache_ttl, Duration::from_mins(10));
        assert_eq!(cli.pin_cache_max_ttl, Duration::ZERO);
    }

    #[test]
    fn cli_parses_idle_timeout_options() {
        let default_cli = Cli::try_parse_from(["smithd"]).unwrap();
        assert_eq!(default_cli.idle_timeout, Duration::from_mins(30));

        let five_min = Cli::try_parse_from(["smithd", "--idle-timeout", "5m"]).unwrap();
        assert_eq!(five_min.idle_timeout, Duration::from_secs(300));

        let disabled = Cli::try_parse_from(["smithd", "--idle-timeout", "0"]).unwrap();
        assert!(disabled.idle_timeout.is_zero());
        assert_eq!(
            (!disabled.idle_timeout.is_zero()).then_some(disabled.idle_timeout),
            None
        );

        let bare_secs = Cli::try_parse_from(["smithd", "--idle-timeout", "45"]).unwrap();
        assert_eq!(bare_secs.idle_timeout, Duration::from_secs(45));

        let one_hour = Cli::try_parse_from(["smithd", "--idle-timeout", "1h"]).unwrap();
        assert_eq!(one_hour.idle_timeout, Duration::from_secs(3600));

        assert!(Cli::try_parse_from(["smithd", "--idle-timeout", "bogus"]).is_err());
    }

    #[test]
    fn cli_parses_explicit_pin_cache_options() {
        let cli = Cli::try_parse_from([
            "smithd",
            "--pin-cache=memory",
            "--pin-cache-ttl=30s",
            "--pin-cache-max-ttl=1h",
        ])
        .unwrap();
        assert_eq!(cli.pin_cache, PinCacheMode::Memory);
        assert_eq!(cli.pin_cache_ttl, Duration::from_secs(30));
        assert_eq!(cli.pin_cache_max_ttl, Duration::from_hours(1));

        let pinentry_cli = Cli::try_parse_from(["smithd", "--pin-cache=pinentry"]).unwrap();
        assert_eq!(pinentry_cli.pin_cache, PinCacheMode::Pinentry);
    }

    #[test]
    fn resolve_pin_cache_validates_ttl_and_max_ttl() {
        assert_eq!(
            resolve_pin_cache(PinCacheMode::None, Duration::ZERO, Duration::ZERO),
            Ok(PinCacheStrategy::None)
        );
        assert_eq!(
            resolve_pin_cache(PinCacheMode::Pinentry, Duration::ZERO, Duration::ZERO),
            Ok(PinCacheStrategy::Pinentry)
        );
        assert!(resolve_pin_cache(PinCacheMode::Memory, Duration::ZERO, Duration::ZERO).is_err());
        assert_eq!(
            resolve_pin_cache(
                PinCacheMode::Memory,
                Duration::from_mins(10),
                Duration::ZERO,
            ),
            Ok(PinCacheStrategy::Memory {
                ttl: Duration::from_mins(10),
                max_ttl: None,
            })
        );
        assert_eq!(
            resolve_pin_cache(
                PinCacheMode::Memory,
                Duration::from_mins(5),
                Duration::from_hours(1),
            ),
            Ok(PinCacheStrategy::Memory {
                ttl: Duration::from_mins(5),
                max_ttl: Some(Duration::from_hours(1)),
            })
        );
    }

    #[test]
    fn cli_parses_all_applet_and_connection_variants() {
        for (applet_arg, expected_applet) in [
            ("auto", AppletSelection::Auto),
            ("piv", AppletSelection::Piv),
            ("openpgp", AppletSelection::OpenPgp),
            ("both", AppletSelection::Both),
        ] {
            for (conn_arg, expected_conn) in [
                ("auto", ConnectionSelection::Auto),
                ("persistent", ConnectionSelection::Persistent),
                ("ephemeral", ConnectionSelection::Ephemeral),
            ] {
                let cli = Cli::try_parse_from([
                    "smithd",
                    "--applet",
                    applet_arg,
                    "--connection",
                    conn_arg,
                ])
                .unwrap();
                assert_eq!(cli.applet, expected_applet);
                assert_eq!(cli.connection, expected_conn);
            }
        }
    }

    #[test]
    fn explicit_piv_selection() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                true,
                true,
                false,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Piv,
                ConnectionSelection::Persistent,
                true,
                false,
                false,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Piv,
                ConnectionSelection::Ephemeral,
                true,
                true,
                true,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        let err = resolve_ssh_only(
            AppletSelection::Piv,
            ConnectionSelection::Auto,
            false,
            true,
            false,
            true,
        )
        .unwrap_err();
        assert!(err.contains("--applet=piv"));
    }

    #[test]
    fn explicit_openpgp_selection() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                true,
                true,
                true,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::OpenPgp,
                ConnectionSelection::Persistent,
                false,
                true,
                false,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::OpenPgp,
                ConnectionSelection::Ephemeral,
                true,
                true,
                true,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        let err = resolve_ssh_only(
            AppletSelection::OpenPgp,
            ConnectionSelection::Auto,
            true,
            false,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.contains("--applet=openpgp"));
    }

    #[test]
    fn explicit_both_selection() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Both,
                ConnectionSelection::Auto,
                true,
                true,
                true,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Both,
                ConnectionSelection::Ephemeral,
                true,
                true,
                false,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        let persistent_err = resolve_ssh_only(
            AppletSelection::Both,
            ConnectionSelection::Persistent,
            true,
            true,
            true,
            true,
        )
        .unwrap_err();
        assert!(persistent_err.contains("PIN verification"));
        assert!(persistent_err.contains("--applet=piv"));
        assert!(persistent_err.contains("--applet=openpgp"));
        assert!(persistent_err.contains("--connection=ephemeral"));

        for (has_piv, has_openpgp) in [(false, true), (true, false), (false, false)] {
            let err = resolve_ssh_only(
                AppletSelection::Both,
                ConnectionSelection::Auto,
                has_piv,
                has_openpgp,
                has_piv,
                has_openpgp,
            )
            .unwrap_err();
            assert!(err.contains("--applet=both"));
        }
    }

    #[test]
    fn auto_applet_selects_only_piv_when_only_piv_has_identities() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                true,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                true,
                true,
                true,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Ephemeral,
                true,
                true,
                true,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
    }

    #[test]
    fn auto_applet_selects_only_openpgp_when_only_openpgp_has_identities() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                false,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                true,
                true,
                false,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Ephemeral,
                true,
                true,
                false,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
    }

    #[test]
    fn auto_applet_selects_both_when_both_have_identities() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                true,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Ephemeral,
                true,
                true,
                true,
                true,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        let err = resolve_ssh_only(
            AppletSelection::Auto,
            ConnectionSelection::Persistent,
            true,
            true,
            true,
            true,
        )
        .unwrap_err();
        assert!(err.contains("PIN verification"));
        assert!(err.contains("--connection=ephemeral"));
    }

    #[test]
    fn auto_applet_keeps_both_when_neither_has_identities() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                false,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                true,
                true,
                false,
                false,
            )
            .is_err()
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Ephemeral,
                true,
                true,
                false,
                false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
    }

    #[test]
    fn auto_applet_keeps_single_present_applet_when_neither_has_identities() {
        for (has_piv, has_openpgp) in [(true, false), (false, true)] {
            for (connection, expected_mode) in [
                (ConnectionSelection::Auto, ConnectionMode::Persistent),
                (ConnectionSelection::Persistent, ConnectionMode::Persistent),
                (ConnectionSelection::Ephemeral, ConnectionMode::Ephemeral),
            ] {
                assert_eq!(
                    resolve_ssh_only(
                        AppletSelection::Auto,
                        connection,
                        has_piv,
                        has_openpgp,
                        false,
                        false,
                    ),
                    Ok(ResolvedConfig {
                        use_piv: has_piv,
                        use_openpgp: has_openpgp,
                        connection_mode: expected_mode,
                    })
                );
            }
        }
    }

    #[test]
    fn auto_applet_errors_when_no_applets_present() {
        assert!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                false,
                false,
                false,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_config_errors_when_no_protocol_enabled() {
        let err = resolve_config(
            AppletSelection::Auto,
            ConnectionSelection::Auto,
            &BTreeSet::new(),
            reader_probe(true, true, true, true),
        )
        .unwrap_err();
        assert!(err.contains("ssh") && err.contains("gpg") && err.contains("age"));
    }

    #[test]
    fn resolve_config_gpg_only_matrix() {
        let gpg_only = protocols(&[Protocol::Gpg]);
        // GPG-only + --applet=piv is always rejected.
        assert!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &gpg_only,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );

        // GPG-only + Auto requires OpenPGP.
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &gpg_only,
                reader_probe(true, false, true, false),
            )
            .is_err()
        );

        // GPG-only + Auto enables only OpenPGP (never PIV, even if PIV has identities) -> Persistent.
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &gpg_only,
                reader_probe(true, true, true, true),
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        // GPG-only + OpenPGP -> Persistent.
        assert_eq!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &gpg_only,
                reader_probe(false, true, false, false),
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
    }

    #[test]
    fn resolve_config_dual_protocol_matrix() {
        let dual = protocols(&[Protocol::Ssh, Protocol::Gpg]);
        // SSH + GPG + --applet=piv is rejected.
        assert!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &dual,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );

        // SSH + GPG + Auto without OpenPGP is rejected.
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &dual,
                reader_probe(true, false, true, false),
            )
            .is_err()
        );

        // SSH + GPG + Auto when PIV has no identities -> OpenPGP-only, Persistent!
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &dual,
                reader_probe(true, true, false, true),
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        // SSH + GPG + Auto when PIV has identities -> both PIV and OpenPGP, Ephemeral!
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &dual,
                reader_probe(true, true, true, true),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        // SSH + GPG + Auto with PIV identities + Persistent -> error.
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                &dual,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );

        // SSH + GPG + OpenPGP -> OpenPGP-only, Persistent!
        assert_eq!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &dual,
                reader_probe(true, true, true, true),
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
    }

    #[test]
    fn resolve_config_age_only_matrix() {
        let age_only = protocols(&[Protocol::Age]);

        // Age-only + --applet=openpgp is always rejected.
        assert!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &age_only,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );

        // Age-only + Auto requires PIV.
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_only,
                reader_probe(false, true, false, true),
            )
            .is_err()
        );

        // Age-only + Auto enables only PIV (never OpenPGP, even if OpenPGP has keys) -> Persistent.
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_only,
                reader_probe(true, true, false, true),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        // Age-only + Piv -> Persistent.
        assert_eq!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &age_only,
                reader_probe(true, false, false, false),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
    }

    #[test]
    fn resolve_config_age_with_ssh_and_gpg_matrix() {
        let ssh_age = protocols(&[Protocol::Ssh, Protocol::Age]);

        // SSH + Age + --applet=openpgp is rejected.
        assert!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &ssh_age,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );

        // SSH + Age + Auto when OpenPGP has no keys -> PIV-only, Persistent.
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_age,
                reader_probe(true, true, true, false),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        // SSH + Age + Auto when OpenPGP has keys -> both PIV and OpenPGP, Ephemeral.
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_age,
                reader_probe(true, true, false, true),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        // Age + GPG + Auto requires both PIV and OpenPGP -> Ephemeral.
        let age_gpg = protocols(&[Protocol::Age, Protocol::Gpg]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_gpg,
                reader_probe(true, true, false, false),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        // Age + GPG + --applet=piv is rejected.
        assert!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &age_gpg,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );

        // Age + GPG + --applet=openpgp is rejected.
        assert!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &age_gpg,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );

        // Age + GPG + Auto without PIV is rejected.
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_gpg,
                reader_probe(false, true, false, true),
            )
            .is_err()
        );

        // Age + GPG + Persistent is rejected.
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                &age_gpg,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn harden_process_memory_disables_core_dumps() {
        super::harden_process_memory();

        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` points to writable stack storage for `libc::rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()) };
        assert_eq!(rc, 0, "getrlimit(RLIMIT_CORE) failed");
        // SAFETY: `getrlimit` succeeded and initialized `limit`.
        let limit = unsafe { limit.assume_init() };
        assert_eq!(limit.rlim_cur, 0);
        assert_eq!(limit.rlim_max, 0);
    }
}
