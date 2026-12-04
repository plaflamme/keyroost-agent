use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;

use clap::{Args, Parser, ValueEnum};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum StateMachine {
    #[value(name = "recipient-v1")]
    RecipientV1,
    #[value(name = "identity-v1")]
    IdentityV1,
}

impl StateMachine {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RecipientV1 => "recipient-v1",
            Self::IdentityV1 => "identity-v1",
        }
    }
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
struct ModeArgs {
    /// Run as an age plugin state machine (`recipient-v1` or `identity-v1`).
    #[arg(long, value_enum, value_name = "STATE_MACHINE")]
    age_plugin: Option<StateMachine>,

    /// List available smart-card age recipients.
    #[arg(long)]
    list: bool,

    /// List all smart-card age recipients including unconfigured/additional slots.
    #[arg(long)]
    list_all: bool,

    /// Print smart-card age identity string(s).
    #[arg(long)]
    identity: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "age-plugin-smith-agent",
    version,
    about = "Thin age plugin CLI proxy for smithd"
)]
struct Cli {
    #[command(flatten)]
    mode: ModeArgs,

    /// Optional card serial filter for `--identity`.
    #[arg(
        long,
        value_name = "SERIAL",
        conflicts_with_all = ["age_plugin", "list", "list_all"],
        value_parser = validate_header_value
    )]
    serial: Option<String>,

    /// Optional card slot filter for `--identity`.
    #[arg(
        long,
        value_name = "SLOT",
        conflicts_with_all = ["age_plugin", "list", "list_all"],
        value_parser = validate_header_value
    )]
    slot: Option<String>,

    /// Path to the smithd age Unix socket [env: `SMITH_AGE_SOCK`].
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
}

fn validate_header_value(value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err("value must not be empty".to_string());
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("value must not contain whitespace or control characters".to_string());
    }
    Ok(value.to_string())
}

fn build_identity_header(serial: Option<&str>, slot: Option<&str>) -> Result<String, String> {
    let mut header = String::from("identity");
    if let Some(serial) = serial {
        validate_header_value(serial)?;
        header.push_str(" serial=");
        header.push_str(serial);
    }
    if let Some(slot) = slot {
        validate_header_value(slot)?;
        header.push_str(" slot=");
        header.push_str(slot);
    }
    header.push('\n');
    Ok(header)
}

fn resolve_socket_path(cli_socket: Option<&Path>) -> Result<PathBuf, String> {
    resolve_socket_path_with(cli_socket, |key| env::var_os(key))
}

fn resolve_socket_path_with<F>(cli_socket: Option<&Path>, env_lookup: F) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(path) = cli_socket {
        if path.as_os_str().is_empty() {
            return Err("--socket path must not be empty".to_string());
        }
        return Ok(path.to_path_buf());
    }

    if let Some(sock) = env_lookup("SMITH_AGE_SOCK")
        && !sock.is_empty()
    {
        return Ok(PathBuf::from(sock));
    }

    #[cfg(target_os = "macos")]
    {
        let home = env_lookup("HOME").filter(|v| !v.is_empty()).ok_or_else(|| {
            "HOME environment variable is unset or empty; cannot determine default socket path (set --socket or SMITH_AGE_SOCK)".to_string()
        })?;
        Ok(PathBuf::from(home).join("smithd").join("age.socket"))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let runtime_dir = env_lookup("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "XDG_RUNTIME_DIR environment variable is unset or empty; cannot determine default socket path (set --socket or SMITH_AGE_SOCK)".to_string()
            })?;
        Ok(PathBuf::from(runtime_dir).join("smithd").join("age.socket"))
    }
}

fn copy_streaming<R: Read, W: Write>(mut reader: R, mut writer: W) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                writer.write_all(&buf[..n])?;
                writer.flush()?;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

fn run_bidirectional<R: Read + Send + 'static, W: Write>(
    stream: UnixStream,
    header: &str,
    input: R,
    output: W,
) -> io::Result<()> {
    let mut writer = stream.try_clone()?;
    writer.write_all(header.as_bytes())?;
    writer.flush()?;

    // Detach the stdin -> socket copy thread so we do not block on stdin after
    // the server closes the socket (age/rage may wait for the plugin to exit
    // before closing stdin). Use explicit read/write+flush rather than
    // io::copy so Linux splice() does not hold pipe->mutex while blocking.
    thread::spawn(move || {
        let _ = copy_streaming(input, &mut writer);
        let _ = writer.shutdown(Shutdown::Write);
    });

    copy_streaming(stream, output)
}

fn run_query<W: Write>(mut stream: UnixStream, header: &str, output: W) -> io::Result<()> {
    stream.write_all(header.as_bytes())?;
    stream.flush()?;
    stream.shutdown(Shutdown::Write)?;
    copy_streaming(stream, output)
}

fn execute_cli(cli: &Cli) -> Result<(), String> {
    let socket_path = resolve_socket_path(cli.socket.as_deref())?;
    let stream = UnixStream::connect(&socket_path).map_err(|err| {
        format!(
            "failed to connect to smithd age socket at {}: {err}",
            socket_path.display()
        )
    })?;

    if let Some(state_machine) = cli.mode.age_plugin {
        let header = format!("{}\n", state_machine.as_str());
        let stdin = io::stdin();
        let stdout = io::stdout().lock();
        run_bidirectional(stream, &header, stdin, stdout)
            .map_err(|err| format!("plugin proxy I/O error: {err}"))
    } else {
        let header = if cli.mode.list {
            "list\n".to_string()
        } else if cli.mode.list_all {
            "list all\n".to_string()
        } else if cli.mode.identity {
            build_identity_header(cli.serial.as_deref(), cli.slot.as_deref())?
        } else {
            return Err("no operation mode selected".to_string());
        };

        let stdout = io::stdout().lock();
        run_query(stream, &header, stdout).map_err(|err| format!("query proxy I/O error: {err}"))
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(err) = execute_cli(&cli) {
        eprintln!("age-plugin-smith-agent: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_socket_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time after unix epoch")
            .as_nanos();
        env::temp_dir().join(format!(
            "age-plugin-smith-agent-{name}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    struct SocketGuard(PathBuf);

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn cli_parses_age_plugin_modes() {
        let recipient =
            Cli::try_parse_from(["age-plugin-smith-agent", "--age-plugin", "recipient-v1"])
                .expect("recipient-v1 should parse");
        assert_eq!(recipient.mode.age_plugin, Some(StateMachine::RecipientV1));

        let identity =
            Cli::try_parse_from(["age-plugin-smith-agent", "--age-plugin", "identity-v1"])
                .expect("identity-v1 should parse");
        assert_eq!(identity.mode.age_plugin, Some(StateMachine::IdentityV1));
    }

    #[test]
    fn cli_rejects_invalid_age_plugin_state_machine() {
        let err = Cli::try_parse_from(["age-plugin-smith-agent", "--age-plugin", "invalid-v1"])
            .expect_err("invalid state machine should fail");
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn cli_parses_query_modes_and_identity_filters() {
        let list = Cli::try_parse_from(["age-plugin-smith-agent", "--list"]).unwrap();
        assert!(list.mode.list);

        let list_all = Cli::try_parse_from(["age-plugin-smith-agent", "--list-all"]).unwrap();
        assert!(list_all.mode.list_all);

        let identity = Cli::try_parse_from([
            "age-plugin-smith-agent",
            "--identity",
            "--serial",
            "12345678",
            "--slot",
            "9a",
            "--socket",
            "/tmp/custom.sock",
        ])
        .unwrap();
        assert!(identity.mode.identity);
        assert_eq!(identity.serial.as_deref(), Some("12345678"));
        assert_eq!(identity.slot.as_deref(), Some("9a"));
        assert_eq!(
            identity.socket.as_deref(),
            Some(Path::new("/tmp/custom.sock"))
        );
    }

    #[test]
    fn cli_enforces_mode_presence_and_mutual_exclusion() {
        let missing =
            Cli::try_parse_from(["age-plugin-smith-agent"]).expect_err("missing mode should fail");
        assert_eq!(
            missing.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );

        let conflict = Cli::try_parse_from(["age-plugin-smith-agent", "--list", "--identity"])
            .expect_err("conflicting modes should fail");
        assert_eq!(conflict.kind(), clap::error::ErrorKind::ArgumentConflict);

        let stray_filter =
            Cli::try_parse_from(["age-plugin-smith-agent", "--list", "--serial", "12345"])
                .expect_err("--serial without --identity should fail");
        assert_eq!(
            stray_filter.kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn cli_rejects_whitespace_and_newlines_in_serial_and_slot() {
        for bad in ["", "12 34", "12\n34", "12\r\n34", "12\t34", "12\x0034"] {
            let err =
                Cli::try_parse_from(["age-plugin-smith-agent", "--identity", "--serial", bad])
                    .expect_err("invalid serial should fail");
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);

            let err = Cli::try_parse_from(["age-plugin-smith-agent", "--identity", "--slot", bad])
                .expect_err("invalid slot should fail");
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        }
    }

    #[test]
    fn socket_path_precedence_and_defaults() {
        let cli_path = Path::new("/tmp/cli.socket");
        let resolved = resolve_socket_path_with(Some(cli_path), |key| match key {
            "SMITH_AGE_SOCK" => Some(OsString::from("/tmp/env.socket")),
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HOME" => Some(OsString::from("/Users/alice")),
            _ => None,
        })
        .unwrap();
        assert_eq!(resolved, PathBuf::from("/tmp/cli.socket"));

        let resolved = resolve_socket_path_with(None, |key| match key {
            "SMITH_AGE_SOCK" => Some(OsString::from("/tmp/env.socket")),
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HOME" => Some(OsString::from("/Users/alice")),
            _ => None,
        })
        .unwrap();
        assert_eq!(resolved, PathBuf::from("/tmp/env.socket"));

        let resolved = resolve_socket_path_with(None, |key| match key {
            "SMITH_AGE_SOCK" => Some(OsString::from("")),
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HOME" => Some(OsString::from("/Users/alice")),
            _ => None,
        })
        .unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(resolved, PathBuf::from("/Users/alice/smithd/age.socket"));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(resolved, PathBuf::from("/run/user/1000/smithd/age.socket"));

        let empty_cli_err = resolve_socket_path_with(Some(Path::new("")), |_| None)
            .expect_err("empty --socket should fail");
        assert!(empty_cli_err.contains("--socket"));

        let missing_env_err = resolve_socket_path_with(None, |_| None)
            .expect_err("missing default env var should fail");
        #[cfg(target_os = "macos")]
        assert!(missing_env_err.contains("HOME"));
        #[cfg(not(target_os = "macos"))]
        assert!(missing_env_err.contains("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn bidirectional_proxy_streams_and_propagates_eof() {
        for state_machine in [StateMachine::RecipientV1, StateMachine::IdentityV1] {
            let sock_path = temp_socket_path(state_machine.as_str());
            let _guard = SocketGuard(sock_path.clone());
            let listener = UnixListener::bind(&sock_path).unwrap();

            let expected_header = format!("{}\n", state_machine.as_str());
            let server_handle = thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut received = String::new();
                conn.read_to_string(&mut received).unwrap();
                assert_eq!(
                    received,
                    format!("{expected_header}-> add-recipient age1example\n-> done\n")
                );
                conn.write_all(b"-> ok\n\n").unwrap();
                conn.flush().unwrap();
            });

            let stream = UnixStream::connect(&sock_path).unwrap();
            let input = Cursor::new(b"-> add-recipient age1example\n-> done\n".to_vec());
            let mut output = Vec::new();
            run_bidirectional(
                stream,
                &format!("{}\n", state_machine.as_str()),
                input,
                &mut output,
            )
            .unwrap();

            server_handle.join().unwrap();
            assert_eq!(output, b"-> ok\n\n");
        }
    }

    #[test]
    fn query_proxy_sends_headers_and_forwards_stdout() {
        let cases = [
            ("list\n".to_string(), b"age1first\nage1second\n".as_slice()),
            (
                "list all\n".to_string(),
                b"age1first\nage1extra\n".as_slice(),
            ),
            (
                build_identity_header(None, None).unwrap(),
                b"AGE-PLUGIN-SMITH-AGENT-1...\n".as_slice(),
            ),
            (
                build_identity_header(Some("123456"), None).unwrap(),
                b"AGE-PLUGIN-SMITH-AGENT-1SERIAL...\n".as_slice(),
            ),
            (
                build_identity_header(None, Some("9a")).unwrap(),
                b"AGE-PLUGIN-SMITH-AGENT-1SLOT...\n".as_slice(),
            ),
            (
                build_identity_header(Some("123456"), Some("9a")).unwrap(),
                b"AGE-PLUGIN-SMITH-AGENT-1BOTH...\n".as_slice(),
            ),
        ];

        for (idx, (header, response)) in cases.into_iter().enumerate() {
            let sock_path = temp_socket_path(&format!("query-{idx}"));
            let _guard = SocketGuard(sock_path.clone());
            let listener = UnixListener::bind(&sock_path).unwrap();

            let expected_header = header.clone();
            let server_handle = thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut received = String::new();
                conn.read_to_string(&mut received).unwrap();
                assert_eq!(received, expected_header);
                conn.write_all(response).unwrap();
                conn.flush().unwrap();
            });

            let stream = UnixStream::connect(&sock_path).unwrap();
            let mut output = Vec::new();
            run_query(stream, &header, &mut output).unwrap();

            server_handle.join().unwrap();
            assert_eq!(output, response);
        }
    }
}
