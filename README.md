<h1 align="center"> smith-agent </h1>

<p align="center">
  <img src="docs/logo.svg" alt="smith-agent logo" width="220" />
</p>

<p align="center">
  <a href="https://github.com/plaflamme/smith-agent/actions/workflows/check.yaml"><img src="https://github.com/plaflamme/smith-agent/actions/workflows/check.yaml/badge.svg" alt="check" /></a>
  <a href="https://plaflamme.github.io/smith-agent/rustdoc/index.html"><img src="https://img.shields.io/badge/docs-rustdoc-blue" alt="rustdoc" /></a>
</p>

`smith-agent` (`smithd`) implements the SSH (`ssh-agent`), GPG (`gpg-agent`), and `age` (`age-plugin-smith-agent`) protocols on PIV and OpenPGP smart card applets. It can serve SSH, GPG, and `age` at the same time.

## Features

- **SSH (`ssh-agent`)**:
  - **PIV**: Exposes slots `9A`, `9C`, `9E`, and retired slots `82` to `95` by default. Use `--piv-slot` to select specific slots, including `9D`.
  - **OpenPGP**: Exposes the `AUT` and `SIG` slots.
- **GPG (`gpg-agent`)**:
  - **OpenPGP**: Exposes `SIG` (`OPENPGP.1`), `DEC` (`OPENPGP.2`), and `AUT` (`OPENPGP.3`) for key discovery, signing (RSA, ECDSA, EdDSA), and decryption (RSA, ECDH).
- **age**:
  - **PIV**: Implements C2SP `p256tagv2` (`age1tag1...` recipients and `AGE-PLUGIN-SMITH-AGENT-1...` identities) on PIV retired slots (`82` to `95`).
  - **Shared card access**: Shares the PIV card with `ssh-agent` without PC/SC sharing violations.
  - **PIN prompts**: Uses the `pinentry` binary and PIN cache configured in `smithd`.
- **PIN prompts**: Prompts for smart card PINs through `pinentry`.
- **Service managers**: Supports Linux (`systemd`), macOS (`launchd`), and standalone socket binding.
- **Smart card connection modes**: Supports persistent single-applet sessions using on-card PIN state, or ephemeral sessions for card sharing and dual-applet use.
- **Opt-in PIN caching**: Disabled by default (`none`), with optional in-memory TTL caching (`memory`) or external `pinentry` keyring caching (`pinentry`).

## Getting Started

### Standalone CLI

`smithd` normally runs as a `systemd` or `launchd` unit. You can also run it as a standalone application with Nix or Cargo:

```bash
# SSH agent only:
nix run github:plaflamme/smith-agent -- --ssh-socket /tmp/smithd-ssh.sock

# GPG agent only:
nix run github:plaflamme/smith-agent -- --gpg-socket "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent"

# age plugin agent only:
nix run github:plaflamme/smith-agent -- --age-socket "$XDG_RUNTIME_DIR/smithd/age.socket"

# SSH, GPG, and age together:
nix run github:plaflamme/smith-agent -- \
  --ssh-socket /tmp/smithd-ssh.sock \
  --gpg-socket "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent" \
  --age-socket "$XDG_RUNTIME_DIR/smithd/age.socket"
```

### NixOS / Home Manager

Enable `services.smith-agent` in Home Manager to install `smithd`, set `SSH_AUTH_SOCK`, and run the background service:

```nix
{
  inputs = {
    smith-agent.url = "github:plaflamme/smith-agent";
  };
  outputs = { smith-agent, ... }: {
    homeConfigurations.my-user = {
      imports = [
        smith-agent.homeModules.smith-agent
      ];
      services.smith-agent = {
        enable = true;
        # SSH is enabled by default. Enable GPG or age to serve their sockets:
        # gpg.enable = true;
        # age.enable = true;
        # age.socket = "smithd/age.socket";
        # Optional: filter PC/SC reader by case-insensitive substring:
        # reader = "YubiKey";
        # Optional: pin to a specific smart card serial (decimal or 0x-prefixed hex):
        # serial = "12345678";
      };
    };
  };
}
```

See the [Home Manager module options](https://plaflamme.github.io/smith-agent/options.html) for all settings.

On macOS, `ssh.socket`, `gpg.socket`, and `age.socket` resolve relative to `home.homeDirectory` unless you give an absolute path. Set `pinentry.package = pkgs.pinentry_mac` for native PIN dialogs. To match GnuPG's default macOS socket path, set `gpg.socket = ".gnupg/S.gpg-agent"`. When `age.enable = true`, `age.socket` defaults to `"smithd/age.socket"`. If you set a custom `age.socket`, Home Manager exports `SMITH_AGE_SOCK` to that path.

### GnuPG Setup

When you enable GPG, `smithd` listens on `$XDG_RUNTIME_DIR/gnupg/S.gpg-agent` on Linux or `~/gnupg/S.gpg-agent` on macOS by default. On macOS, check the expected path with `gpgconf --list-dirs agent-socket` and configure `gpg.socket` or `--gpg-socket` to match it.

1. Import your public key so GnuPG can map keygrips to smart card slots:

   ```bash
   gpg --import public-key.asc
   ```

2. Test key discovery, signing, and decryption:

   ```bash
   gpg --list-secret-keys --with-keygrip
   echo "hello" | gpg --detach-sign --armor
   echo "secret" | gpg --encrypt --armor -r <KEY_ID> | gpg --decrypt
   ```

### age Setup

When you enable `age`, `smithd` listens on `$XDG_RUNTIME_DIR/smithd/age.socket` on Linux or `~/smithd/age.socket` on macOS by default. The `age-plugin-smith-agent` binary is a thin proxy that connects `age` or `rage` to `smithd`. It finds the socket in this order:

1. The `--socket <PATH>` CLI flag.
2. The `SMITH_AGE_SOCK` environment variable.
3. The default path (`$XDG_RUNTIME_DIR/smithd/age.socket` on Linux or `~/smithd/age.socket` on macOS).

`age` support uses C2SP `p256tagv2` (`age1tag1...` recipients and `AGE-PLUGIN-SMITH-AGENT-1...` identities) on PIV retired slots (`82` to `95`). PIN prompts use the `pinentry` binary and PIN cache configured in `smithd`. Because `smithd` manages the smart card connection, `age` shares the PIV card with `ssh-agent` without PC/SC sharing violations.

1. List available `age1tag1...` recipients on PIV retired slots, or include all PIV slots:

   ```bash
   age-plugin-smith-agent --list
   age-plugin-smith-agent --list-all
   ```

2. Export an `AGE-PLUGIN-SMITH-AGENT-1...` identity file, optionally filtered by card serial or retired slot (`82` to `95`):

   ```bash
   age-plugin-smith-agent --identity > identity.txt
   age-plugin-smith-agent --identity --serial 12345678 --slot 82 > identity.txt
   ```

3. Encrypt a file to a recipient string or to an exported identity file:

   ```bash
   age -r age1tag1... -o secret.age plain.txt
   age -e -i identity.txt -o secret.age plain.txt
   ```

4. Decrypt the file with `age` or `rage`:

   ```bash
   age -d -i identity.txt secret.age
   rage -d -i identity.txt secret.age
   ```

## Connections and PIN Caching

Switching between PIV and OpenPGP applets or closing a PC/SC session clears the smart card's internal PIN state. `smithd` provides two connection modes (`--connection` / `services.smith-agent.connection`):

- **`persistent`**: Keeps one PC/SC session open across requests so the smart card stays unlocked. This mode supports one active applet at a time, including SSH and GPG together on OpenPGP. While open, other PC/SC tools like `ykman` cannot access the card. `smithd` releases the session after `--idle-timeout` (default `30m`), or immediately after `ssh-add -D` or `gpg-connect-agent reloadagent /bye`.
- **`ephemeral`**: Opens and closes a PC/SC session for each operation. Use this mode when both PIV and OpenPGP applets are active, or when you share the card with other tools. Each session resets card PIN state, so enable PIN caching (see below) to avoid repeated prompts.
- **`auto` (default)**: Probes the card at startup. It selects `persistent` when one applet has usable keys, and `ephemeral` when both PIV and OpenPGP have usable keys.

### PIN Caching

PIN caching stores your smart card PIN between operations so you do not have to enter it on every request. By default, `smithd` disables PIN caching (`--pin-cache=none`).

| Mode | Storage | Trade-offs | Best use case |
| --- | --- | --- | --- |
| `none` (default) | Card state only | Prompts on every operation in `ephemeral` mode | Single-applet `persistent` mode, or maximum security |
| `memory` | Encrypted in process RAM (AES-256-GCM) | Cleared on exit, idle, or lock | `ephemeral` mode, multi-applet |
| `pinentry` | Instructs `pinentry` [to allow external caches](https://gorbe.io/posts/gnupg/pinentry/documentation/#passphrase-caching) | Persists on disk and is accessible to desktop session processes | Desktop environments with GNOME Keyring, KWallet, or Keychain |

**NOTES**:

- **`memory`**: to mitigate exfiltration, `smithd` uses several approaches
    - **ttl**: configurable sliding TTL (`--pin-cache-ttl`, default `10m`) and an optional maximum lifetime (`--pin-cache-max-ttl`, `0` disables).
    - **encryption**: cached PINs are stored encrypted in RAM with AES-256-GCM using an ephemeral 16 KiB prekey held in locked (`mlock`), non-dumpable (`MADV_DONTDUMP` on Linux) memory. 
    - PINs are decrypted only transiently during card verification, and the prekey is wiped and discarded whenever the cache is empty.
    - **core dumps**: `smithd` also disables core dumps (`RLIMIT_CORE=0` on Unix) and sets `PR_SET_DUMPABLE=0` on Linux to block core dumps and non-root `ptrace`.
- **`pinentry`**: Passes `allow-external-password-cache` to `pinentry`. Note that this means that any user process can read the pin through the OS keyring. It also means the pin is written to disk. Although convenient, this is the least secure option for handling your PINs.
- **PIV `PinPolicy::Always`**: Slots with `Always` always prompt through `pinentry` and never use a cache.

## CLI Reference

| Option | Default | Description |
| --- | --- | --- |
| `-s, --ssh-socket <PATH>` (alias `--socket`) | Service manager socket | Bind the SSH agent to this Unix socket path |
| `--gpg-socket <PATH>` | Service manager socket | Bind the GPG Assuan server to this Unix socket path |
| `--age-socket <PATH>` | Service manager socket | Bind the age plugin agent to this Unix socket path |
| `--gpg-version <VERSION>` | `2.4.9` | Version that the GPG agent reports for `GETINFO version` |
| `-r, --reader <READER>` | None | Filter PC/SC smart card reader by case-insensitive substring |
| `--serial <SERIAL>` | None | Pin `smithd` to a specific smart card serial number (decimal or `0x`-prefixed hex) |
| `-p, --pinentry <PINENTRY>` | System default | Path or name of the `pinentry` binary for PIN prompts |
| `--applet <auto\|piv\|openpgp\|both>` | `auto` | Smart card applets to expose. GPG requires OpenPGP and rejects `--applet=piv`. `age` requires PIV and rejects `--applet=openpgp` |
| `--piv-slot <SLOT>` | `9A`, `9C`, `9E`, `82` to `95` | PIV slots to expose for SSH. Accepts hex IDs or names (`auth`, `sig`, `key-management`, `card-auth`, `retired1` to `retired20`) |
| `--connection <auto\|persistent\|ephemeral>` | `auto` | Smart card connection mode |
| `--idle-timeout <DURATION>` | `30m` | Inactivity duration before `smithd` releases persistent sessions (`0` disables) |
| `--pin-cache <none\|memory\|pinentry>` | `none` | PIN caching mode |
| `--pin-cache-ttl <DURATION>` | `10m` | Sliding TTL for cached PINs in `memory` mode |
| `--pin-cache-max-ttl <DURATION>` | `0` | Maximum lifetime for cached PINs in `memory` mode (`0` disables) |
| `-v, --verbose` / `-q, --quiet` | None | Increase or decrease log verbosity |

For systemd socket activation, set `FileDescriptorName` so `LISTEN_FDNAMES` includes `ssh`, `gpg`, or `age`. On macOS, `smithd` activates the `ssh`, `gpg`, and `age` launchd sockets by name.

## Development

Enter the Nix development shell (`nix develop`), then run tests and lints:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Run NixOS VM integration tests on `x86_64-linux`:

```bash
nix flake check -L
```

Build the documentation site locally:

```bash
nix build -L .#docs
```
