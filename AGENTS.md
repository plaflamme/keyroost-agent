# AGENTS.md

Pure-Rust multi-protocol smart-card agent (SSH `ssh-agent` and GPG `gpg-agent` Assuan) backed by PIV and OpenPGP applets via `keyroost-*`.

## Layout

- `Cargo.toml`: Virtual Cargo workspace root (`crates/smith-core`, `crates/smith-ssh`, `crates/smith-gpg`, `crates/smith-agent`), shared `[workspace.package]` and `[workspace.lints.clippy]`.
- `crates/smith-core/`: Shared smart-card session management (`card/piv/`, `card/openpgp/`, `card/pool.rs`, `card/worker.rs`) in `Persistent` and `Ephemeral` modes, PIN cache (`pin_cache/`), pinentry Assuan client (`pinentry.rs`), Assuan helpers (`assuan.rs`), idle/exit timers (`idle.rs`), cache (`cache.rs`), protocol traits (`protocol.rs`), and core `Error` (`error.rs`).
- `crates/smith-ssh/`: SSH agent (`ssh-agent`) protocol frontend (`backend.rs`, `piv.rs`, `openpgp.rs`, `session_bind.rs`).
- `crates/smith-gpg/`: GPG agent Assuan protocol and SCD frontend (`server.rs`, `scd.rs`, `keygrip.rs`, `sexp.rs`).
- `crates/smith-agent/`: Public orchestration library API (`src/lib.rs`: `AgentOptions`, `run_protocols`, `run_with_listeners`) and `smithd` CLI binary (`src/main.rs`: `clap`, reader/applet/connection resolution, systemd/launchd socket activation).
- `nix/modules/smith-agent.nix`: Home Manager systemd/launchd user service/socket module.
- `nix/checks/`: NixOS VM end-to-end integration tests (`sftcrd`, `openssh`, `gnupg`).

## Verification

Run before finishing changes:

```bash
cargo fmt
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Note: `[workspace.lints.clippy] pedantic = "warn"` is enabled in `Cargo.toml`.

For Nix/module or end-to-end changes:

```bash
nix fmt
nix flake check -L
nix build -L .#docs
```

## Conventions & Guardrails

- **Commits:** Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g. `feat(gpg): ...`, `fix(pin-cache): ...`, `refactor(ssh): ...`).
- **Issue tracking:** Track tasks with beads (`bd list`, `bd show <id>`, `bd close <id>`).
- **Config parity:** When adding or changing CLI options in `crates/smith-agent/src/main.rs`, update `nix/modules/smith-agent.nix` and the CLI Reference table in `README.md` as appropriate.
- **Testing:** Unit tests must mock smart-card and pinentry I/O — never rely on live PC/SC hardware in `cargo test`.
- **Secrets & smart cards:** Keep PINs in `SecretBox` (zeroized on drop), never log PINs or secret material, and avoid cross-applet `SELECT` inside an authenticated PIV/OpenPGP session (which resets on-card PIN verification state).
