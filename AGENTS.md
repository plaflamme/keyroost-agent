# AGENTS.md

Pure-Rust multi-protocol smart-card agent (SSH `ssh-agent` and GPG `gpg-agent` Assuan) backed by PIV and OpenPGP applets via `keyroost-*`.

## Layout

- `src/main.rs`: `smithd` CLI (`clap`), reader/applet/connection resolution, systemd socket activation (`LISTEN_FDS` / `LISTEN_FDNAMES`).
- `src/lib.rs`: Public library API (`AgentOptions`, `run_protocols`, `run_with_listeners`).
- `src/card/`: Smart-card session management (`piv.rs`, `openpgp.rs`) in `Persistent` and `Ephemeral` modes.
- `src/protocol/`: Protocol frontends (`ssh/`, `gpg/` including Assuan `server.rs` and `scd.rs`).
- `src/pinentry.rs`, `src/pin_cache.rs`, `src/idle.rs`: Pinentry Assuan client, memory/external PIN caching, idle/exit timers.
- `nix/modules/smith-agent.nix`: Home Manager systemd/launchd user service/socket module.
- `nix/checks/`: NixOS VM end-to-end integration tests (`sftcrd`, `openssh`, `gnupg`).

## Verification

Run before finishing changes:

```bash
cargo fmt
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Note: `[lints.clippy] pedantic = "warn"` is enabled in `Cargo.toml`.

For Nix/module or end-to-end changes:

```bash
nix fmt
nix flake check -L
nix build -L .#docs
```

## Conventions & Guardrails

- **Commits:** Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g. `feat(gpg): ...`, `fix(pin-cache): ...`, `refactor(ssh): ...`).
- **Issue tracking:** Track tasks with beads (`bd list`, `bd show <id>`, `bd close <id>`).
- **Config parity:** When adding or changing CLI options in `src/main.rs`, update `nix/modules/smith-agent.nix` and the CLI Reference table in `README.md` as appropriate.
- **Testing:** Unit tests must mock smart-card and pinentry I/O — never rely on live PC/SC hardware in `cargo test`.
- **Secrets & smart cards:** Keep PINs in `SecretBox` (zeroized on drop), never log PINs or secret material, and avoid cross-applet `SELECT` inside an authenticated PIV/OpenPGP session (which resets on-card PIN verification state).
