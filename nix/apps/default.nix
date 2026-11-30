{
  pkgs,
  nix-darwin,
  keyroostctl,
  keyroost-agent,
  self,
  system,
  ...
}:
let
  lib = pkgs.lib;
  mockPinentry = import ../checks/mock-pinentry.nix { inherit pkgs; };
  tests = import ../checks/tests.nix lib;

  activateAndWaitForSftcrd = appName: ''
    tail_pid=""
    cleanup() {
      pkill -x keyroost-agent 2>/dev/null || true
      if [ -n "$tail_pid" ]; then
        kill "$tail_pid" 2>/dev/null || true
        wait "$tail_pid" 2>/dev/null || true
      fi
    }
    trap cleanup EXIT

    system="${self.darwinConfigurations.${appName}.system}"
    # Back up pre-existing /etc files managed by nix-darwin (e.g. modified by install-nix-action)
    # so nix-darwin's activation checks do not abort on the ephemeral runner.
    while IFS= read -r -d "" f; do
      rel="''${f#"$system/etc/"}"
      if [ -e "/etc/$rel" ] && [ "$(readlink "/etc/$rel" || true)" != "/etc/static/$rel" ]; then
        sudo mv "/etc/$rel" "/etc/$rel.before-nix-darwin"
      fi
    done < <(find -H "$system/etc" -type l -print0)
    if [ -f /etc/profile ] && grep -q 'etc/profile.d/nix-daemon.sh' /etc/profile; then
      sudo mv /etc/profile /etc/profile.before-nix-darwin
    fi
    sudo --preserve-env=PATH "$(command -v darwin-rebuild)" switch --flake "${self}#${appName}"

    plist="/Library/LaunchDaemons/org.nixos.sftcrd.plist"
    sock="/var/run/sftcrd/sftcrd.sock"
    bundle="/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle"
    info_plist="$bundle/Contents/Info.plist"

    test -f "$plist"
    sudo launchctl list org.nixos.sftcrd >/dev/null

    for _ in $(seq 1 50); do
      if [ -S "$sock" ]; then
        break
      fi
      sleep 0.2
    done
    test -S "$sock"

    test -f "$info_plist"
    plutil -lint "$info_plist" >/dev/null
    test -f /etc/reader.conf

    if [ -f /var/log/sftcrd.log ]; then
      tail -n +1 -f /var/log/sftcrd.log &
      tail_pid=$!
    fi

    ready=0
    for _ in $(seq 1 30); do
      if keyroostctl piv info --json >/dev/null 2>&1; then
        ready=1
        break
      fi
      sleep 0.5
    done
    if [ "$ready" -ne 1 ]; then
      echo "Timed out waiting for SmartCardServices reader" >&2
      system_profiler SPSmartCardsDataType >&2 || true
      exit 1
    fi
  '';

  mkTestApp =
    { name, path }:
    let
      rawDef = import path;
      testDef = if builtins.isFunction rawDef then rawDef { inherit pkgs; } else rawDef;
      hostCfg = testDef.nodes.host or { };
      authorizedKeys = hostCfg.users.users.testuser.openssh.authorizedKeys.keys or [ ];
      usesAgent = (hostCfg.home-manager.users.testuser.services.keyroost-agent or null) != null;
      rawScript = testDef.testScript;
      testScriptBody = if builtins.isFunction rawScript then rawScript { } else rawScript;
      authorizedKeysFile = pkgs.writeText "${name}-authorized_keys" (
        lib.concatStringsSep "\n" authorizedKeys + "\n"
      );
      testScript = pkgs.writeText "${name}.py" ''
        import os
        import shlex
        import socket as sockmod
        import subprocess
        import sys
        import time
        from pathlib import Path

        class Host:
            def _run(self, cmd: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
                res = subprocess.run(
                    cmd,
                    shell=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=timeout,
                )
                if res.stdout:
                    for line in res.stdout.splitlines():
                        print(f"host: | {line}", flush=True)
                if res.stderr:
                    for line in res.stderr.splitlines():
                        print(f"host: ! {line}", flush=True)
                return res

            def execute(self, cmd: str) -> tuple[int, str]:
                print(f"host: running command: {cmd}", flush=True)
                res = self._run(cmd)
                print(f"host: exit status {res.returncode}", flush=True)
                return (res.returncode, res.stdout)

            def succeed(self, cmd: str) -> str:
                print(f"host: must succeed: {cmd}", flush=True)
                res = self._run(cmd)
                if res.returncode != 0:
                    raise AssertionError(
                        f"Command failed ({res.returncode}): {cmd}\n"
                        f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
                    )
                return res.stdout

            def fail(self, cmd: str) -> str:
                print(f"host: must fail: {cmd}", flush=True)
                res = self._run(cmd)
                if res.returncode == 0:
                    raise AssertionError(
                        f"Command unexpectedly succeeded: {cmd}\n"
                        f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
                    )
                return res.stdout

            def wait_for_file(self, path: str, timeout: float = 30.0) -> None:
                print(f"host: waiting for file: {path}", flush=True)
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if os.path.exists(path):
                        return
                    time.sleep(0.1)
                raise AssertionError(f"Timed out waiting for file: {path}")

        host = Host()

        ssh_socket = os.path.expanduser("~/keyroost-agent/ssh.socket")
        gpg_socket = os.path.expanduser("~/.gnupg/S.gpg-agent")

        def keyroostctl(
            args,
            pin="123456",
            mgmt="010203040506070801020304050607080102030405060708",
            admin_pin="12345678",
            **kwargs,
        ):
            env_parts = []
            if pin:
                env_parts.append(f"PIN={pin}")
            if mgmt:
                env_parts.append(f"MGMT={mgmt}")
            if admin_pin:
                env_parts.append(f"ADMIN_PIN={admin_pin}")
            for key, value in kwargs.items():
                env_parts.append(f"{key}={value}")
            env_str = " ".join(env_parts) + " " if env_parts else ""
            cmd = f"{env_str}keyroostctl {args}"
            return host.succeed(cmd)

        def run_user(cmd: str) -> str:
            return host.succeed(f"bash -il -c {shlex.quote(cmd)}")

        def wait_for_sshd(timeout: float = 30.0) -> None:
            print("host: waiting for sshd on 127.0.0.1:22", flush=True)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    with sockmod.create_connection(("127.0.0.1", 22), timeout=1.0):
                        return
                except OSError:
                    time.sleep(0.2)
            raise AssertionError("Timed out waiting for sshd on 127.0.0.1:22")

        def wait_for_agent_sockets(ssh: bool = True, gpg: bool = False) -> None:
            uid = os.getuid()
            host.succeed(f"launchctl print gui/{uid}/org.nix-community.home.keyroost-agent >/dev/null")
            if ssh:
                host.wait_for_file(ssh_socket)
            if gpg:
                host.wait_for_file(gpg_socket)

        def ssh_auth(pub_file) -> str:
            user = os.environ.get("USER", "runner")
            cmd = (
                "ssh -n "
                "-o BatchMode=yes "
                "-o StrictHostKeyChecking=no "
                "-o UserKnownHostsFile=/dev/null "
                "-o IdentitiesOnly=yes "
                f"-i {shlex.quote(str(pub_file))} "
                f"-T {shlex.quote(user)}@localhost echo ok"
            )
            return run_user(cmd).strip()

        def get_agent_pid() -> str:
            return host.succeed("pgrep -x keyroost-agent").strip()

        def _dump_diagnostics() -> None:
            for p in (Path("/tmp/keyroost-agent.log"), Path("/tmp/pinentry-commands.log")):
                if p.exists():
                    print(f"--- {p} ---", file=sys.stderr, flush=True)
                    print(p.read_text(errors="replace"), file=sys.stderr, flush=True)

        try:
        ${lib.concatMapStringsSep "\n" (line: "    " + line) (lib.splitString "\n" testScriptBody)}
        except Exception:
            _dump_diagnostics()
            raise
      '';
    in
    {
      inherit name;
      value = {
        type = "app";
        meta.description = "Run macOS E2E test ${name}";
        program = lib.getExe (
          pkgs.writeShellApplication {
            inherit name;
            runtimeInputs = [
              nix-darwin.packages.${system}.darwin-rebuild
              pkgs.python3
              pkgs.coreutils
              pkgs.diffutils
              pkgs.gnupg
              pkgs.openssl
              pkgs.openssh
              keyroostctl
              keyroost-agent
              mockPinentry
            ];
            text = ''
              rm -f /tmp/agent.sock /tmp/keyroost-agent.log /tmp/pinentry-responses /tmp/pinentry-commands.log
              ${lib.optionalString usesAgent ''
                mkdir -p "$HOME/keyroost-agent" "$HOME/.gnupg"
                chmod 700 "$HOME/.gnupg"
              ''}
              ${lib.optionalString (authorizedKeys != [ ]) ''
                mkdir -p "$HOME/.ssh"
                chmod 700 "$HOME/.ssh"
                cp ${authorizedKeysFile} "$HOME/.ssh/authorized_keys"
                chmod 600 "$HOME/.ssh/authorized_keys"
              ''}
              ${activateAndWaitForSftcrd name}
              ${lib.optionalString usesAgent ''
                uid=$(id -u)
                plist="$HOME/Library/LaunchAgents/org.nix-community.home.keyroost-agent.plist"
                if ! launchctl print "gui/$uid/org.nix-community.home.keyroost-agent" >/dev/null 2>&1; then
                  launchctl bootstrap "gui/$uid" "$plist"
                fi
              ''}
              python3 -u ${testScript}
            '';
          }
        );
      };
    };

  launchdApp = {
    type = "app";
    meta.description = "Run macOS launchd socket activation E2E test";
    program = lib.getExe (
      pkgs.writeShellApplication {
        name = "e2e-darwin-launchd";
        runtimeInputs = [
          nix-darwin.packages.${system}.darwin-rebuild
          pkgs.python3
          pkgs.coreutils
          pkgs.gnupg
          pkgs.openssh
          keyroostctl
        ];
        text = ''
          mkdir -p "$HOME/keyroost-agent" "$HOME/.gnupg"
          chmod 700 "$HOME/.gnupg"
          rm -f /tmp/keyroost-agent.log /tmp/pinentry-responses /tmp/pinentry-commands.log
          ${activateAndWaitForSftcrd "e2e-darwin-launchd"}

          uid=$(id -u)
          plist="$HOME/Library/LaunchAgents/org.nix-community.home.keyroost-agent.plist"
          if ! launchctl print "gui/$uid/org.nix-community.home.keyroost-agent" >/dev/null 2>&1; then
            launchctl bootstrap "gui/$uid" "$plist"
          fi

          python3 -u ${../checks/darwin/e2e.py}
        '';
      }
    );
  };
in
lib.optionalAttrs (system == "aarch64-darwin") (
  (builtins.listToAttrs (map mkTestApp tests))
  // {
    e2e-darwin-launchd = launchdApp;
  }
)
