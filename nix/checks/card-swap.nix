{ pkgs, ... }:
let
  tomlFormat = pkgs.formats.toml { };

  # Card A (serial 11111111, PIN 111111)
  cardAPivPubKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO23Pn1SC+Iz1QgYPfnqK8NMFcFRCJejr5d+EQpf6d361VcKPuIVCbUSjm5bBxR50zbCMSoXkhtquVPA3VWjuCw=";
  cardAPgpPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK1A88n4jUSTSIjnpgeRY7OsmY6+Xk4oSrR8SbHjeSnv";
  cardAPivPubFile = pkgs.writeText "card-a-piv.pub" "${cardAPivPubKey}\n";
  cardAPgpPubFile = pkgs.writeText "card-a-pgp.pub" "${cardAPgpPubKey}\n";

  cardAConfig = {
    serial = 11111111;
    piv = {
      pin.value = "111111";
      slots."9a" = {
        key = ''
          -----BEGIN PRIVATE KEY-----
          MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg5tzOZe/oBLnnHOJ1
          LTLhNrRwI+w/nXX4/rihQGF3yl2hRANCAATttz59UgviM9UIGD356ivDTBXBUQiX
          o6+XfhEKX+nd+tVXCj7iFQm1Eo5uWwcUedM2wjEqF5IbarlTwN1Vo7gs
          -----END PRIVATE KEY-----
        '';
        cert = ''
          -----BEGIN CERTIFICATE-----
          MIIBezCCASGgAwIBAgIUNTBafFkeqb+1kmWpCuUDhVdVS+UwCgYIKoZIzj0EAwIw
          EzERMA8GA1UEAwwIdGVzdC1waXYwHhcNMjYxMTI0MjMwNDM5WhcNMzYxMTIxMjMw
          NDM5WjATMREwDwYDVQQDDAh0ZXN0LXBpdjBZMBMGByqGSM49AgEGCCqGSM49AwEH
          A0IABO23Pn1SC+Iz1QgYPfnqK8NMFcFRCJejr5d+EQpf6d361VcKPuIVCbUSjm5b
          BxR50zbCMSoXkhtquVPA3VWjuCyjUzBRMB0GA1UdDgQWBBRnOHvrWtqFSp1ujL4x
          +Wjk7SCDIDAfBgNVHSMEGDAWgBRnOHvrWtqFSp1ujL4x+Wjk7SCDIDAPBgNVHRMB
          Af8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIEPjM+r0cvYZHUm6YJXFTRfFqzeb
          96fGb5GdpsBHbOomAiEA1rwJCJcgVuPoTbkXUnyLBaRG/Wo1/0cFglcwJ7cT2Nc=
          -----END CERTIFICATE-----
        '';
      };
    };
    pgp = {
      user_pin = "111111";
      slots.auth.key = ''
        -----BEGIN PRIVATE KEY-----
        MC4CAQAwBQYDK2VwBCIEIJbJT0jnAugSn9DHay97cqgLdCbGsK0F0sHgA99Ndtks
        -----END PRIVATE KEY-----
      '';
    };
  };

  # Card B (serial 22222222, PIN 222222)
  cardBPivPubKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHCSwANg2fx/tYmbnnhfZp3iowW5O+YTHglZt2H3I2b0oU4tdK3MJxV+niCJ6WAEjyjOA68/xGQ4Fu3HfJLUWxY=";
  cardBPgpPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJlv2RY10VzoVaFtZIByr3T49+n/ZZokJKFxUA5HmP/u";
  cardBPivPubFile = pkgs.writeText "card-b-piv.pub" "${cardBPivPubKey}\n";
  cardBPgpPubFile = pkgs.writeText "card-b-pgp.pub" "${cardBPgpPubKey}\n";

  cardBConfig = {
    serial = 22222222;
    piv = {
      pin.value = "222222";
      slots."9a" = {
        key = ''
          -----BEGIN PRIVATE KEY-----
          MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMh+ZgCKr0ioOnyw5
          Rxujkw4+RuA7FcDjyb5BxDtgXcChRANCAARwksADYNn8f7WJm554X2ad4qMFuTvm
          Ex4JWbdh9yNm9KFOLXStzCcVfp4gielgBI8ozgOvP8RkOBbtx3yS1FsW
          -----END PRIVATE KEY-----
        '';
        cert = ''
          -----BEGIN CERTIFICATE-----
          MIIBiTCCAS+gAwIBAgIUU255fbP/5HCkuMfc2gbSzT4G06YwCgYIKoZIzj0EAwIw
          GjEYMBYGA1UEAwwPdGVzdC1waXYtY2FyZC1iMB4XDTI2MTIwMTE5MTgyMloXDTM2
          MTEyODE5MTgyMlowGjEYMBYGA1UEAwwPdGVzdC1waXYtY2FyZC1iMFkwEwYHKoZI
          zj0CAQYIKoZIzj0DAQcDQgAEcJLAA2DZ/H+1iZueeF9mneKjBbk75hMeCVm3Yfcj
          ZvShTi10rcwnFX6eIInpYASPKM4Drz/EZDgW7cd8ktRbFqNTMFEwHQYDVR0OBBYE
          FA/PCSOcYUUfZUAhRGMcCF5L5DPOMB8GA1UdIwQYMBaAFA/PCSOcYUUfZUAhRGMc
          CF5L5DPOMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgFWnI757i
          tyyjyUwU+5fJt2jNdSPOEshokRolsmeRjrkCIQCxuSOoKAVAmH628WnIlT1z6p2w
          HvxwaBmxW4sgBaaPsA==
          -----END CERTIFICATE-----
        '';
      };
    };
    pgp = {
      user_pin = "222222";
      slots.auth.key = ''
        -----BEGIN PRIVATE KEY-----
        MC4CAQAwBQYDK2VwBCIEIC+Lw9E0+qXwbDS3u0R+ta//c+ekDb6CgXN/js2Kv8XM
        -----END PRIVATE KEY-----
      '';
    };
  };

  cardAToml = tomlFormat.generate "sftcrd-card-a.toml" cardAConfig;
  cardBToml = tomlFormat.generate "sftcrd-card-b.toml" cardBConfig;
in
{
  nodes.host =
    { config, ... }:
    {
      services.openssh = {
        enable = true;
        settings.PasswordAuthentication = false;
      };

      users.users.testuser = {
        isNormalUser = true;
        linger = true;
        openssh.authorizedKeys.keys = [
          cardAPivPubKey
          cardAPgpPubKey
          cardBPivPubKey
          cardBPgpPubKey
        ];
      };

      home-manager.users.testuser.services.smith-agent = {
        enable = true;
        pinCache = {
          mode = "memory";
          ttl = "60s";
          maxTtl = "5m";
        };
      };

      # Start with Card A. The test swaps sftcrd's config to Card B and back
      # via a runtime systemd drop-in while smithd remains running.
      services.sftcrd.config = cardAConfig;

      # Expose sftcrd binary and socket path for the runtime drop-in helper.
      environment.etc."sftcrd-swap-env".text = ''
        SFTCRD_BIN=${config.services.sftcrd.package}/bin/sftcrd
        SFTCRD_SOCKET=${config.services.sftcrd.socket}
      '';
    };

  testScript = ''
    import json

    wait_for_sshd()
    wait_for_agent_sockets(ssh=True)

    swap_env = {}
    for line in host.succeed("cat /etc/sftcrd-swap-env").strip().splitlines():
        k, v = line.split("=", 1)
        swap_env[k] = v

    def getpin_count():
        log = host.succeed("cat /tmp/pinentry-commands.log")
        return log.count("GETPIN"), log

    def ssh_auth_fails(pub_file):
        cmd = (
            "ssh -n "
            "-o BatchMode=yes "
            "-o StrictHostKeyChecking=no "
            "-o UserKnownHostsFile=/dev/null "
            "-o IdentitiesOnly=yes "
            f"-i {shlex.quote(str(pub_file))} "
            "-T testuser@localhost echo ok"
        )
        inner = f"XDG_RUNTIME_DIR=/run/user/1000 bash -il -c {shlex.quote(cmd)}"
        host.fail(f"su - testuser -c {shlex.quote(inner)}")

    def swap_card(toml_path, expected_serial):
        host.succeed("systemctl stop sftcrd.socket sftcrd.service")
        host.succeed("mkdir -p /run/systemd/system/sftcrd.service.d")
        dropin = (
            "[Service]\n"
            "ExecStart=\n"
            f"ExecStart={swap_env['SFTCRD_BIN']} pcscd --socket {swap_env['SFTCRD_SOCKET']} --config {toml_path}\n"
        )
        host.succeed(f"printf %s {shlex.quote(dropin)} > /run/systemd/system/sftcrd.service.d/card.conf")
        host.succeed("systemctl daemon-reload")
        host.succeed("systemctl start sftcrd.socket sftcrd.service")
        host.wait_for_unit("sftcrd.service")
        host.wait_until_succeeds(
            f"keyroostctl piv info --json | grep -q '\"{expected_serial}\"'"
        )

    # 1. Card A baseline: list identities, authenticate PIV & OpenPGP, cache PINs
    identities_a = run_user("ssh-add -L").strip().splitlines()
    assert any("PIV 11111111:Authentication" in l for l in identities_a), (
        f"Expected Card A PIV identity, got:\n{identities_a}"
    )
    assert any("OpenPGP 11111111:Auth" in l for l in identities_a), (
        f"Expected Card A OpenPGP identity, got:\n{identities_a}"
    )

    run_user("printf '111111\n' > /tmp/pinentry-responses")
    assert ssh_auth("${cardAPivPubFile}") == "ok"
    run_user("printf '111111\n' > /tmp/pinentry-responses")
    assert ssh_auth("${cardAPgpPubFile}") == "ok"

    agent_pid = get_agent_pid()
    assert agent_pid != "0", f"Expected running smithd, got PID {agent_pid}"

    count, pinentry_log = getpin_count()
    assert "SETDESC Please unlock PIV card 11111111" in pinentry_log, pinentry_log
    assert "SETDESC Please unlock OpenPGP card 11111111" in pinentry_log, pinentry_log
    assert count == 2, f"Expected 2 GETPIN calls for Card A, got {count}:\n{pinentry_log}"

    # 2. Swap to Card B while smithd stays running with Card A's keys & PINs cached
    swap_card("${cardBToml}", "22222222")
    assert get_agent_pid() == agent_pid, "smithd should stay running across card swap"

    piv_b_before = json.loads(host.succeed("keyroostctl piv info --json"))
    pgp_b_before = json.loads(keyroostctl("openpgp info --json"))

    # Attempting to sign with Card A's cached keys must fail WITHOUT sending
    # Card A's cached PIN (111111) to Card B.
    ssh_auth_fails("${cardAPivPubFile}")
    ssh_auth_fails("${cardAPgpPubFile}")

    piv_b_after = json.loads(host.succeed("keyroostctl piv info --json"))
    assert piv_b_after["serial"] == "22222222", f"Unexpected PIV B info: {piv_b_after}"
    assert piv_b_after["pin_retries"] == piv_b_before["pin_retries"], (
        f"Card B PIV PIN retries decremented (stale Card A PIN leaked?): before={piv_b_before}, after={piv_b_after}"
    )

    pgp_b_after = json.loads(keyroostctl("openpgp info --json"))
    assert pgp_b_after["user_pin_retries"] == pgp_b_before["user_pin_retries"], (
        f"Card B OpenPGP PIN retries decremented (stale Card A PIN leaked?): before={pgp_b_before}, after={pgp_b_after}"
    )

    # No pinentry prompts should have fired for the rejected Card A keys
    count, pinentry_log = getpin_count()
    assert count == 2, f"Expected no new GETPIN calls on stale Card A auth, got {count}:\n{pinentry_log}"

    # Listing identities now returns Card B's keys, and auth succeeds with Card B's PIN
    identities_b = run_user("ssh-add -L").strip().splitlines()
    assert any("PIV 22222222:Authentication" in l for l in identities_b), (
        f"Expected Card B PIV identity, got:\n{identities_b}"
    )
    assert any("OpenPGP 22222222:Auth" in l for l in identities_b), (
        f"Expected Card B OpenPGP identity, got:\n{identities_b}"
    )

    run_user("printf '222222\n' > /tmp/pinentry-responses")
    assert ssh_auth("${cardBPivPubFile}") == "ok"
    run_user("printf '222222\n' > /tmp/pinentry-responses")
    assert ssh_auth("${cardBPgpPubFile}") == "ok"

    count, pinentry_log = getpin_count()
    assert "SETDESC Please unlock PIV card 22222222" in pinentry_log, pinentry_log
    assert "SETDESC Please unlock OpenPGP card 22222222" in pinentry_log, pinentry_log
    assert count == 4, f"Expected 4 GETPIN calls after Card B auth, got {count}:\n{pinentry_log}"

    # 3. Swap back to Card A: its cached PINs under serial 11111111 are still intact,
    #    so auth succeeds without re-prompting pinentry.
    swap_card("${cardAToml}", "11111111")
    assert get_agent_pid() == agent_pid, "smithd should stay running across swap back"

    assert ssh_auth("${cardAPivPubFile}") == "ok"
    assert ssh_auth("${cardAPgpPubFile}") == "ok"

    count, pinentry_log = getpin_count()
    assert count == 4, (
        f"Expected Card A auth after swap-back to reuse cached PIN without reprompting, got {count}:\n{pinentry_log}"
    )
  '';
}
