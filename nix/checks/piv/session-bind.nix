{ pkgs, ... }:
let
  sshPubKey = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO23Pn1SC+Iz1QgYPfnqK8NMFcFRCJejr5d+EQpf6d361VcKPuIVCbUSjm5bBxR50zbCMSoXkhtquVPA3VWjuCw=";
  pubKeyFile = pkgs.writeText "piv.pub" "${sshPubKey}\n";
in
{
  nodes.host = {
    services.openssh = {
      enable = true;
      settings = {
        PasswordAuthentication = false;
        AllowAgentForwarding = true;
      };
    };

    users.users.testuser = {
      isNormalUser = true;
      linger = true;
      openssh.authorizedKeys.keys = [ sshPubKey ];
    };

    home-manager.users.testuser.services.smith-agent = {
      enable = true;
      logLevel = "debug";
    };

    services.sftcrd.config = {
      piv.slots."9a" = {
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
  };

  testScript = ''
    wait_for_sshd()
    wait_for_agent_sockets(ssh=True)

    run_user("printf '123456\n123456\n' > /tmp/pinentry-responses")

    # 1. Direct SSH authentication binds a single non-forwarding session.
    direct_out = run_user(
        "ssh -n -vv "
        "-o BatchMode=yes "
        "-o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes "
        "-i ${pubKeyFile} "
        "-T testuser@localhost echo direct-ok 2>/tmp/ssh-direct.log"
    ).strip()
    assert direct_out == "direct-ok", f"Expected 'direct-ok', got {direct_out!r}"

    direct_log = host.succeed("cat /tmp/ssh-direct.log")
    assert "get_agent_identities: bound agent to hostkey" in direct_log, (
        f"Expected OpenSSH to bind agent to hostkey:\n{direct_log}"
    )

    journal = run_user("journalctl --user -u smithd.service --no-pager")
    assert "bound SSH session" in journal, f"Missing bound SSH session log:\n{journal}"
    assert "is_forwarding=false hops=1" in journal, f"Expected non-forwarding hop 1 bind in journal:\n{journal}"
    assert "forwarding=false hops=1" in journal, f"Expected sign with forwarding=false hops=1 in journal:\n{journal}"

    # 2. Agent forwarding chains a forwarding bind (hop 1) with an auth bind (hop 2).
    inner_cmd = (
        "ssh -n -vv "
        "-o BatchMode=yes "
        "-o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes "
        "-i ${pubKeyFile} "
        "-T testuser@localhost echo forwarded-ok 2>/tmp/ssh-forwarded.log"
    )
    forwarded_out = run_user(
        "ssh -n -A "
        "-o BatchMode=yes "
        "-o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes "
        "-i ${pubKeyFile} "
        f"-T testuser@localhost {shlex.quote(inner_cmd)}"
    ).strip()
    assert forwarded_out == "forwarded-ok", f"Expected 'forwarded-ok', got {forwarded_out!r}"

    forwarded_log = host.succeed("cat /tmp/ssh-forwarded.log")
    assert "get_agent_identities: bound agent to hostkey" in forwarded_log, (
        f"Expected forwarded OpenSSH hop to bind agent to hostkey:\n{forwarded_log}"
    )

    journal = run_user("journalctl --user -u smithd.service --no-pager")
    assert "is_forwarding=true hops=1" in journal, f"Expected forwarding hop 1 bind in journal:\n{journal}"
    assert "is_forwarding=false hops=2" in journal, f"Expected auth hop 2 bind in journal:\n{journal}"
    assert "forwarding=true hops=2" in journal, f"Expected sign with forwarding=true hops=2 in journal:\n{journal}"
  '';
}
