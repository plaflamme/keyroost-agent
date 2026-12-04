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

    users.users.testuser.openssh.authorizedKeys.keys = [ sshPubKey ];

    home-manager.users.testuser.services.smith-agent.enable = true;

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

    user = run_user("id -un").strip()
    pinentry.set_responses("123456", "123456")

    # 1. Direct SSH authentication binds a single non-forwarding session.
    direct_out = run_user(
        "ssh -n -vv "
        "-o BatchMode=yes "
        "-o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes "
        "-i ${pubKeyFile} "
        f"-T {shlex.quote(user)}@localhost echo direct-ok 2>{tmp_dir}/ssh-direct.log"
    ).strip()
    assert direct_out == "direct-ok", f"Expected 'direct-ok', got {direct_out!r}"

    direct_log = host.succeed(f"cat {tmp_dir}/ssh-direct.log")
    assert "get_agent_identities: bound agent to hostkey" in direct_log, (
        f"Expected OpenSSH to bind agent to hostkey:\n{direct_log}"
    )

    # 2. Agent forwarding chains a forwarding bind (hop 1) with an auth bind (hop 2).
    inner_cmd = (
        "ssh -n -vv "
        "-o BatchMode=yes "
        "-o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes "
        "-i ${pubKeyFile} "
        f"-T {shlex.quote(user)}@localhost echo forwarded-ok 2>{tmp_dir}/ssh-hop2.log"
    )
    forwarded_out = run_user(
        "ssh -n -A -vv "
        "-o BatchMode=yes "
        "-o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes "
        "-i ${pubKeyFile} "
        f"-T {shlex.quote(user)}@localhost {shlex.quote(inner_cmd)} 2>{tmp_dir}/ssh-hop1.log"
    ).strip()
    assert forwarded_out == "forwarded-ok", f"Expected 'forwarded-ok', got {forwarded_out!r}"

    hop1_log = host.succeed(f"cat {tmp_dir}/ssh-hop1.log")
    assert "get_agent_identities: bound agent to hostkey" in hop1_log, (
        f"Expected outer forwarding OpenSSH hop to bind agent to hostkey:\n{hop1_log}"
    )

    hop2_log = host.succeed(f"cat {tmp_dir}/ssh-hop2.log")
    assert "get_agent_identities: bound agent to hostkey" in hop2_log, (
        f"Expected inner forwarded OpenSSH hop to bind agent to hostkey:\n{hop2_log}"
    )
  '';
}
