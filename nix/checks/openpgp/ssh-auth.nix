{ pkgs, ... }:
let
  authPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK1A88n4jUSTSIjnpgeRY7OsmY6+Xk4oSrR8SbHjeSnv";
  signPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJlv2RY10VzoVaFtZIByr3T49+n/ZZokJKFxUA5HmP/u";
  authPubFile = pkgs.writeText "openpgp-auth.pub" "${authPubKey}\n";
  signPubFile = pkgs.writeText "openpgp-sign.pub" "${signPubKey}\n";
in
{
  nodes.host = {
    services.openssh = {
      enable = true;
      settings.PasswordAuthentication = false;
    };

    users.users.testuser = {
      isNormalUser = true;
      linger = true;
      openssh.authorizedKeys.keys = [
        authPubKey
        signPubKey
      ];
    };

    home-manager.users.testuser.services.keyroost-agent.enable = true;

    services.sftcrd.config = {
      pgp.slots = {
        auth.key = ''
          -----BEGIN PRIVATE KEY-----
          MC4CAQAwBQYDK2VwBCIEIJbJT0jnAugSn9DHay97cqgLdCbGsK0F0sHgA99Ndtks
          -----END PRIVATE KEY-----
        '';
        sign.key = ''
          -----BEGIN PRIVATE KEY-----
          MC4CAQAwBQYDK2VwBCIEIC+Lw9E0+qXwbDS3u0R+ta//c+ekDb6CgXN/js2Kv8XM
          -----END PRIVATE KEY-----
        '';
      };
    };
  };

  testScript = ''
    wait_for_sshd()
    wait_for_agent_sockets(ssh=True)

    assert run_user("printf %s $SSH_AUTH_SOCK") == ssh_socket

    # First Auth SSH authentication prompts for PW1_OTHER
    run_user("printf '123456\n' > /tmp/pinentry-responses")
    ssh_output = ssh_auth("${authPubFile}")
    assert ssh_output == "ok", f"Expected 'ok', got {ssh_output!r}"

    # Second Auth SSH authentication reuses the persistent session's verified PW1_OTHER without prompting
    run_user(": > /tmp/pinentry-responses")
    ssh_output = ssh_auth("${authPubFile}")
    assert ssh_output == "ok", f"Expected 'ok', got {ssh_output!r}"

    # Sign key uses PW1_SIGN (a separate OpenPGP PW1 mode from PW1_OTHER), so it prompts once
    run_user("printf '123456\n' > /tmp/pinentry-responses")
    ssh_output = ssh_auth("${signPubFile}")
    assert ssh_output == "ok", f"Expected 'ok', got {ssh_output!r}"

    # Verify mockPinentry was invoked with the expected card description and GETPIN count:
    # 1 for Auth (reused on second Auth via persistent session) + 1 for Sign = 2
    pinentry_log = host.succeed("cat /tmp/pinentry-commands.log")
    assert "SETDESC Please unlock OpenPGP card 87654321" in pinentry_log, f"Missing SETDESC in pinentry log:\n{pinentry_log}"
    assert pinentry_log.count("GETPIN") == 2, f"Expected 2 GETPIN calls, got:\n{pinentry_log}"
  '';
}
