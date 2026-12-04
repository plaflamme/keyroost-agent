{ pkgs, ... }:
{
  nodes.host = {
    services.openssh = {
      enable = true;
      settings.PasswordAuthentication = false;
    };

    home-manager.users.testuser.services.smith-agent = {
      enable = true;
      ssh.enable = true;
      age.enable = true;
    };

    environment.systemPackages = [
      pkgs.age
    ];
  };

  testScript = ''
    wait_for_sshd()

    # Provision PIV slot 9a (SSH auth) and retired slot 82 (P-256 for age)
    keyroostctl("piv key generate --slot 9a --mgmt-key env:MGMT --yes")
    keyroostctl(
        "piv cert generate --slot 9a --subject CN=test-9a --pin env:PIN --mgmt-key env:MGMT --yes"
    )
    keyroostctl(f"piv cert export --slot 9a --out {tmp_dir}/cert-9a.pem")
    host.succeed(f"openssl x509 -in {tmp_dir}/cert-9a.pem -pubkey -noout > {tmp_dir}/pubkey-9a.pem")
    ssh_pub_9a = host.succeed(f"ssh-keygen -i -m PKCS8 -f {tmp_dir}/pubkey-9a.pem").strip()

    run_user('mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"')
    run_user(f'printf \'%s\\n\' \'{ssh_pub_9a}\' > "$HOME/.ssh/authorized_keys" && chmod 600 "$HOME/.ssh/authorized_keys"')
    host.succeed(f"printf '%s\n' '{ssh_pub_9a}' > {tmp_dir}/piv-9a.pub && chmod 644 {tmp_dir}/piv-9a.pub")

    keyroostctl("piv key generate --slot 82 --mgmt-key env:MGMT --yes")
    keyroostctl(
        "piv cert generate --slot 82 --subject CN=test-82 --pin env:PIN --mgmt-key env:MGMT --yes"
    )

    wait_for_agent_sockets(ssh=True, age=True)

    # 1. Verify age-plugin-smith-agent --list outputs the age1tag1... recipient
    list_output = run_user("age-plugin-smith-agent --list").strip()
    assert "# Serial: 87654321, Slot: 0x82" in list_output, f"Missing slot metadata in --list:\n{list_output}"
    recipients = [
        line.strip()
        for line in list_output.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(recipients) == 1, f"Expected 1 recipient, got: {recipients!r}"
    recipient = recipients[0]
    assert recipient.startswith("age1tag1"), f"Expected age1tag1... recipient, got: {recipient!r}"

    # 2. Verify age-plugin-smith-agent --identity --slot 82 outputs a valid identity
    identity_output = run_user("age-plugin-smith-agent --identity --slot 82").strip()
    identity_lines = [
        line.strip()
        for line in identity_output.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(identity_lines) == 1, f"Expected 1 identity line, got: {identity_output!r}"
    assert identity_lines[0].startswith("AGE-PLUGIN-SMITH-AGENT-1"), (
        f"Expected AGE-PLUGIN-SMITH-AGENT-1... identity, got: {identity_lines[0]!r}"
    )
    run_user(f"age-plugin-smith-agent --identity --slot 82 > {tmp_dir}/age-identity.txt")

    # 3. Encrypt with age -e -i <identity> (nixpkgs's age 1.3.2 native -r age1tag1...
    #    emits the v1 `p256tag` stanza rather than `p256tagv2`) and decrypt with -d -i <identity>
    plaintext = "hello age piv coexistence"
    run_user(f"printf '%s\n' '{plaintext}' > {tmp_dir}/plaintext.txt")

    run_user(f"age -e -i {tmp_dir}/age-identity.txt -o {tmp_dir}/cipher-identity.age {tmp_dir}/plaintext.txt")
    pinentry.set_responses("123456")
    decrypted_id = run_user(f"age -d -i {tmp_dir}/age-identity.txt {tmp_dir}/cipher-identity.age").strip()
    assert decrypted_id == plaintext, f"Identity decrypt mismatch: {decrypted_id!r}"

    # 4. Interleave SSH operations and age decryption against the same virtual card
    initial_pid = get_agent_pid()

    ssh_identities = run_user("ssh-add -L").strip().splitlines()
    assert f"{ssh_pub_9a} 87654321:piv:9A" in ssh_identities, (
        f"Missing PIV 9A identity in ssh-add -L:\n{ssh_identities}"
    )

    pinentry.set_responses("123456")
    assert ssh_auth(f"{tmp_dir}/piv-9a.pub") == "ok"

    pinentry.set_responses("123456")
    assert run_user(f"age -d -i {tmp_dir}/age-identity.txt {tmp_dir}/cipher-identity.age").strip() == plaintext

    pinentry.set_responses("123456")
    assert ssh_auth(f"{tmp_dir}/piv-9a.pub") == "ok"

    ssh_identities_after = run_user("ssh-add -L").strip().splitlines()
    assert f"{ssh_pub_9a} 87654321:piv:9A" in ssh_identities_after, (
        f"Missing PIV 9A identity after interleaving:\n{ssh_identities_after}"
    )

    pinentry.set_responses("123456")
    assert run_user(f"age -d -i {tmp_dir}/age-identity.txt {tmp_dir}/cipher-identity.age").strip() == plaintext

    assert get_agent_pid() == initial_pid, "smithd restarted unexpectedly during interleaved operations"
  '';
}
