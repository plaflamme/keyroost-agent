{
  testScript = ''
    # Generate keys and certificates on 9A (Authentication), 9C (Signature),
    # 9D (Key Management - excluded from defaults), and 82 (Retired 1).
    pubkeys = {}
    for slot in ("9a", "9c", "9d", "82"):
        keyroostctl(f"piv key generate --slot {slot} --mgmt-key env:MGMT --yes")
        keyroostctl(
            f"piv cert generate --slot {slot} --subject CN=test-{slot} --pin env:PIN --mgmt-key env:MGMT --yes"
        )
        cert_path = f"{tmp_dir}/cert-{slot}.pem"
        pub_path = f"{tmp_dir}/pubkey-{slot}.pem"
        keyroostctl(f"piv cert export --slot {slot} --out {cert_path}")
        host.succeed(f"openssl x509 -in {cert_path} -pubkey -noout > {pub_path}")
        pubkeys[slot] = host.succeed(f"ssh-keygen -i -m PKCS8 -f {pub_path}").strip()

    def start_agent(socket, extra_args=""):
        host.succeed(
            f"smithd --socket {socket} {extra_args} >{tmp_dir}/smithd.log 2>&1 & echo $! > {tmp_dir}/agent.pid"
        )
        host.wait_for_file(socket)

    def stop_agent(socket):
        host.succeed(f"kill $(cat {tmp_dir}/agent.pid) && wait $(cat {tmp_dir}/agent.pid) || true")
        host.succeed(f"rm -f {socket} {tmp_dir}/agent.pid")

    # 1. Default slot set exposes 9A, 9C, and 82, but NOT 9D.
    default_sock = f"{tmp_dir}/agent-default.sock"
    start_agent(default_sock)
    default_lines = host.succeed(f"SSH_AUTH_SOCK={default_sock} ssh-add -L").strip().splitlines()
    expected_default = [
        f"{pubkeys['9a']} 87654321:piv:9A",
        f"{pubkeys['9c']} 87654321:piv:9C",
        f"{pubkeys['82']} 87654321:piv:82",
    ]
    assert default_lines == expected_default, (
        f"Default slots mismatch:\nExpected: {expected_default!r}\nGot: {default_lines!r}"
    )
    stop_agent(default_sock)

    # 2. Explicit selection via comma-separated and repeated --piv-slot flags:
    #    - 9D is selectable when explicitly requested
    #    - Duplicate 9C is deduplicated preserving order
    explicit_sock = f"{tmp_dir}/agent-explicit.sock"
    start_agent(explicit_sock, "--piv-slot 9c,9d --piv-slot 9c")
    explicit_lines = host.succeed(f"SSH_AUTH_SOCK={explicit_sock} ssh-add -L").strip().splitlines()
    expected_explicit = [
        f"{pubkeys['9c']} 87654321:piv:9C",
        f"{pubkeys['9d']} 87654321:piv:9D",
    ]
    assert explicit_lines == expected_explicit, (
        f"Explicit slots mismatch:\nExpected: {expected_explicit!r}\nGot: {explicit_lines!r}"
    )

    # Verify signing with explicitly selected slot 9D works end-to-end.
    host.succeed(f"printf '%s\n' '{pubkeys['9d']}' > {tmp_dir}/slot-9d.pub")
    host.succeed(f"printf 'test@example %s\n' '{pubkeys['9d']}' > {tmp_dir}/allowed_signers_9d")
    host.succeed(f"printf 'hello 9d signing\n' > {tmp_dir}/payload-9d")
    pinentry.set_responses("123456")
    host.succeed(
        f"SSH_AUTH_SOCK={explicit_sock} ssh-keygen -Y sign -f {tmp_dir}/slot-9d.pub -n file {tmp_dir}/payload-9d"
    )
    host.succeed(
        f"ssh-keygen -Y verify -f {tmp_dir}/allowed_signers_9d -I test@example -n file -s {tmp_dir}/payload-9d.sig < {tmp_dir}/payload-9d"
    )
    stop_agent(explicit_sock)

    # 3. Named slot selection (auth and retired1).
    named_sock = f"{tmp_dir}/agent-named.sock"
    start_agent(named_sock, "--piv-slot auth,retired1")
    named_lines = host.succeed(f"SSH_AUTH_SOCK={named_sock} ssh-add -L").strip().splitlines()
    expected_named = [
        f"{pubkeys['9a']} 87654321:piv:9A",
        f"{pubkeys['82']} 87654321:piv:82",
    ]
    assert named_lines == expected_named, (
        f"Named slots mismatch:\nExpected: {expected_named!r}\nGot: {named_lines!r}"
    )
    stop_agent(named_sock)

    # 4. Invalid slot and --piv-slot combined with --applet=openpgp must fail.
    host.fail(f"smithd --socket {tmp_dir}/bad.sock --piv-slot bogus")
    host.fail(f"smithd --socket {tmp_dir}/bad.sock --applet=openpgp --piv-slot 9a")
  '';
}
