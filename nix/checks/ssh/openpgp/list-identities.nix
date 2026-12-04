{
  testScript = ''
    import json

    # Generate an Ed25519 key in the auth slot and an RSA-2048 key in the sign slot
    keyroostctl("openpgp key generate --slot auth --algorithm ed25519 --admin-pin env:ADMIN_PIN --yes")
    keyroostctl("openpgp key generate --slot sign --algorithm rsa2048 --admin-pin env:ADMIN_PIN --yes")

    info = json.loads(keyroostctl("--json openpgp info"))
    serial = info["serial"].upper()

    # Start smithd in background binding to a unix socket
    socket = f"{tmp_dir}/agent.sock"
    host.succeed(f"smithd --socket {socket} >{tmp_dir}/smithd.log 2>&1 &")
    host.wait_for_file(socket)

    # Query smithd via ssh-add -L to list public keys
    agent_output = host.succeed(f"SSH_AUTH_SOCK={socket} ssh-add -L").strip()
    print(f"Agent output:\n{agent_output}")

    lines = agent_output.splitlines()
    assert len(lines) == 2, f"Expected 2 identities, got:\n{agent_output!r}"
    assert lines[0].startswith("ssh-ed25519 ") and lines[0].endswith(f" {serial}:openpgp:AUT"), (
        f"Unexpected Auth identity:\n{lines[0]!r}"
    )
    assert lines[1].startswith("ssh-rsa ") and lines[1].endswith(f" {serial}:openpgp:SIG"), (
        f"Unexpected Sign identity:\n{lines[1]!r}"
    )
  '';
}
