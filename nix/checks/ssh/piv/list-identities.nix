{
  testScript = ''
    # Generate an ECC key and certificate on slot 9A (PIV Authentication)
    keyroostctl("piv key generate --slot 9a --mgmt-key env:MGMT --yes")
    keyroostctl("piv cert generate --slot 9a --subject CN=test-user --pin env:PIN --mgmt-key env:MGMT --yes")

    # Generate an RSA-2048 key and certificate on slot 9C (PIV Digital Signature)
    keyroostctl("piv key generate --slot 9c --algorithm rsa2048 --mgmt-key env:MGMT --yes")
    keyroostctl("piv cert generate --slot 9c --subject CN=test-user-rsa --pin env:PIN --mgmt-key env:MGMT --yes")

    # Export the certificates, extract the public keys, and convert them to SSH public key format
    keyroostctl(f"piv cert export --slot 9a --out {tmp_dir}/cert.pem")
    host.succeed(f"openssl x509 -in {tmp_dir}/cert.pem -pubkey -noout > {tmp_dir}/pubkey.pem")
    expected_pubkey = host.succeed(f"ssh-keygen -i -m PKCS8 -f {tmp_dir}/pubkey.pem").strip()
    print(f"Expected 9a SSH public key:\n{expected_pubkey}")

    keyroostctl(f"piv cert export --slot 9c --out {tmp_dir}/cert-9c.pem")
    host.succeed(f"openssl x509 -in {tmp_dir}/cert-9c.pem -pubkey -noout > {tmp_dir}/pubkey-9c.pem")
    expected_rsa_pubkey = host.succeed(f"ssh-keygen -i -m PKCS8 -f {tmp_dir}/pubkey-9c.pem").strip()
    print(f"Expected 9c SSH public key:\n{expected_rsa_pubkey}")

    # Start smithd in background binding to a unix socket
    socket = f"{tmp_dir}/agent.sock"
    host.succeed(f"smithd --socket {socket} >{tmp_dir}/smithd.log 2>&1 &")

    # Wait for the socket to appear
    host.wait_for_file(socket)

    # Query smithd via ssh-add -L to list public keys
    agent_output = host.succeed(f"SSH_AUTH_SOCK={socket} ssh-add -L").strip()
    print(f"Agent output:\n{agent_output}")

    # Exhaustive validation: both identities must be present matching the converted public keys and comments
    expected_lines = "\n".join([
        f"{expected_pubkey} 87654321:piv:9A",
        f"{expected_rsa_pubkey} 87654321:piv:9C",
    ])
    assert agent_output == expected_lines, f"Expected exactly:\n{expected_lines!r}\nGot:\n{agent_output!r}"
  '';
}
