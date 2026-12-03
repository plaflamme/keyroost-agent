{ pkgs, ... }:
let
  decryptKeygrip = "DBE39490F6647C916CD315E19D91789045ABD05D";
  pubKeyFile = pkgs.writeText "test-gpg-pub.asc" ''
    -----BEGIN PGP PUBLIC KEY BLOCK-----

    mDMEawnGFRYJKwYBBAHaRw8BAQdAboqCGqE0aAy6UxF3Do6QItz4tDGNISAabzW6
    p/XbLna0HFRlc3QgVXNlciA8dGVzdEBleGFtcGxlLmNvbT6IkAQTFgoAOBYhBJBm
    8Qs/SLznGg/cDFmi/bxmiQJXBQJrCcYVAhsDBQsJCAcCBhUKCQgLAgQWAgMBAh4B
    AheAAAoJEFmi/bxmiQJXznoA/05VHpnr77N5ghf/Ig5x39Tky0LBVDfe8ZaJ14hN
    TXMGAP43wyNk4TsMmGUaMB0lLkIJlwPfcWKVRbeJR0rqJTD2Drg4BGsJxhUSCisG
    AQQBl1UBBQEBB0BJHMSJzrMAq0mpwrC+GjLILqsgftMDR/khsZQ1e+FdDgMBCAeI
    eAQYFgoAIBYhBJBm8Qs/SLznGg/cDFmi/bxmiQJXBQJrCcYVAhsMAAoJEFmi/bxm
    iQJXAVIBAM3SPn5ZZo4FGeMPka9NdY5GMR3LkjC/30ouKYIE7S3oAP43UkM+Dr1M
    t8sQvvywMmeSXN/VKTELbvThx2/H3JC4BrgzBGsJxhUWCSsGAQQB2kcPAQEHQNnY
    a/XzYq+b+X2R2wwNveKcMe78zwwsunZGqFTntDzDiHgEGBYKACAWIQSQZvELP0i8
    5xoP3AxZov28ZokCVwUCawnGFQIbIAAKCRBZov28ZokCV2p6AQCeT/+4veXBFQAO
    qxNjJXj0l86EakasjaRX7OFv8J0sXgEAyWa16q1CU1J9zsyLPDCApBA5TY0znjGb
    +ZwudD7aogM=
    =PolJ
    -----END PGP PUBLIC KEY BLOCK-----
  '';
in
{
  nodes.host = {
    home-manager.users.testuser = {
      programs.gpg = {
        enable = true;
        publicKeys = [
          {
            source = pubKeyFile;
            trust = 5;
          }
        ];
      };

      services.smith-agent = {
        enable = true;
        ssh.enable = false;
        gpg.enable = true;
      };
    };

    services.sftcrd.config = {
      pgp.slots = {
        decrypt.key = ''
          -----BEGIN PRIVATE KEY-----
          MC4CAQAwBQYDK2VuBCIEIMCMq/pbF7AsGLIKD1QloZBXh9VWQw5cYxaYt9WzQqVr
          -----END PRIVATE KEY-----
        '';
      };
    };
  };

  testScript = ''
    wait_for_agent_sockets(ssh=False, gpg=True)

    # Verify KEYINFO --list exposes the card Decrypt keygrip
    keyinfo_out = run_user("gpg-connect-agent --no-autostart 'KEYINFO --list' /bye")
    assert "${decryptKeygrip}" in keyinfo_out, f"Missing Decrypt keygrip in KEYINFO:\n{keyinfo_out}"

    # Encrypt plaintext to the imported public key
    run_user("printf 'hello gpg decryption\n' > /tmp/payload")
    run_user(
        "gpg --batch --no-autostart --encrypt --trust-model always "
        "-r test@example.com -o /tmp/payload.gpg /tmp/payload"
    )

    # Cancelled pinentry must fail decryption
    run_user("printf 'ERR 83886179 Operation cancelled\n' > /tmp/pinentry-responses")
    run_user_fail("gpg --batch --no-autostart --decrypt -o /tmp/decrypted /tmp/payload.gpg")

    # Valid PIN decrypts back to the exact original plaintext
    run_user("printf '123456\n' > /tmp/pinentry-responses")
    run_user("gpg --batch --no-autostart --decrypt -o /tmp/decrypted /tmp/payload.gpg")
    run_user("cmp /tmp/payload /tmp/decrypted")

    # Verify mockPinentry was invoked with the GPG key description and GETPIN count
    pinentry_log = host.succeed("cat /tmp/pinentry-commands.log")
    assert "Test User <test@example.com>" in pinentry_log, (
        f"Missing key description in pinentry log:\n{pinentry_log}"
    )
    assert pinentry_log.count("GETPIN") == 2, f"Expected 2 GETPIN calls, got:\n{pinentry_log}"
  '';
}
