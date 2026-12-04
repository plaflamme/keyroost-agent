{ pkgs, ... }:
let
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
        connection = "ephemeral";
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

    count = 5
    for i in range(count):
        run_user(f"printf 'concurrent payload {i}\n' > {tmp_dir}/payload-{i}")
        run_user(
            f"gpg --batch --no-autostart --encrypt --trust-model always "
            f"-r test@example.com -o {tmp_dir}/payload-{i}.gpg {tmp_dir}/payload-{i}"
        )

    # Provide one PIN response per concurrent ephemeral decryption
    pinentry.set_responses(*(["123456"] * count))

    # Launch all decryptions in parallel against the socket-activated smithd
    run_user(f"""
      set -e
      pids=()
      for i in 0 1 2 3 4; do
        gpg --batch --no-autostart --decrypt -o "{tmp_dir}/decrypted-$i" "{tmp_dir}/payload-$i.gpg" &
        pids+=($!)
      done
      for pid in "''${{pids[@]}}"; do
        wait "$pid"
      done
    """)

    for i in range(count):
        run_user(f"cmp {tmp_dir}/payload-{i} {tmp_dir}/decrypted-{i}")
  '';
}
