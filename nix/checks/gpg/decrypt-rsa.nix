{ pkgs, ... }:
let
  pubKeyFile = pkgs.writeText "test-gpg-rsa-pub.asc" ''
    -----BEGIN PGP PUBLIC KEY BLOCK-----

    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
    =W9w4
    -----END PGP PUBLIC KEY BLOCK-----
  '';

  # Pre-encrypted RSA-4096 ciphertext with a 4096-bit PKESK MPI (MSB >= 0x80),
  # so libgcrypt deterministically sends a 513-byte signed MPI (leading 0x00).
  msg513File = pkgs.writeText "payload-513.asc" ''
    -----BEGIN PGP MESSAGE-----

    hQIMA4FTclk5If2mARAAsX+ejZGGkcf6w8LBU5ZH9k1etqejTuKAcdKpQ+x4ibV/
    +Ej25pRQqc/mRRacpzq4He7KaO02e/kHCp1gLNuv8KODbixEP8wXjmoPeY8fJvHH
    Q7KJu6iqbsbArqEPKbNrjg2nXSmx5e17NUnCoOEshhr6vI06vMb7OzNIRzMfx+tm
    ImEP3DEBZNo4mUfXyea78CJ6QRfBLmlkdE/RsevSz0eT4vVpTlqQlQPo0EOmDxYC
    bCLksB8Ielda7UYEHGC7Fl/TjGGQup5zip4kK+MZd/jLpwR8wug1EQswLgyavLjq
    9PTRp+DpR0NJLaOr8U7b0ybTz7j7MFH9C7G8o6RyulJnNhigVFd69WOB+1KwZGId
    LvH1tmIk4K/12lKMD/+cu0N0a1FmSARCLPw2Jh5KG7xyEnLmzYrruXHzMiYiTvYC
    NQ+3igelzxE7b8VJKuNJ1bRv1osU0ks3SZVXqKj/6e03H5gb0Zr00dKSI+PLeOsg
    QgszDvnozGUe6rVMb6By8k141Aos6Yngl7raeeab+NteQkI/e9LnPVE3HeDESJCM
    1SlxdyxEnplw27EEbDQxrC7yh/gm2gmCvrXyAfIOUI4puMTyGnXwRmq40ctViE1V
    4DAt86wqMYfwUGF2bi4JLY0jBNXpk3Xh5ufRywvbFtkZklbsZ4naA6TnLLb1wafS
    VgG+YoOUbLKdjTYXXIEMWfal10ygWEyAO6FMtb2/YBcq55kQa9C9uCamiD5h9oT6
    QVEOpp22NKHL8f9stMGNTxFIgCukpbuB7J6H+rwf45aJ9XiGZtI/
    =/sdb
    -----END PGP MESSAGE-----
  '';

  # Pre-encrypted RSA-4096 ciphertext with a 4087-bit PKESK MPI (leading zero
  # byte stripped by libgcrypt), so libgcrypt deterministically sends 511 bytes.
  msg511File = pkgs.writeText "payload-511.asc" ''
    -----BEGIN PGP MESSAGE-----

    hQILA4FTclk5If2mAQ/3TzOOxib90YtjkcJMiTrP1DVEdN5v10kjjGqAXDfE/tts
    /W7tAKWijsAkZ+XoFBNCiXXCTk/IKhN/7v/hAtI2RmzkaIKsslQ0FcHwnc0+16za
    fOFZ7PFHPWRWioV2kwoo+8txJHvzBWIeFRdHxXTIZnG57MJ1hxxEZOYxnbuhIumi
    +N6IUrWYbc/EBVQRsP9FMGw4AEkyB+QOl78SbQISPrdslvZFInGB9NPlwPmuaWKC
    Gtmu0cN4uNmGHWOo2G4hDgp5pAS2t+/M9mxTagOpZ28jGMifSmPKYDOxWK6pdonE
    lSDoRMH26Lc/pR+h+EMIuT7LGPoNtvWHDFas2YsbPZ6yzp1hDP3+zkQpxHrDhbWL
    eB8ylEctKZESTh7UnHHWLsdqlES7hfcmCPXvmrBoyn3o0CYCXN5q8bItpyoVasGf
    Ml3adS/L3ZuETZpprmMTjwoIaffj9icajcS73qbmklK8JciK74xIBK2wFIpRviNx
    zPw4xH++8ND8nWrm2RgHTd6JyEHuRpuiGfgGeIEduEQKl2cgbYwa7oyCrNAa5GWq
    vicaPgutwmfFW4EC08iFfpYy+9ZWIiggY/cFOgww9E/bOg0t+AQBAEeE0fZyIxJu
    XOghEcervUQL8sq8EI1Lm5SMhM8Iu7EdEQngdLKX0xmMyHoSaf8RFVqu2lYm8NJW
    AQbALL1zy5DR+4k6QgYdXwKz2zRh5cFD/F9dsSfuq0qKZRN5vMbWoFLB+0VtJGBc
    b0TpW4iNDb/vMNWT9AnjzIshP2KAl3OGs9YVMdir+ol4zKxH+pE=
    =CU5/
    -----END PGP MESSAGE-----
  '';
in
{
  nodes.host = {
    users.users.testuser = {
      isNormalUser = true;
      linger = true;
    };

    # Ensure Home Manager links user systemd socket units before linger-users starts user@1000.
    systemd.services."home-manager-testuser".before = [ "linger-users.service" ];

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
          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
          iplWS0i3NGEX/pe5QzEn8PALENxW4Q==
          -----END PRIVATE KEY-----
        '';
      };
    };
  };

  testScript = ''
    wait_for_agent_sockets(ssh=False, gpg=True)

    # 1. Decrypt deterministic 513-byte signed RSA-4096 MPI (leading 0x00 sign byte)
    run_user("printf '123456\n' > /tmp/pinentry-responses")
    decrypted_513 = run_user("gpg --batch --no-autostart --decrypt ${msg513File}")
    assert decrypted_513 == "hello rsa4096 513-byte mpi\n", f"Unexpected plaintext: {decrypted_513!r}"

    # 2. Decrypt deterministic 511-byte short RSA-4096 MPI (leading 0x00 byte stripped)
    decrypted_511 = run_user("gpg --batch --no-autostart --decrypt ${msg511File}")
    assert decrypted_511 == "hello rsa4096 511-byte mpi\n", f"Unexpected plaintext: {decrypted_511!r}"
  '';
}
