#!/usr/bin/env python3
"""Live host-level E2E test for nix-darwin sftcrd + launchd-activated keyroost-agent."""

import json
import os
import plistlib
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SFTCRD_PLIST = Path("/Library/LaunchDaemons/org.nixos.sftcrd.plist")
SFTCRD_SOCKET = Path("/var/run/sftcrd/sftcrd.sock")
INFO_PLIST = Path(
    "/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle/Contents/Info.plist"
)

HOME = Path.home()
SSH_SOCKET = HOME / "keyroost-agent" / "ssh.socket"
GPG_SOCKET = HOME / ".gnupg" / "S.gpg-agent"
PINENTRY_RESPONSES = Path("/tmp/pinentry-responses")
PINENTRY_LOG = Path("/tmp/pinentry-commands.log")

FINGERPRINT = "9066F10B3F48BCE71A0FDC0C59A2FDBC66890257"
AUTH_PUB_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAINnYa/XzYq+b+X2R2wwNveKcMe78zwwsunZGqFTntDzD"
)
SIGN_PUB_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIG6KghqhNGgMulMRdw6OkCLc+LQxjSEgGm81uqf12y52"
)
GPG_PUB_KEY = """-----BEGIN PGP PUBLIC KEY BLOCK-----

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
"""


def run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
    check: bool = True,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        env=merged_env,
        input=input_bytes.decode() if input_bytes is not None else None,
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
    )


def wait_for_socket(path: Path, timeout_secs: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            if stat.S_ISSOCK(os.stat(path).st_mode):
                print(f"OK: socket ready at {path}")
                return
        except FileNotFoundError:
            pass
        time.sleep(0.2)
    raise AssertionError(f"Timed out waiting for socket {path}")


def get_agent_pids() -> list[int]:
    res = run(["pgrep", "-x", "keyroost-agent"], check=False)
    if res.returncode != 0:
        return []
    return [int(line) for line in res.stdout.strip().splitlines() if line.strip()]


def collect_usb_ids(items: list[dict], out: list[tuple[str, str, str]]) -> None:
    for item in items:
        vid = item.get("vendor_id")
        pid = item.get("product_id")
        name = item.get("_name", "sftcrd")
        if isinstance(vid, str) and isinstance(pid, str):
            vid_hex = vid.split()[0]
            pid_hex = pid.split()[0]
            if vid_hex.startswith("0x") and pid_hex.startswith("0x"):
                out.append((vid_hex.lower(), pid_hex.lower(), name))
        nested = item.get("_items")
        if isinstance(nested, list):
            collect_usb_ids(nested, out)


def ensure_ifd_usb_match() -> None:
    res = run(["system_profiler", "SPUSBDataType", "-json"], check=False)
    if res.returncode != 0:
        print(f"WARN: system_profiler failed: {res.stderr}")
        return
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        print(f"WARN: failed to parse SPUSBDataType JSON: {exc}")
        return

    attached: list[tuple[str, str, str]] = []
    collect_usb_ids(data.get("SPUSBDataType", []), attached)
    print(f"Attached USB devices: {attached}")
    if not attached:
        return

    with INFO_PLIST.open("rb") as f:
        plist = plistlib.load(f)

    configured = {
        (v.lower(), p.lower())
        for v, p in zip(plist.get("ifdVendorID", []), plist.get("ifdProductID", []))
    }
    if any((v, p) in configured for v, p, _ in attached):
        print("OK: IFD Info.plist already matches an attached USB device")
        return

    vid, pid, name = attached[0]
    print(f"Patching IFD Info.plist to match attached USB device {vid}:{pid} ({name})")
    plist.setdefault("ifdVendorID", []).append(vid)
    plist.setdefault("ifdProductID", []).append(pid)
    plist.setdefault("ifdFriendlyName", []).append("sftcrd")
    new_bytes = plistlib.dumps(plist)
    subprocess.run(
        ["sudo", "tee", str(INFO_PLIST)],
        input=new_bytes,
        stdout=subprocess.DEVNULL,
        check=True,
    )
    run(["sudo", "killall", "-SIGKILL", "-m", ".com.apple.ifdreader"], check=False)
    time.sleep(1.0)


def check_sftcrd() -> None:
    assert SFTCRD_PLIST.exists(), f"Missing launchd plist: {SFTCRD_PLIST}"
    run(["sudo", "launchctl", "list", "org.nixos.sftcrd"])
    wait_for_socket(SFTCRD_SOCKET)
    assert INFO_PLIST.exists(), f"Missing Info.plist: {INFO_PLIST}"
    run(["plutil", "-lint", str(INFO_PLIST)])
    ensure_ifd_usb_match()


def check_pre_activation_state() -> None:
    uid = os.getuid()
    run(["launchctl", "print", f"gui/{uid}/org.nix-community.home.keyroost-agent"])
    wait_for_socket(SSH_SOCKET)
    wait_for_socket(GPG_SOCKET)
    pids = get_agent_pids()
    assert not pids, f"keyroost-agent should not be running before first connection, got {pids}"
    print("OK: launchd sockets exist and keyroost-agent is not running yet")


def check_ssh(tmpdir: Path) -> int:
    ssh_env = {"SSH_AUTH_SOCK": str(SSH_SOCKET)}

    res = run(["ssh-add", "-L"], env=ssh_env)
    lines = res.stdout.strip().splitlines()
    assert any(line.startswith(AUTH_PUB_KEY) for line in lines), (
        f"Missing auth pubkey in ssh-add -L:\n{res.stdout}"
    )
    assert any(line.startswith(SIGN_PUB_KEY) for line in lines), (
        f"Missing sign pubkey in ssh-add -L:\n{res.stdout}"
    )

    pids = get_agent_pids()
    assert len(pids) == 1, f"Expected 1 launchd-activated keyroost-agent PID, got {pids}"
    agent_pid = pids[0]
    print(f"OK: ssh-add -L activated keyroost-agent (pid={agent_pid})")

    auth_pub_file = tmpdir / "auth.pub"
    auth_pub_file.write_text(f"{AUTH_PUB_KEY}\n")
    allowed_signers = tmpdir / "allowed_signers"
    allowed_signers.write_text(f"auth@example {AUTH_PUB_KEY}\n")
    payload = tmpdir / "ssh-payload"
    payload.write_text("hello macos ssh signing\n")

    PINENTRY_RESPONSES.write_text("123456\n")
    run(
        ["ssh-keygen", "-Y", "sign", "-f", str(auth_pub_file), "-n", "file", str(payload)],
        env=ssh_env,
    )
    run(
        [
            "ssh-keygen",
            "-Y",
            "verify",
            "-f",
            str(allowed_signers),
            "-I",
            "auth@example",
            "-n",
            "file",
            "-s",
            f"{payload}.sig",
        ],
        input_bytes=payload.read_bytes(),
    )
    print("OK: SSH sign + verify succeeded")
    return agent_pid


def check_gpg(tmpdir: Path, expected_pid: int) -> None:
    pub_file = tmpdir / "pub.asc"
    pub_file.write_text(GPG_PUB_KEY)
    run(["gpg", "--batch", "--no-autostart", "--import", str(pub_file)])

    card_status = run(["gpg", "--batch", "--no-autostart", "--card-status"])
    assert "00003039" in card_status.stdout or FINGERPRINT in card_status.stdout, (
        f"Unexpected gpg --card-status output:\n{card_status.stdout}"
    )
    print("OK: gpg --card-status succeeded")

    payload = tmpdir / "gpg-payload"
    payload.write_text("hello macos gpg signing\n")
    sig = tmpdir / "gpg-payload.asc"

    PINENTRY_RESPONSES.write_text("123456\n")
    run(
        [
            "gpg",
            "--batch",
            "--no-autostart",
            "--detach-sign",
            "-u",
            FINGERPRINT,
            "-o",
            str(sig),
            str(payload),
        ]
    )
    run(["gpg", "--batch", "--no-autostart", "--verify", str(sig), str(payload)])

    pids = get_agent_pids()
    assert pids == [expected_pid], (
        f"Expected same keyroost-agent PID {expected_pid}, got {pids}"
    )
    print("OK: GPG detach-sign + verify succeeded on the same agent process")


def check_idle_exit_and_reactivation(old_pid: int) -> None:
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if not get_agent_pids():
            break
        time.sleep(0.5)
    else:
        raise AssertionError(
            f"keyroost-agent (pid={old_pid}) did not exit after idle timeout"
        )
    print(f"OK: keyroost-agent (pid={old_pid}) exited cleanly on idle timeout")

    wait_for_socket(SSH_SOCKET)
    wait_for_socket(GPG_SOCKET)

    res = run(["ssh-add", "-L"], env={"SSH_AUTH_SOCK": str(SSH_SOCKET)})
    assert AUTH_PUB_KEY in res.stdout, f"Unexpected ssh-add -L after reactivation:\n{res.stdout}"
    pids = get_agent_pids()
    assert len(pids) == 1 and pids[0] != old_pid, (
        f"Expected new keyroost-agent PID != {old_pid}, got {pids}"
    )
    print(f"OK: launchd re-activated keyroost-agent (new pid={pids[0]})")


def dump_diagnostics() -> None:
    for path in (
        Path("/var/log/sftcrd.log"),
        Path("/tmp/keyroost-agent.log"),
        PINENTRY_LOG,
    ):
        if path.exists():
            print(f"--- {path} ---", file=sys.stderr)
            print(path.read_text(errors="replace"), file=sys.stderr)
    uid = os.getuid()
    res = run(
        ["launchctl", "print", f"gui/{uid}/org.nix-community.home.keyroost-agent"],
        check=False,
    )
    print("--- launchctl print keyroost-agent ---", file=sys.stderr)
    print(res.stdout, file=sys.stderr)
    print(res.stderr, file=sys.stderr)


def main() -> int:
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            check_sftcrd()
            check_pre_activation_state()
            pid = check_ssh(tmpdir)
            check_gpg(tmpdir, pid)
            check_idle_exit_and_reactivation(pid)
    except Exception:
        dump_diagnostics()
        raise
    print("ALL MACOS E2E CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
