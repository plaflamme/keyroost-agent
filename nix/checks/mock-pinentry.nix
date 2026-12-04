{
  pkgs,
  tmpDir ? "/tmp",
}:
let
  responsesPath = "${tmpDir}/pinentry-responses";
  logPath = "${tmpDir}/pinentry-commands.log";

  pkg = pkgs.writeScriptBin "pinentry" ''
    #!${pkgs.python3}/bin/python3
    import fcntl
    import os
    import sys

    responses_path = os.environ.get("MOCK_PINENTRY_RESPONSES", "${responsesPath}")
    log_path = os.environ.get("MOCK_PINENTRY_LOG", "${logPath}")


    def reply(line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


    def log_command(line: str) -> None:
        if not log_path:
            return
        try:
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass


    def pop_response() -> tuple[str | None, str | None]:
        if not os.path.exists(responses_path):
            return None, "ERR 83886179 Mock pinentry response file missing"

        with open(responses_path, "r+", encoding="utf-8") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            lines = f.read().splitlines()
            if not lines:
                return None, "ERR 83886179 Mock pinentry response file exhausted"
            first, rest = lines[0], lines[1:]
            f.seek(0)
            f.truncate()
            if rest:
                f.write("\n".join(rest) + "\n")
            f.flush()
            return first, None


    reply("OK Pleased to meet you")

    for raw_line in sys.stdin:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue

        log_command(line)
        cmd = line.split(" ", 1)[0].upper()

        if cmd == "BYE":
            reply("OK closing connection")
            break
        elif cmd == "GETPIN":
            entry, err = pop_response()
            if err is not None:
                reply(err)
            elif entry.startswith("ERR "):
                reply(entry)
            elif entry == "":
                reply("OK")
            else:
                encoded = entry.replace("%", "%25")
                reply(f"D {encoded}")
                reply("OK")
        else:
            reply("OK")
  '';
in
pkg.overrideAttrs (old: {
  passthru = (old.passthru or { }) // {
    inherit responsesPath logPath;
    pythonHelper = ''
      class MockPinentry:
          responses_path = "${responsesPath}"
          log_path = "${logPath}"

          def set_responses(self, *responses: str) -> None:
              content = "".join(f"{r}\n" for r in responses)
              host.succeed(
                  f"printf %s {shlex.quote(content)} > {self.responses_path} "
                  f"&& chmod 666 {self.responses_path}"
              )

          def clear_responses(self) -> None:
              self.set_responses()

          def cancel(self) -> None:
              self.set_responses("ERR 83886179 Operation cancelled")

          def read_log(self) -> str:
              return host.succeed(f"cat {self.log_path}")

      pinentry = MockPinentry()
    '';
  };
})
