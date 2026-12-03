{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.smith-agent;
  enabledSockets =
    lib.optional cfg.ssh.enable "smithd-ssh.socket"
    ++ lib.optional cfg.gpg.enable "smithd-gpg.socket"
    ++ lib.optional cfg.age.enable "smithd-age.socket";

  verbosityFlag =
    {
      off = "-q";
      error = null;
      warn = "-v";
      info = "-vv";
      debug = "-vvv";
      trace = "-vvvv";
    }
    .${cfg.logLevel};

  agentArgs = [
    "${cfg.package}/bin/smithd"
  ]
  ++ lib.optional (verbosityFlag != null) verbosityFlag
  ++ lib.optional (cfg.gpg.version != null) "--gpg-version=${cfg.gpg.version}"
  ++ lib.optional (cfg.reader != null) "--reader=${cfg.reader}"
  ++ lib.optional (cfg.serial != null) "--serial=${toString cfg.serial}"
  ++ lib.optional (cfg.applets != "auto") "--applet=${cfg.applets}"
  ++ lib.optionals (cfg.pivSlots != null) (map (slot: "--piv-slot=${slot}") cfg.pivSlots)
  ++ lib.optional (cfg.connection != "auto") "--connection=${cfg.connection}"
  ++ lib.optional (cfg.idleTimeout != null) "--idle-timeout=${cfg.idleTimeout}"
  ++ lib.optional (
    cfg.pinentry.package != null
  ) "--pinentry=${lib.getExe' cfg.pinentry.package cfg.pinentry.program}"
  ++ lib.optional (cfg.pinCache.mode != "none") "--pin-cache=${cfg.pinCache.mode}"
  ++ lib.optional (cfg.pinCache.ttl != null) "--pin-cache-ttl=${cfg.pinCache.ttl}"
  ++ lib.optional (cfg.pinCache.maxTtl != null) "--pin-cache-max-ttl=${cfg.pinCache.maxTtl}";

  darwinSocketPath =
    socket: if lib.hasPrefix "/" socket then socket else "${config.home.homeDirectory}/${socket}";
in
{
  options.services.smith-agent = {
    enable = lib.mkEnableOption "the socket-activated smith-agent (`smithd`) user service";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The smith-agent package to use.";
    };

    ssh = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Whether to enable the SSH agent protocol socket
          (`smithd-ssh.socket` on Linux, `ssh` launchd socket on macOS).
        '';
      };

      socket = lib.mkOption {
        type = lib.types.str;
        default = "smithd/ssh.socket";
        example = "smithd/my.socket";
        description = ''
          The SSH agent's socket; interpreted as a suffix to {env}`$XDG_RUNTIME_DIR`
          on Linux, or relative to `home.homeDirectory` on macOS (unless an
          absolute path is given).
        '';
      };
    };

    gpg = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether to enable the GPG agent (Assuan) protocol socket
          (`smithd-gpg.socket` on Linux, `gpg` launchd socket on macOS).
        '';
      };

      socket = lib.mkOption {
        type = lib.types.str;
        default = "gnupg/S.gpg-agent";
        example = "smithd/gpg.socket";
        description = ''
          The GPG agent's socket; interpreted as a suffix to {env}`$XDG_RUNTIME_DIR`
          on Linux, or relative to `home.homeDirectory` on macOS (unless an
          absolute path is given).
        '';
      };

      version = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "2.5.1";
        description = ''
          Optional GnuPG version reported by the GPG agent for `GETINFO version`
          and `SCD GETINFO version`, passed via {option}`--gpg-version`. Set this
          (for example to `pkgs.gnupg.version`) to match your installed `gpg`
          client and avoid "server is older than us" warnings. When `null`,
          `smithd` uses its built-in default (`2.4.9`).
        '';
      };
    };

    age = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether to enable the age plugin protocol socket
          (`smithd-age.socket` on Linux, `age` launchd socket on macOS).
        '';
      };

      socket = lib.mkOption {
        type = lib.types.str;
        default = "smithd/age.socket";
        example = "smithd/my-age.socket";
        description = ''
          The age plugin agent's socket; interpreted as a suffix to {env}`$XDG_RUNTIME_DIR`
          on Linux, or relative to `home.homeDirectory` on macOS (unless an
          absolute path is given).
        '';
      };
    };

    reader = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Smart-card reader whose name contains this text (case-insensitive).
      '';
    };

    serial = lib.mkOption {
      type = lib.types.nullOr (lib.types.either lib.types.int lib.types.str);
      default = null;
      example = "12345678";
      description = ''
        Optional smart-card serial number to pin `smithd` to, passed via
        {option}`--serial`. Accepts a decimal integer or `0x`-prefixed
        hexadecimal string (for example `12345678` or `"0x37806840"`).
        When set, `smithd` ignores all other connected cards while still
        following the pinned card across PC/SC reader index changes.
      '';
    };

    applets = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "piv"
        "openpgp"
        "both"
      ];
      default = "auto";
      description = ''
        Smart-card applet selection passed via {option}`--applet`.
        `"auto"` enables applets that have usable SSH identities; `"piv"`,
        `"openpgp"`, and `"both"` explicitly select the corresponding applet(s).
      '';
    };

    pivSlots = lib.mkOption {
      type = lib.types.nullOr (lib.types.listOf lib.types.str);
      default = null;
      example = [
        "9a"
        "9c"
      ];
      description = ''
        Optional list of PIV slots to expose, passed via {option}`--piv-slot`
        (for example `["9a" "9c"]`, `["auth" "key-management"]`, or
        `["retired1"]`). When `null`, the default slot set (`9A`, `9C`, `9E`,
        and retired slots `82`–`95`) is used.
      '';
    };

    connection = lib.mkOption {
      type = lib.types.enum [
        "auto"
        "persistent"
        "ephemeral"
      ];
      default = "auto";
      description = ''
        Smart-card connection mode passed via {option}`--connection`.
        `"auto"` uses `"persistent"` when a single applet is active and
        `"ephemeral"` when both applets are active.
      '';
    };

    idleTimeout = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "30m";
      description = ''
        Idle timeout after which persistent smart-card sessions are released,
        passed via {option}`--idle-timeout` (for example `"30s"`, `"30m"`,
        `"1h"`, or `"0"` to disable).
      '';
    };

    pinentry = {
      package = lib.mkPackageOption pkgs "pinentry-gnome3" {
        nullable = true;
        default = null;
        extraDescription = ''
          Which pinentry interface to use. If not `null`, it sets the
          {option}`--pinentry` command line option.
        '';
      };

      program = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        example = "pinentry-wayprompt";
        description = ''
          Which program to search for in the configured `pinentry.package`.
        '';
      };
    };

    pinCache = {
      mode = lib.mkOption {
        type = lib.types.enum [
          "none"
          "memory"
          "pinentry"
        ];
        default = "none";
        description = ''
          PIN caching strategy passed via {option}`--pin-cache`.
          `"none"` disables caching; `"memory"` caches PINs in process memory
          for the configured TTL; `"pinentry"` delegates PIN caching to
          `pinentry`'s external password cache (for example GNOME Keyring,
          KWallet, or macOS Keychain).
        '';
      };

      ttl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "10m";
        description = ''
          Sliding TTL for cached PINs passed via {option}`--pin-cache-ttl`
          (for example `"30s"`, `"10m"`, `"1h"`).
        '';
      };

      maxTtl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "1h";
        description = ''
          Optional absolute maximum lifetime for cached PINs passed via
          {option}`--pin-cache-max-ttl` (`"0"` disables the cap).
        '';
      };
    };

    logLevel = lib.mkOption {
      type = lib.types.enum [
        "off"
        "error"
        "warn"
        "info"
        "debug"
        "trace"
      ];
      default = "error";
      description = ''
        Verbosity level for `smithd` logging, mapped to
        {option}`-q` / {option}`-v` flags.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.ssh.enable || cfg.gpg.enable || cfg.age.enable;
        message = "services.smith-agent: at least one of `ssh.enable`, `gpg.enable`, or `age.enable` must be true.";
      }
      {
        assertion = !(cfg.gpg.enable && cfg.applets == "piv");
        message = "services.smith-agent: `gpg.enable` cannot be used with `applets = \"piv\"` because GPG agent support requires an OpenPGP applet.";
      }
      {
        assertion = !(cfg.age.enable && cfg.applets == "openpgp");
        message = "services.smith-agent: `age.enable` cannot be used with `applets = \"openpgp\"` because age plugin support requires a PIV applet.";
      }
    ];

    # Grab the default binary name and fallback to expected value if `meta.mainProgram` not set
    services.smith-agent.pinentry.program = lib.mkOptionDefault (
      cfg.pinentry.package.meta.mainProgram or "pinentry"
    );

    home.packages = [ cfg.package ];

    home.sessionVariables = lib.mkIf (cfg.age.enable && cfg.age.socket != "smithd/age.socket") {
      SMITH_AGE_SOCK =
        if pkgs.stdenv.hostPlatform.isLinux then
          "\${XDG_RUNTIME_DIR}/${cfg.age.socket}"
        else
          darwinSocketPath cfg.age.socket;
    };

    sshAuthSock = lib.mkIf cfg.ssh.enable {
      enable = true;
      initialization =
        let
          socketPath =
            if pkgs.stdenv.hostPlatform.isLinux then
              "\${XDG_RUNTIME_DIR}/${cfg.ssh.socket}"
            else
              darwinSocketPath cfg.ssh.socket;
        in
        {
          bash = ''export SSH_AUTH_SOCK="${socketPath}"'';
          fish = ''set -x SSH_AUTH_SOCK "${socketPath}"'';
          nushell =
            if pkgs.stdenv.hostPlatform.isLinux then
              "$env.SSH_AUTH_SOCK = $env.XDG_RUNTIME_DIR/${cfg.ssh.socket}"
            else
              ''$env.SSH_AUTH_SOCK = "${socketPath}"'';
        };
      systemd.socketProviderUnit = lib.mkIf pkgs.stdenv.hostPlatform.isLinux "smithd.service";
    };

    systemd.user = lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
      sockets = {
        "smithd-ssh" = lib.mkIf cfg.ssh.enable {
          Unit.Description = "smithd SSH socket activation";
          # systemd specifier syntax; %t is the user runtime directory ($XDG_RUNTIME_DIR)
          Socket = {
            Service = "smithd.service";
            ListenStream = [ "%t/${cfg.ssh.socket}" ];
            FileDescriptorName = "ssh";
            SocketMode = "0600";
          };
          Install.WantedBy = [ "sockets.target" ];
        };

        "smithd-gpg" = lib.mkIf cfg.gpg.enable {
          Unit.Description = "smithd GPG socket activation";
          # systemd specifier syntax; %t is the user runtime directory ($XDG_RUNTIME_DIR)
          Socket = {
            Service = "smithd.service";
            ListenStream = [ "%t/${cfg.gpg.socket}" ];
            FileDescriptorName = "gpg";
            SocketMode = "0600";
            DirectoryMode = "0700";
          };
          Install.WantedBy = [ "sockets.target" ];
        };

        "smithd-age" = lib.mkIf cfg.age.enable {
          Unit.Description = "smithd age plugin socket activation";
          # systemd specifier syntax; %t is the user runtime directory ($XDG_RUNTIME_DIR)
          Socket = {
            Service = "smithd.service";
            ListenStream = [ "%t/${cfg.age.socket}" ];
            FileDescriptorName = "age";
            SocketMode = "0600";
            DirectoryMode = "0700";
          };
          Install.WantedBy = [ "sockets.target" ];
        };
      };

      services."smithd" = {
        Unit = {
          Description = "smith-agent daemon (smithd)";
          Requires = enabledSockets;
          After = enabledSockets;
          RefuseManualStart = true;
        };
        Service = {
          ExecStart = lib.concatMapStringsSep " " lib.escapeShellArg agentArgs;
        };
      };
    };

    launchd.agents.smithd = lib.mkIf pkgs.stdenv.hostPlatform.isDarwin {
      enable = true;
      config = {
        ProgramArguments = agentArgs;
        ProcessType = "Background";
        # KeepAlive is intentionally unset so idle exit works cleanly and launchd
        # restarts the agent on the next socket connection.
        # SockPathName implies SockFamily = "Unix" (Home Manager's SockFamily
        # option only accepts "IPv4" | "IPv6").
        Sockets =
          lib.optionalAttrs cfg.ssh.enable {
            ssh = {
              SockType = "stream";
              SockPathName = darwinSocketPath cfg.ssh.socket;
              SockPathMode = 384; # 0600 in decimal; property lists do not support octal
            };
          }
          // lib.optionalAttrs cfg.gpg.enable {
            gpg = {
              SockType = "stream";
              SockPathName = darwinSocketPath cfg.gpg.socket;
              SockPathMode = 384; # 0600 in decimal; property lists do not support octal
            };
          }
          // lib.optionalAttrs cfg.age.enable {
            age = {
              SockType = "stream";
              SockPathName = darwinSocketPath cfg.age.socket;
              SockPathMode = 384; # 0600 in decimal; property lists do not support octal
            };
          };
      };
    };
  };
}
