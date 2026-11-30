{
  self,
  pkgs,
  sftcrd,
  home-manager,
  nix-darwin,
  keyroostAgentModule,
}:
let
  lib = pkgs.lib;
  darwinModule = sftcrd.darwinModules.sftcrd;
  mockPinentry = import ./mock-pinentry.nix { inherit pkgs; };
  tests = import ./tests.nix lib;

  mkTestConfig =
    { name, path }:
    let
      rawDef = import path;
      testDef = if builtins.isFunction rawDef then rawDef { inherit pkgs; } else rawDef;
      hostCfg = testDef.nodes.host or { };
      sftcrdConfig = hostCfg.services.sftcrd.config or null;
      usesOpenssh = hostCfg.services.openssh.enable or false;
      agentConfig = hostCfg.home-manager.users.testuser.services.keyroost-agent or null;
    in
    {
      inherit name;
      value = nix-darwin.lib.darwinSystem {
        system = "aarch64-darwin";
        modules = [
          darwinModule
          {
            nixpkgs.hostPlatform = "aarch64-darwin";
            system.stateVersion = 6;
            nix.enable = false;
            services.openssh.enable = usesOpenssh;
            services.sftcrd = {
              enable = true;
              log-level = "trace";
              config = sftcrdConfig;
            };
          }
        ]
        ++ lib.optionals (agentConfig != null) [
          home-manager.darwinModules.home-manager
          (
            { pkgs, ... }:
            {
              system.primaryUser = "runner";
              users.users.runner.home = "/Users/runner";

              environment.systemPackages = [
                pkgs.openssh
                pkgs.gnupg
              ];

              home-manager.useGlobalPkgs = true;
              home-manager.useUserPackages = true;
              home-manager.users.runner = {
                imports = [ keyroostAgentModule ];
                home.stateVersion = "24.11";
                programs.bash.enable = true;
                services.keyroost-agent =
                  agentConfig
                  // {
                    package = self.packages.aarch64-darwin.keyroost-agent-debug;
                    pinentry.package = agentConfig.pinentry.package or mockPinentry;
                  }
                  // lib.optionalAttrs (agentConfig.gpg.enable or false) {
                    gpg = (agentConfig.gpg or { }) // {
                      socket = ".gnupg/S.gpg-agent";
                      version = pkgs.gnupg.version;
                    };
                  };
                launchd.agents.keyroost-agent.config = {
                  StandardOutPath = "/tmp/keyroost-agent.log";
                  StandardErrorPath = "/tmp/keyroost-agent.log";
                };
              };
            }
          )
        ];
      };
    };

  launchdConfig = nix-darwin.lib.darwinSystem {
    system = "aarch64-darwin";
    modules = [
      home-manager.darwinModules.home-manager
      darwinModule
      (
        { pkgs, ... }:
        {
          nixpkgs.hostPlatform = "aarch64-darwin";
          system.stateVersion = 6;
          system.primaryUser = "runner";
          nix.enable = false;

          users.users.runner.home = "/Users/runner";

          environment.systemPackages = [
            pkgs.openssh
            pkgs.gnupg
          ];

          services.sftcrd = {
            enable = true;
            log-level = "trace";
            config = {
              serial = 12345;
              piv.slots."9a".key = "p256";
              pgp.slots = {
                sign.key = ''
                  -----BEGIN PRIVATE KEY-----
                  MC4CAQAwBQYDK2VwBCIEIPKfAnomN2aIqLDYpfKVtY44p0gk3dIeL+8i2z5Lxdkn
                  -----END PRIVATE KEY-----
                '';
                decrypt.key = ''
                  -----BEGIN PRIVATE KEY-----
                  MC4CAQAwBQYDK2VuBCIEIMCMq/pbF7AsGLIKD1QloZBXh9VWQw5cYxaYt9WzQqVr
                  -----END PRIVATE KEY-----
                '';
                auth.key = ''
                  -----BEGIN PRIVATE KEY-----
                  MC4CAQAwBQYDK2VwBCIEIDug8A3YmeARd48UCJZ/SeoZEw5hyuygyXbcF5scdEsw
                  -----END PRIVATE KEY-----
                '';
              };
            };
          };

          home-manager.useGlobalPkgs = true;
          home-manager.useUserPackages = true;
          home-manager.users.runner = {
            imports = [ keyroostAgentModule ];
            home.stateVersion = "24.11";
            programs.bash.enable = true;
            services.keyroost-agent = {
              enable = true;
              package = self.packages.aarch64-darwin.keyroost-agent-debug;
              ssh.enable = true;
              gpg = {
                enable = true;
                socket = ".gnupg/S.gpg-agent";
                version = pkgs.gnupg.version;
              };
              applets = "openpgp";
              connection = "persistent";
              idleTimeout = "5s";
              logLevel = "debug";
              pinentry.package = mockPinentry;
            };
            launchd.agents.keyroost-agent.config = {
              StandardOutPath = "/tmp/keyroost-agent.log";
              StandardErrorPath = "/tmp/keyroost-agent.log";
            };
          };
        }
      )
    ];
  };
in
(builtins.listToAttrs (map mkTestConfig tests))
// {
  e2e-darwin-launchd = launchdConfig;
}
