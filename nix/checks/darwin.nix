{
  self,
  pkgs,
  sftcrd,
  home-manager,
  nix-darwin,
  smithAgentModule,
}:
let
  lib = pkgs.lib;
  darwinModule = sftcrd.darwinModules.sftcrd;
  tests = builtins.filter (lib.meta.availableOn pkgs.stdenv.hostPlatform) (import ./tests.nix lib);

  mkTestConfig =
    { name, path, ... }:
    let
      tmpDir = "/tmp/${name}";
      mockPinentry = import ./mock-pinentry.nix { inherit pkgs tmpDir; };
      rawDef = import path;
      testDef = if builtins.isFunction rawDef then rawDef { inherit pkgs; } else rawDef;
      hostCfg = testDef.nodes.host or { };
      sftcrdConfig = hostCfg.services.sftcrd.config or null;
      usesOpenssh = hostCfg.services.openssh.enable or false;
      agentConfig = hostCfg.home-manager.users.testuser.services.smith-agent or null;
      gpgConfig = hostCfg.home-manager.users.testuser.programs.gpg or null;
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
                pkgs.age
                pkgs.openssh
                pkgs.gnupg
              ];

              home-manager.useGlobalPkgs = true;
              home-manager.useUserPackages = true;
              home-manager.backupFileExtension = "backup";
              home-manager.users.runner = {
                imports = [ smithAgentModule ];
                home.stateVersion = "24.11";
                programs = {
                  bash.enable = true;
                }
                // lib.optionalAttrs (gpgConfig != null) {
                  gpg = gpgConfig;
                };
                services.smith-agent =
                  agentConfig
                  // {
                    package = self.packages.aarch64-darwin.smith-agent-debug;
                    pinentry.package = agentConfig.pinentry.package or mockPinentry;
                  }
                  // lib.optionalAttrs (agentConfig.gpg.enable or false) {
                    gpg = (agentConfig.gpg or { }) // {
                      socket = ".gnupg/S.gpg-agent";
                      version = pkgs.gnupg.version;
                    };
                  };
                launchd.agents.smithd.config = {
                  StandardOutPath = "${tmpDir}/smithd.log";
                  StandardErrorPath = "${tmpDir}/smithd.log";
                };
              };
            }
          )
        ];
      };
    };

in
builtins.listToAttrs (map mkTestConfig tests)
