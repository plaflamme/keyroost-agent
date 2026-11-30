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
              home-manager.backupFileExtension = "backup";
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

in
builtins.listToAttrs (map mkTestConfig tests)
