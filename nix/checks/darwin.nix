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

  standaloneTests = [
    {
      suite = "piv";
      name = "list-identities";
    }
    {
      suite = "piv";
      name = "sign";
    }
    {
      suite = "piv";
      name = "slots";
    }
    {
      suite = "openpgp";
      name = "list-identities";
    }
    {
      suite = "openpgp";
      name = "sign";
    }
    {
      suite = "gpg";
      name = "sign";
    }
    {
      suite = "gpg";
      name = "decrypt";
    }
  ];

  mkStandaloneConfig =
    { suite, name }:
    let
      rawDef = import (./. + "/${suite}/${name}.nix");
      testDef = if builtins.isFunction rawDef then rawDef { inherit pkgs; } else rawDef;
      sftcrdConfig = testDef.nodes.host.services.sftcrd.config or null;
    in
    {
      name = "e2e-${suite}-${name}";
      value = nix-darwin.lib.darwinSystem {
        system = "aarch64-darwin";
        modules = [
          darwinModule
          {
            nixpkgs.hostPlatform = "aarch64-darwin";
            system.stateVersion = 6;
            nix.enable = false;
            services.sftcrd = {
              enable = true;
              log-level = "trace";
              config = sftcrdConfig;
            };
          }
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
            services.keyroost-agent = {
              enable = true;
              package = self.packages.aarch64-darwin.keyroost-agent;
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
(builtins.listToAttrs (map mkStandaloneConfig standaloneTests))
// {
  e2e-darwin-launchd = launchdConfig;
}
