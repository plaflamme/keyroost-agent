{
  nixConfig = {
    extra-substituters = [ "https://smith-agent.cachix.org" ];
    extra-trusted-public-keys = [
      "smith-agent.cachix.org-1:XMa6YOehOnVfkHHREPTwAHonwp3TeiB80vXi7LxoV2c="
    ];
  };
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    rust-flake = {
      url = "github:juspay/rust-flake";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.rust-overlay.follows = "rust-overlay";
    };
    keyroost = {
      url = "github:framefilter/keyroost/v0.17.0";
      inputs.flake-parts.follows = "flake-parts";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    sftcrd.url = "github:plaflamme/sftcrd";
    home-manager = {
      url = "github:nix-community/home-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{
      self,
      nixpkgs,
      flake-parts,
      keyroost,
      sftcrd,
      home-manager,
      nix-darwin,
      ...
    }:
    let
      smithAgentModule =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/modules/smith-agent.nix ];
          services.smith-agent.package =
            lib.mkDefault
              inputs.self.packages.${pkgs.stdenv.hostPlatform.system}.smith-agent;
        };
    in
    flake-parts.lib.mkFlake { inherit inputs; } {

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      imports = [
        inputs.rust-flake.flakeModules.default
        inputs.rust-flake.flakeModules.nixpkgs
      ];

      flake = {
        homeModules = {
          smith-agent = smithAgentModule;
          default = smithAgentModule;
        };

        darwinConfigurations = import ./nix/checks/darwin.nix {
          inherit
            self
            sftcrd
            home-manager
            nix-darwin
            smithAgentModule
            ;
          pkgs = nixpkgs.legacyPackages.aarch64-darwin;
        };
      };

      perSystem =
        {
          config,
          system,
          pkgs,
          ...
        }@inputs:
        let
          keyroostctl = keyroost.packages.${system}.keyroostctl;
          eval = pkgs.lib.evalModules {
            specialArgs = { inherit pkgs; };
            modules = [
              smithAgentModule
              { _module.check = false; }
            ];
          };
          optionsDoc = pkgs.nixosOptionsDoc { options = eval.options; };
          craneLib = config.rust-project.crane-lib;
          src = config.rust-project.src;
          rustdoc = craneLib.cargoDoc (
            config.rust-project.crates.smith-agent.crane.args
            // {
              inherit src;
              pname = "smith-agent-rustdoc";
              cargoArtifacts = craneLib.buildDepsOnly (
                config.rust-project.crates.smith-agent.crane.args
                // {
                  inherit src;
                  pname = "smith-agent-rustdoc-deps";
                }
              );
              cargoDocExtraArgs = "--workspace --no-deps";
              RUSTDOCFLAGS = "-Z unstable-options --enable-index-page";
            }
          );
        in
        {
          formatter = pkgs.nixfmt-tree;

          rust-project = {
            defaults = {
              perCrate = {
                crane = {
                  args = {
                    nativeBuildInputs = [ pkgs.pkg-config ];
                    buildInputs = [ pkgs.pcsclite ];
                  };
                };
              };
            };
            crates = {
              smith-agent = {
                crane = {
                  args = {
                    meta.mainProgram = "smithd";
                    postInstall = ''
                      if [ -d "$out/bin" ]; then
                        cp ${config.packages.age-plugin-smith-agent}/bin/age-plugin-smith-agent "$out/bin/"
                      fi
                    '';
                  };
                };
              };
              age-plugin-smith-agent = {
                crane = {
                  args = {
                    nativeBuildInputs = pkgs.lib.mkForce [ ];
                    buildInputs = pkgs.lib.mkForce [ ];
                  };
                };
              };
            };
          };

          packages = {
            default = config.packages.smith-agent;
            docs = pkgs.callPackage ./nix/docs.nix {
              inherit optionsDoc rustdoc;
            };
            smith-agent-debug = craneLib.buildPackage (
              config.rust-project.crates.smith-agent.crane.args
              // {
                inherit src;
                pname = "smith-agent-debug";
                CARGO_PROFILE = "dev";
              }
            );
          };

          checks =
            let
              smith-agent = config.packages.smith-agent-debug;
              ctx = inputs // {
                inherit
                  self
                  sftcrd
                  home-manager
                  keyroostctl
                  smith-agent
                  smithAgentModule
                  ;
              };
            in
            { } // (import ./nix/checks/e2e.nix ctx) // (removeAttrs config.packages [ "default" ]);

          apps = import ./nix/apps (
            inputs
            // {
              inherit
                self
                nix-darwin
                keyroostctl
                ;
              smith-agent = config.packages.smith-agent-debug;
            }
          );

          devShells.default = config.devShells.rust;
        };
    };
}
