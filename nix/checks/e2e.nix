{
  self,
  pkgs,
  sftcrd,
  home-manager,
  keyroostctl,
  smith-agent,
  smithAgentModule,
  system,
  ...
}:
let
  nixosModule = sftcrd.nixosModules.sftcrd;
  tests = builtins.filter (pkgs.lib.meta.availableOn pkgs.stdenv.hostPlatform) (
    import ./tests.nix pkgs.lib
  );

  mkCheck =
    { name, path, ... }:
    let
      tmpDir = "/tmp/${name}";
      mockPinentry = import ./mock-pinentry.nix { inherit pkgs tmpDir; };
    in
    {
      inherit name;
      value = pkgs.testers.runNixOSTest {

        inherit name;

        imports = [
          path
        ];

        sshBackdoor.enable = true;

        nodes = {
          host =
            {
              lib,
              pkgs,
              ...
            }:
            {
              imports = [
                nixosModule
                home-manager.nixosModules.home-manager
              ];

              users.users.testuser = {
                isNormalUser = true;
                linger = true;
              };

              # Ensure Home Manager links user systemd socket units before linger-users starts user@1000.
              systemd.services."home-manager-testuser".before = [ "linger-users.service" ];

              home-manager.useGlobalPkgs = true;
              home-manager.users.testuser = {
                imports = [ smithAgentModule ];
                home.stateVersion = "26.11";
                programs.bash.enable = true;
                services.smith-agent = {
                  package = smith-agent;
                  pinentry.package = lib.mkDefault mockPinentry;
                };
              };

              services.sftcrd = {
                enable = true;
                log-level = "trace";
              };

              environment.systemPackages = [
                pkgs.gnupg
                pkgs.openssl
                pkgs.openssh
                pkgs.yubico-piv-tool
                keyroostctl
                smith-agent
                mockPinentry
              ];
            };
        };

        testScript = pkgs.lib.mkBefore ''
          import shlex

          start_all()
          tmp_dir = "${tmpDir}"
          host.succeed(f"mkdir -p {tmp_dir} && chmod 1777 {tmp_dir}")
          host.wait_for_unit("pcscd.socket")
          host.wait_for_unit("sftcrd.service")

          ssh_socket = "/run/user/1000/smithd/ssh.socket"
          gpg_socket = "/run/user/1000/gnupg/S.gpg-agent"
          age_socket = "/run/user/1000/smithd/age.socket"

          def keyroostctl(args, pin="123456", admin_pin="12345678", mgmt="010203040506070801020304050607080102030405060708", **kwargs):
              env_parts = []
              if pin:
                  env_parts.append(f"PIN={pin}")
              if admin_pin:
                  env_parts.append(f"ADMIN_PIN={admin_pin}")
              if mgmt:
                  env_parts.append(f"MGMT={mgmt}")
              for key, value in kwargs.items():
                  env_parts.append(f"{key}={value}")
              env_str = " ".join(env_parts) + " " if env_parts else ""
              cmd = f"{env_str}keyroostctl {args}"
              return host.succeed(cmd)

          def run_user(cmd):
              inner = f"XDG_RUNTIME_DIR=/run/user/1000 bash -il -c {shlex.quote(cmd)}"
              return host.succeed(f"su - testuser -c {shlex.quote(inner)}")

          def run_user_fail(cmd):
              inner = f"XDG_RUNTIME_DIR=/run/user/1000 bash -il -c {shlex.quote(cmd)}"
              return host.fail(f"su - testuser -c {shlex.quote(inner)}")

          def wait_for_sshd():
              host.wait_for_unit("sshd.service")

          def wait_for_agent_sockets(ssh=True, gpg=False, age=False):
              host.wait_for_unit("user@1000.service")
              host.wait_for_unit("home-manager-testuser.service")
              if ssh:
                  host.wait_for_unit("smithd-ssh.socket", "testuser")
                  host.wait_for_file(ssh_socket)
              if gpg:
                  host.wait_for_unit("smithd-gpg.socket", "testuser")
                  host.wait_for_file(gpg_socket)
              if age:
                  host.wait_for_unit("smithd-age.socket", "testuser")
                  host.wait_for_file(age_socket)

          def ssh_auth(pub_file):
              cmd = (
                  "ssh -n "
                  "-o BatchMode=yes "
                  "-o StrictHostKeyChecking=no "
                  "-o UserKnownHostsFile=/dev/null "
                  "-o IdentitiesOnly=yes "
                  f"-i {shlex.quote(str(pub_file))} "
                  "-T testuser@localhost echo ok"
              )
              return run_user(cmd).strip()

          def get_agent_pid():
              return run_user("systemctl --user show -p MainPID --value smithd.service").strip()

          ${mockPinentry.pythonHelper}
        '';
      };
    };
in
pkgs.lib.optionalAttrs (system == "x86_64-linux") (builtins.listToAttrs (map mkCheck tests))
// pkgs.lib.optionalAttrs (system == "aarch64-darwin") {
  darwin-module = pkgs.linkFarm "darwin-e2e-systems" (
    (pkgs.lib.mapAttrsToList (name: cfg: {
      name = "system-${name}";
      path = cfg.system;
    }) self.darwinConfigurations)
    ++ (pkgs.lib.mapAttrsToList (name: app: {
      name = "app-${name}";
      path = app.program;
    }) (self.apps.aarch64-darwin or { }))
  );
}
