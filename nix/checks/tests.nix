lib:
let
  suites = [
    "piv"
    "openpgp"
    "dual"
    "gpg"
  ];
in
lib.concatMap (
  suite:
  map (
    file:
    let
      test = lib.strings.removeSuffix ".nix" file;
    in
    {
      name = "e2e-${suite}-${test}";
      path = ./. + "/${suite}/${file}";
    }
  ) (builtins.attrNames (builtins.readDir (./. + "/${suite}")))
) suites
++ [
  {
    name = "e2e-pin-cache";
    path = ./pin-cache.nix;
  }
  {
    name = "e2e-pinentry-cache";
    path = ./pinentry-cache.nix;
  }
  {
    name = "e2e-card-swap";
    path = ./card-swap.nix;
    meta.platforms = lib.platforms.linux;
  }
]
