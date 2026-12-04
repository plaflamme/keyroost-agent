lib:
let
  suites = [
    "age"
    "core"
    "gpg"
    "ssh"
  ];

  metaByName = {
    e2e-core-card-swap.platforms = lib.platforms.linux;
  };

  collectTests =
    prefix: dir:
    lib.concatMap (
      entry:
      let
        type = (builtins.readDir dir).${entry};
        path = dir + "/${entry}";
      in
      if type == "directory" then
        collectTests "${prefix}-${entry}" path
      else if lib.hasSuffix ".nix" entry then
        let
          test = lib.removeSuffix ".nix" entry;
          name = "${prefix}-${test}";
        in
        [
          (
            {
              inherit name path;
            }
            // lib.optionalAttrs (metaByName ? ${name}) {
              meta = metaByName.${name};
            }
          )
        ]
      else
        [ ]
    ) (builtins.attrNames (builtins.readDir dir));
in
lib.concatMap (suite: collectTests "e2e-${suite}" (./. + "/${suite}")) suites
