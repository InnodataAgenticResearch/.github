{
  description = "InnodataAgenticResearch organization standards, reusable workflows, and shared shac policies";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    shac-src = {
      url = "github:shac-project/shac/7cd3f482a04f0fa6c4432f00ca495b2cc4fb288e";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      shac-src,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      shacFor = pkgs: pkgs.callPackage ./nix/shac.nix { src = shac-src; };
    in
    {
      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            (shacFor pkgs)
            nixfmt
            statix
            deadnix
            git
          ];
        };
      });

      checks = forAllSystems (pkgs: {
        ci =
          pkgs.runCommand "org-github-ci"
            {
              nativeBuildInputs = with pkgs; [
                (shacFor pkgs)
                nixfmt
                statix
                deadnix
                git
              ];
            }
            ''
              cp -r ${self} src
              chmod -R u+w src
              cd src
              export HOME="$TMPDIR/home" LANG=C.UTF-8 TZ=UTC
              mkdir -p "$HOME"
              git init -q
              git config user.email "ci@example.com"
              git config user.name "CI"
              git add -A
              git commit -q -m "ci snapshot"
              nixfmt --check flake.nix nix/shac.nix
              statix check flake.nix
              statix check nix/shac.nix
              deadnix --fail flake.nix nix/shac.nix
              shac test
              shac check --all
              touch $out
            '';
      });
    };
}
