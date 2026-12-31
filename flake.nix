{
  description = "Terminal UI to understand and debug an Istio service mesh";

  inputs.nixpkgs.url = "https://channels.nixos.org/nixpkgs-unstable/nixexprs.tar.xz";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      cargo = lib.importTOML ./Cargo.toml;
      forEachSystem =
        f:
        # Nixpkgs no longer supports Macs with Intel.
        lib.genAttrs [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ] (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forEachSystem (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = cargo.package.name;
          inherit (cargo.package) version;

          # Only what the build reads: editing the docs does not rebuild it.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./src
              # The tests look for the version in it.
              ./CHANGELOG.md
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;

          # The tests talk to servers of their own, with a client that wants the
          # certificates of the system. The sandbox of a build has none.
          nativeCheckInputs = [ pkgs.cacert ];
          __darwinAllowLocalNetworking = true;

          meta = {
            inherit (cargo.package) description;
            homepage = cargo.package.repository;
            license = lib.licenses.asl20;
            mainProgram = "lazyistio";
          };
        };
      });

      devShells = forEachSystem (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          packages = with pkgs; [
            clippy
            rust-analyzer
            rustfmt
            # For the lab, next to Docker.
            istioctl
            kind
            kubectl
          ];
        };
      });

      formatter = forEachSystem (pkgs: pkgs.nixfmt);
    };
}
