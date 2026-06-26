{
  description = "Go development environment for TrustFlow Certificate Provisioning";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        packages.default = pkgs.callPackage ./default.nix { };
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            go                     # Go compiler and CLI
            gopls                  # Go language server
            gotools                # Go tools (godoc, goimports, etc.)
            golangci-lint          # Go linter runner
            openssl                # Certificate and key inspector
            ipcalc                 # IP subnet calculator (used for agent SAN IP check)
          ];

          shellHook = ''
            echo "=================================================="
            echo "       TRUSTFLOW Go DevShell Activated            "
            echo "=================================================="
            echo "Go:      $(go version)"
            echo "Linter:  $(golangci-lint --version)"
            echo "OpenSSL: $(openssl version)"
            echo "=================================================="
          '';
        };
      }
    );
}
