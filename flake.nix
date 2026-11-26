{
  description = "Local fail-closed supervisor proxy between dsh-tui and OpenCode Go";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in
    {
      # rustc is not on PATH on this machine. scripts/update-jev-proxy.sh enters
      # this shell and runs cargo against the working tree.
      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          cargo
          clippy
          rustc
          rustfmt
        ];
      };
    };
}
