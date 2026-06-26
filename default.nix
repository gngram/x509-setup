{ pkgs ? import <nixpkgs> { } }:

pkgs.buildGoModule {
  pname = "x509-setup";
  version = "0.1.0";

  src = ./.;

  # Zero external dependencies
  vendorHash = null;

  subPackages = [ "apps/ca-server" "apps/ca-client" ];

  postInstall = ''
    mv $out/bin/ca-server $out/bin/x509-server
    mv $out/bin/ca-client $out/bin/x509-client
  '';

  meta = with pkgs.lib; {
    description = "mTLS Certificate Authority and Provisioning Client/Server";
    homepage = "https://github.com/gngram/x509-setup";
    license = licenses.mit;
    platforms = platforms.all;
  };
}
