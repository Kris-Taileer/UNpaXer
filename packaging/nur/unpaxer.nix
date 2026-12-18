{ callPackage, fetchFromGitHub }:
callPackage ../nix/unpaxer.nix {
  version = "0.3.2";
  src = fetchFromGitHub {
    owner = "Kris-Taileer";
    repo = "UNpaXer";
    tag = "v0.3.2";
    hash = "sha256-dX8aU/WWrGiEbR8ZEz/1mZigH7TjeFal6jRmTOqo56o=";
  };
  cargoHash = "sha256-b05SjcUhURssNwFV5stI37WTgHik0Cwp4yK5vVdLaaE=";
}
