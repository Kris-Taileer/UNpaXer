{ callPackage, fetchFromGitHub }:
callPackage ../nix/unpaxer.nix {
  version = "0.3.1";
  src = fetchFromGitHub {
    owner = "Kris-Taileer";
    repo = "UNpaXer";
    tag = "v0.3.1";
    hash = "sha256-awebF0GL3CpJBbMI9Ej5kj+VX+PWeeBpaHhn+hZmEMM=";
  };
  cargoHash = "sha256-yxk85vHhRI/g+X/cLFQNlK//P5uzKRXoHT8Yj8eMltU=";
}
