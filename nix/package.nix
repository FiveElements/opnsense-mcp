{
  lib,
  cacert,
  rustPackages_1_100,
  versionCheckHook,
}:
let
  # Version lue dans Cargo.toml : release-please la met à jour, rien à modifier ici.
  cargoToml = lib.importTOML ../Cargo.toml;
in
# rust-version = "1.100" : le rustPlatform par défaut de nixpkgs (1.99 à ce jour) refuserait de compiler.
# Quand nixpkgs passera rust à 1.100, remplacer par rustPlatform.
rustPackages_1_100.rustPlatform.buildRustPackage {
  pname = "opnsense-mcp";
  inherit (cargoToml.package) version;

  # Tout le dépôt sauf ce qui n'entre pas dans le build : modifier docs/, .github/, nix/ ou les exemples NixOS ne
  # recompile pas. Liste d'exclusion plutôt que d'inclusion : un nouveau fichier embarqué (include_str!) reste visible.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.difference ../. (
      lib.fileset.unions [
        ../.github
        ../docs
        ../nix
        ../flake.nix
        ../CHANGELOG.md
        ../examples/nixos
        ../examples/mcp-client
        (lib.fileset.maybeMissing ../flake.lock)
        (lib.fileset.maybeMissing ../target)
        (lib.fileset.maybeMissing ../result)
      ]
    );
  };

  # Pas de dépendance git dans Cargo.lock : aucun hash à maintenir.
  cargoLock.lockFile = ../Cargo.lock;

  # TLS : rustls + aws-lc-rs, pas d'OpenSSL. aws-lc-sys compile avec le builder « cc » sur x86_64/aarch64 Linux et
  # macOS : ni cmake, ni perl, ni go, ni clang (bindings pré-générés).
  # Repli si une cible l'exige : nativeBuildInputs = [ cmake ]; dontUseCmakeConfigure = true;
  # Le cargo-setup-hook de nixpkgs exporte AWS_LC_SYS_USE_SYSTEM=1 (aws-lc système attendu) pendant configurePhase :
  # on le retire juste avant le build pour compiler les sources vendorisées, version figée par Cargo.lock. Même shell
  # pour buildPhase et checkPhase : le check en profite aussi.
  preBuild = ''
    unset AWS_LC_SYS_USE_SYSTEM
  '';

  # Les tests ouvrent des serveurs wiremock et des sockets sur 127.0.0.1 ou dans le répertoire temporaire : possible
  # dans la sandbox Linux (interface lo, sans réseau externe) ; sous macOS il faut l'autoriser explicitement.
  __darwinAllowLocalNetworking = true;
  # Racines publiques pour le vérificateur TLS par défaut (SSL_CERT_FILE) : la sandbox n'a pas /etc/ssl.
  nativeCheckInputs = [ cacert ];

  # cargo test en profil debug : évite une seconde compilation LTO fat (profil release) pour les tests.
  checkType = "debug";

  doInstallCheck = true;
  nativeInstallCheckInputs = [ versionCheckHook ];
  versionCheckProgramArg = "--version";

  meta = {
    inherit (cargoToml.package) description;
    homepage = "https://github.com/FiveElements/opnsense-mcp";
    changelog = "https://github.com/FiveElements/opnsense-mcp/blob/v${cargoToml.package.version}/CHANGELOG.md";
    license = lib.licenses.mit;
    mainProgram = "opnsense-mcp";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
