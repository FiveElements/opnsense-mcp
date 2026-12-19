# opnsense-mcp

[![CI](https://github.com/FiveElements/opnsense-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/FiveElements/opnsense-mcp/actions/workflows/ci.yml)
[![Release](https://github.com/FiveElements/opnsense-mcp/actions/workflows/release.yml/badge.svg)](https://github.com/FiveElements/opnsense-mcp/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/FiveElements/opnsense-mcp?sort=semver)](https://github.com/FiveElements/opnsense-mcp/releases/latest)
[![Dependabot](https://img.shields.io/badge/dependabot-auto--merge-025E8C?logo=dependabot)](https://github.com/FiveElements/opnsense-mcp/blob/main/.github/dependabot.yml)
[![Rust](https://img.shields.io/badge/rust-1.100-orange?logo=rust)](rust-toolchain.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Serveur [MCP](https://modelcontextprotocol.io) en Rust (SDK officiel `rmcp` 3.16) pour administrer **OPNsense** en sécurité depuis un agent (Claude Code…).

- **Un seul binaire** (~8 Mo), aucune dépendance d'exécution ; **~7 Mo** de working set par instance.
- **13 outils génériques** paramétrés par `kind` plutôt qu'un outil par module × méthode.
- **Sécurité par défaut** : lecture seule, secrets masqués côté serveur, sauvegarde locale avant toute écriture, dry-run/diff, confirmation humaine (élicitation) des actions destructives, rechargement du pare-feu confirmé et précédé d'une sauvegarde.

## Outils

| Outil | Rôle | Annotations |
|---|---|---|
| `list_kinds` | Types gérés (aussi en resource `opnsense://kinds`) | lecture |
| `search` | `search_*` paginé, lignes avec `uuid` | lecture |
| `get` | Objet par uuid (selects aplatis, `raw` possible) | lecture |
| `create` | Création (`dry_run`) | écriture |
| `update` | Patch partiel + **diff** (`dry_run`) | destructif, idempotent |
| `delete` | Suppression après **confirmation utilisateur** | destructif |
| `toggle` | Activer / désactiver | écriture |
| `apply` | `reconfigure` du service ; pare-feu : confirmation → sauvegarde → `firewall/filter/apply` → vérification que l'API répond | destructif |
| `service_status` / `service_control` | Services (stop/restart confirmés) | lecture / destructif |
| `wireguard_status`, `system_status` | État sans secrets | lecture |
| `find_endpoints` / `api_get` | Catalogue des 2471 endpoints et lecture GET générique sûre | lecture |

**Kinds** : `kea.subnet`, `kea.reservation`, `kea.lease`, `unbound.host_override`, `unbound.host_alias`, `wireguard.client`, `wireguard.server`, `firewall.alias`, `firewall.rule`, `core.service`.

**Resources** : `opnsense://kinds`, `opnsense://status/system`, `opnsense://status/services`, `opnsense://status/wireguard`, `opnsense://kea/leases`.

**Prompts** : `add-device`, `publish-service`, `wireguard-peer`, `rotate-psk`.

## Configuration

| Variable | Rôle | Défaut |
|---|---|---|
| `OPNSENSE_URL` | URL d'OPNsense | requis |
| `OPNSENSE_API_KEY` / `OPNSENSE_API_SECRET` | Identifiants API (jamais journalisés) | requis |
| `OPNSENSE_CA_CERT` | CA PEM pour un certificat auto-signé | — |
| `OPNSENSE_INSECURE` | Désactive la vérification TLS (déconseillé) | `false` |

Les booléens acceptent `1/0`, `true/false`, `yes/no`, `on/off`. L'URL doit être en `https` (sauf boucle locale).
| `OPNSENSE_ALLOW_WRITES` | Autorise les écritures | `false` |
| `OPNSENSE_BACKUP_DIR` / `OPNSENSE_BACKUP_KEEP` | Sauvegardes `config.xml` avant écriture | `%LOCALAPPDATA%/opnsense-mcp/backups`, 30 |
| `OPNSENSE_REDACT_PUBKEYS` | Masque aussi les clés publiques | `false` |
| `OPNSENSE_SKIP_CONFIRMATION` | Désactive l'élicitation (clients sans support) — décision de l'utilisateur | `false` |
| `MCP_TRANSPORT` | `stdio` ou `http` | `stdio` |
| `MCP_BIND` / `MCP_HTTP_TOKEN` | HTTP : boucle locale **obligatoire**, jeton ≥ 32 caractères obligatoire | `127.0.0.1:8765` |
| `OPNSENSE_MCP_LOG` | Filtre de logs (stderr) | `info` |

Exemple Claude Code (`.mcp.json`) :

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "C:/tools/opnsense-mcp.exe",
      "env": {
        "OPNSENSE_URL": "https://192.168.1.1",
        "OPNSENSE_API_KEY": "...",
        "OPNSENSE_API_SECRET": "...",
        "OPNSENSE_CA_CERT": "C:/tools/opnsense-ca.pem"
      }
    }
  }
}
```

Instance partagée en HTTP : `opnsense-mcp --transport http` avec `MCP_HTTP_TOKEN`, puis client sur `http://127.0.0.1:8765/mcp` avec l'en-tête `Authorization: Bearer <jeton>`.

## Architecture

```
src/
  config.rs          CLI/env, SecretString (Debug masqué)
  opnsense/          port OpnsenseApi + HttpClient (reqwest/rustls), ApiPath validé, détection des échecs « HTTP 200 »
  domain/            pur et testé : catalogue, registre des kinds, masquage des secrets, aplatissement/diff
  backup.rs          sauvegarde locale avec rotation (contenu jamais renvoyé)
  app/               cas d'usage et règles de sécurité (lecture seule, sauvegarde, confirmation)
  mcp/               adaptateur rmcp : outils, resources, prompts, élicitation, transport HTTP
data/opnsense_endpoints.json   catalogue généré (examples/gen_catalog.rs)
```

Les dépendances vont vers l'intérieur : `mcp → app → domain/opnsense`. La couche `app` dépend de traits (`OpnsenseApi`, `BackupStore`, `Confirmer`), d'où des tests unitaires rapides avec des doublures.

## Développement

```sh
cargo test                       # unitaires + wiremock + bout en bout MCP
cargo clippy --all-targets -- -D warnings
cargo fmt --all
cargo deny check
cargo build --release
# régénérer le catalogue
git clone --depth 1 https://github.com/opnsense/docs /tmp/opnsense-docs
cargo run --example gen_catalog -- /tmp/opnsense-docs > data/opnsense_endpoints.json
```

## CI/CD

| Workflow | Rôle |
|---|---|
| `ci.yml` | fmt, clippy, tests Linux/Windows/macOS, couverture (cargo-llvm-cov, ≥ 60 %), cargo-deny ; job agrégé `ci-success` (seul check requis sur `main`) |
| `release-please.yml` | Tient à jour une PR de release (version + `CHANGELOG.md`) à partir des [commits conventionnels](https://www.conventionalcommits.org) ; sa fusion crée le tag et la release GitHub puis appelle `release.yml` |
| `release.yml` | Binaires Windows/Linux/macOS (x86_64 + arm64), sommes SHA-256, attestation de provenance, attachés à la release |
| `dependabot.yml` + `dependabot-automerge.yml` | Mises à jour hebdomadaires groupées (crates et actions épinglées par SHA) ; **auto-merge** des correctifs/mineures dès que `ci-success` est vert, majeures en revue manuelle |

Toolchain : Rust **1.100** (`rust-toolchain.toml`), aussi version minimale (`rust-version`).

Vérifier un binaire : `gh attestation verify opnsense-mcp-<cible> --repo FiveElements/opnsense-mcp`.
