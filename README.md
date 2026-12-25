<p align="center">
  <img src="assets/logo.svg" alt="Logo Sentinel Net" width="128" height="128" />
</p>

<h1 align="center">Sentinel Net</h1>

<p align="center">
  <a href="https://github.com/abiyeenzo/sentinel-net/actions/workflows/test.yml"><img src="https://github.com/abiyeenzo/sentinel-net/actions/workflows/test.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/abiyeenzo/sentinel-net/actions/workflows/release.yml"><img src="https://github.com/abiyeenzo/sentinel-net/actions/workflows/release.yml/badge.svg" alt="Build &amp; Package Multi-OS Executables" /></a>
  <a href="https://github.com/abiyeenzo/sentinel-net/releases/latest"><img src="https://img.shields.io/github/v/release/abiyeenzo/sentinel-net?label=Release" alt="Latest Release" /></a>
</p>

Plateforme autonome d'audit réseau défensif, de **corrélation de vulnérabilités CVE** et de **reconnaissance OSINT** écrite en **Go** (bibliothèque standard uniquement, aucune dépendance externe, aucun runtime à installer). Elle combine une **interface graphique de bureau inspirée de Zenmap** et une **ligne de commande directe inspirée de Nmap**, sur **Windows**, **macOS** et **Linux**.

> **Usage responsable :** tout scan actif exige une confirmation explicite d'autorisation (`-y` ou `--authorized`). N'auditez que des systèmes et périmètres dont vous avez la responsabilité ou l'autorisation écrite.

---

<p align="center">
  <img src="docs/capture.png" alt="Console graphique de Sentinel Net après un scan de la machine locale" width="900" />
</p>

## Fonctionnalités principales

- **Surveillance** : `watch` répète le contrôle et alerte par e-mail ou webhook quand la situation se dégrade.
- **Rapport dirigeant** : une page en français, trois priorités, leur correction et la preuve avant/après.
- **Base CVE hors ligne** : données NVD et CISA KEV intégrées, correctifs Debian et Ubuntu avec `update-db`.
- **Scan TCP multi-hôtes rapide et déterministe** : IPv4, IPv6, sous-réseaux CIDR (`/22` a `/32`), plages d'IP, cadences `-T1` a `-T5` et profils métier (`quick`, `web`, `database`, `infra`, `containers`, `iot`, `top100`).
- **Corrélation CVE avec scope affecté et liens officiels (`--vuln`, `--script=vuln`, `--cve-online`)** : identification passive des versions logicielles (CPE 2.3), affichage du **périmètre exact des versions vulnérables** (ex. `>= 8.5p1, < 9.8p1`), de la **version corrigée**, des réserves de rétroportage Linux et des **liens directs cliquables vers NIST NVD, CVE.org et l'avis éditeur** (catalogue hors-ligne intégré + enrichissement optionnel en direct via l'API NIST NVD v2.0).
- **Suite complète de reconnaissance OSINT (`sentinel-net osint`, `--osint`)** : collecte parallèle DNS (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `PTR`), contrôle anti-spoofing **SPF / DMARC**, détection de l'écosystème SaaS/Cloud, découverte passive de sous-domaines via les journaux de transparence des certificats **`crt.sh`**, attribution **RDAP / WHOIS** (registrar, DNSSEC, bloc IP, contact abuse), **ASN BGP** et inspection optionnelle `security.txt` (RFC 9116) / `robots.txt`.
- **Interface graphique de bureau (style Zenmap)** : binaire GUI dédié sous Windows sans fenêtre console, bundle `.app` Cocoa `WKWebView` universel sous macOS, paquet `.deb` sous Linux, avec sept onglets (`Sortie Nmap`, `Ports / Hotes`, `Vulnerabilites & CVE`, `OSINT & Recon`, `Topologie`, `Risques & Drift`, `Guide CLI`).
- **Suivi d'intégrité et rapports multi-formats (`-oA`)** : baselines signées SHA-256 (`--save-baseline`, `--compare`, `--fail-on-drift`) et exports Nmap `.txt`, `JSON`, `HTML` autonome, `SARIF 2.1.0`, `Markdown` et `CSV`.

---

## Téléchargement et installation (Windows, macOS, Linux)

Tous les exécutables et installateurs précompilés (avec empreintes `SHA256SUMS.txt`) sont disponibles sur **[GitHub Releases](https://github.com/abiyeenzo/sentinel-net/releases/latest)**.

À partir de la version 1.3.0, chaque fichier porte une attestation de provenance vérifiable :

```bash
gh attestation verify <fichier> --repo abiyeenzo/sentinel-net
```

### Windows (x64 & ARM64)

1. **Installateur graphique (`sentinel-net-setup-windows-amd64.exe`)** : installe l'interface graphique (`sentinel-net-gui.exe` sans fenêtre console) et la CLI (`sentinel-net.exe`), crée les raccourcis Bureau / Menu Démarrer avec icône et configure automatiquement le `PATH`.
2. **Exécutable graphique portable (`sentinel-net-gui-windows-amd64.exe`)** : un seul `.exe` à lancer par double-clic, sans installation.
3. **Installation en une ligne PowerShell** :

```powershell
irm https://raw.githubusercontent.com/abiyeenzo/sentinel-net/main/scripts/install.ps1 | iex
```

### macOS (Apple Silicon & Intel)

1. **Application native macOS (`Sentinel-Net-macOS-universal.dmg`)** : glissez `Sentinel Net.app` dans `Applications` et ouvrez-la directement (fenêtre Cocoa `WKWebView` universelle `arm64` + `x86_64`).
2. **Installation CLI en une ligne** :

```bash
curl -fsSL https://raw.githubusercontent.com/abiyeenzo/sentinel-net/main/scripts/install.sh | sh
```

### Linux (Debian / Ubuntu / Kali & binaires statiques)

1. **Paquet bureau & CLI `.deb` (`sentinel-net_2.0.0_amd64.deb` ou `arm64.deb`)** :

```bash
sudo apt install ./sentinel-net_2.0.0_amd64.deb
```

2. **Installation rapide toutes distributions** :

```bash
curl -fsSL https://raw.githubusercontent.com/abiyeenzo/sentinel-net/main/scripts/install.sh | sh
```

---

## Interface graphique (style Zenmap)

Lancez l'application depuis son icône Bureau / Applications, ou via la commande :

```bash
sentinel-net gui
```

---

## Commandes rapides en terminal (style Nmap + OSINT)

Consultez le **[Guide complet des commandes (`docs/CLI.md`)](docs/CLI.md)** pour toutes les options et équivalences Nmap.

```bash
# Reconnaissance OSINT passive d'un domaine ou d'une IP publique (DNS, SPF/DMARC, crt.sh, RDAP, ASN)
sentinel-net osint exemple.com

# Audit de vulnérabilités CVE avec scope des versions affectées et liens NVD / CVE.org
sentinel-net -sV --vuln 192.168.1.10 -y

# Audit complet tout-en-un : services + TLS X.509 + HTTP + CVE + enrichissement OSINT
sentinel-net -A --osint -R exemple.com -y

# Scanner un sous-réseau /24 rapidement (-T4) et n'afficher que les ports ouverts (--open)
sentinel-net -F -T4 --open 192.168.1.0/24 -y

# Générer tous les formats d'un coup : .txt (Nmap), .json, .html et .sarif (-oA)
sentinel-net -A --vuln 192.168.1.10 -oA rapport-audit -y

# Contrôler en CI qu'aucune CVE ou exposition >= high n'est présente (code retour 3 sinon)
sentinel-net -A --vuln 10.0.0.5 --fail-on-severity high -y
```

### Raccourcis essentiels

| Option / Commande | Rôle |
|---|---|
| `osint <cible>` | Reconnaissance OSINT passive (`DNS`, `SPF/DMARC`, `crt.sh`, `RDAP`, `ASN`) |
| `--vuln`, `--script=vuln` | Corrélation CVE passive avec scope affecté, correctif et liens NVD / CVE.org |
| `--cve-online` | Enrichissement CVE en direct via l'API officielle NIST NVD v2.0 (CPE) |
| `--osint` | Ajoute automatiquement la collecte OSINT aux hôtes scannés |
| `-y`, `--authorized` | Confirme l'autorisation explicite d'auditer la cible (obligatoire en scan actif) |
| `-F` | Scan rapide (`quick`, 18 ports critiques) |
| `-p <spec>` / `-p-` | Ports ou plages (`-p 22,80,8000-8050`) ou les 65535 ports (`-p-`) |
| `-P <profil>` | Profil métier (`web`, `database`, `infra`, `containers`, `iot`, `top100`) |
| `-sV` / `-sC` / `-A` | Versions (`-sV`), TLS + HTTP (`-sC`), ou audit complet + CVE (`-A`) |
| `-T1` .. `-T5` | Cadence d'exécution (`-T1` prudent a `-T5` local très rapide) |
| `-oA <prefixe>` | Généré simultanément `.txt`, `.json`, `.html` et `.sarif` |
| `gui` | Ouvre l'interface graphique de bureau |

---

## Compilation depuis les sources (optionnel)

Requiert Go 1.24 ou plus récent :

```bash
make test
make build-all
```

## Documentation

- [Guide complet CLI, CVE & OSINT (style Nmap/Zenmap)](docs/CLI.md)
- [Architecture technique](docs/ARCHITECTURE.md)
- [Positionnement produit](docs/PRODUCT.md)
- [Sécurité et limites](docs/SECURITY.md)
- [Signaler une vulnérabilité](SECURITY.md)
- [Journal des versions](CHANGELOG.md)

## Licence

MIT
