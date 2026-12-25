# Guide d'utilisation : Interface Graphique, Corrélation CVE et Reconnaissance OSINT

Sentinel Net fonctionne selon le même principe que le couple **Nmap + Zenmap**, enrichi d'un moteur de **corrélation CVE avec scope de versions affectées et liens officiels** ainsi que d'une **suite complète de reconnaissance OSINT passive**.

> **Rappel d'autorisation :** toute analyse active (sondes TCP ou option `--web` sur cible distante) exige le drapeau `-y` (ou `--authorized`), ou la case d'autorisation cochée dans l'interface graphique.

---

## 1. Interface graphique de bureau (style Zenmap)

### Comment l'ouvrir

- **Windows** : double-cliquez sur le raccourci **Sentinel Net** (`sentinel-net-gui.exe` / `sentinel-net.exe`), ou tapez `sentinel-net gui`. L'application s'ouvre dans sa propre fenêtre sans console noire en arrière-plan.
- **macOS** : ouvrez `Sentinel Net.app` depuis le dossier `Applications` (fenêtre Cocoa `WKWebView` native), ou tapez `sentinel-net gui`.
- **Linux** : lancez **Sentinel Net** depuis le menu Applications de votre bureau, ou tapez `sentinel-net gui`.

### Organisation des sept onglets

1. **Sortie Nmap** : journal en direct et transcription complète au format Nmap (incluant `| vulns:`, le scope affecté, les liens NVD/CVE.org et les lignes `|_ osint-*`).
2. **Ports / Hôtes** : tableau filtrable par état (`open`, `closed`, `unknown`), port, service, bannière ou présence de CVE.
3. **Vulnérabilités & CVE** : liste des composants logiciels identifiés (CPE 2.3), sévérité CVSS v3.1, **scope exact des versions affectées** (ex. `>= 8.5p1, < 9.8p1`), **version corrigée**, note sur le rétroportage des paquets Linux et **boutons cliquables directs vers NIST NVD, CVE.org et l'avis éditeur**.
4. **OSINT & Recon** : poste de reconnaissance dédié permettant de lancer une collecte OSINT sur n'importe quel domaine ou IP (DNS `A/AAAA/MX/NS/TXT/PTR`, posture anti-spoofing `SPF`/`DMARC`, écosystème Cloud/SaaS, sous-domaines issus des journaux de transparence des certificats `crt.sh`, attribution `RDAP`/WHOIS, `ASN` BGP et `security.txt` RFC 9116), avec ciblage en un clic des sous-domaines découverts.
5. **Topologie** : carte radiale interactive reliant le scanner aux hôtes et à leurs ports ouverts.
6. **Risques & Drift** : score de posture `/100`, constats `SN-*` et comparaison avec empreinte SHA-256 par rapport à une baseline.
7. **Guide CLI** : modèles de commandes prêts à charger en un clic dans la barre de commande.

---

## 2. Corrélation de vulnérabilités : Scope affecté et liens CVE (`--vuln` / `--script=vuln`)

Lorsqu'un service ouvert annonce sa version (bannière SSH/FTP/SMTP/Redis, en-têtes HTTP `Server` / `X-Powered-By`, ou protocole/chiffrement TLS), Sentinel Net extrait passivement une empreinte **CPE 2.3** sans envoyer la moindre charge d'exploitation :

```bash
# Vérification CVE hors-ligne rapide avec scope affecté et liens NVD / CVE.org
sentinel-net -sV --vuln 192.168.1.10 -y

# Syntaxe compatible Nmap NSE (--script=vuln) avec sortie Nmap
sentinel-net --script=vuln --nmap -p 22,80,443 192.168.1.10 -y

# Interrogation complémentaire en direct de l'API officielle NIST NVD v2.0 par CPE
sentinel-net -A --cve-online 192.168.1.10 -y
```

Chaque vulnérabilité identifiée affiche :
- **Identifiant et criticité** : `CVE-XXXX-YYYY`, score **CVSS v3.1** et catégorie `CWE`.
- **Scope de vulnérabilité (`affectedScope`)** : plage exacte des versions vulnérables (par exemple `>= 8.5p1, < 9.8p1` pour `CVE-2024-6387` sur OpenSSH, ou `2.4.49 - 2.4.50` sur Apache HTTPd) ainsi que la **version corrigée**.
- **Avertissement de rétroportage** : indication explicite lorsque la bannière provient d'une distribution Linux (`Debian`, `Ubuntu`, `RHEL`) susceptible d'avoir rétroporté le correctif sans changer le numéro de version amont.
- **Liens directs vers la CVE** : URL officielle **NIST NVD** (`https://nvd.nist.gov/vuln/detail/CVE-...`), **CVE.org** (`https://www.cve.org/CVERecord?id=CVE-...`) et avis de sécurité de l'éditeur, cliquables dans l'interface graphique, les rapports HTML, Markdown et SARIF.

---

## 3. Système complet de reconnaissance OSINT (`osint` et `--osint`)

### Reconnaissance OSINT passive autonome (sans scan de ports)

La sous-commande `osint` interroge uniquement des sources publiques (DNS, `crt.sh`, `rdap.org`, `ipwho.is`) sans scanner les ports de la cible :

```bash
# Rapport OSINT complet dans le terminal (domaine, sous-domaine, URL ou IP publique)
sentinel-net osint exemple.com

# Export JSON structuré (sous-domaines CT, enregistrements DNS, SPF/DMARC, RDAP, ASN)
sentinel-net osint exemple.com -f json -o osint-exemple.json

# Inclure l'inspection légère de surface Web (/.well-known/security.txt, /robots.txt, technologies)
sentinel-net osint exemple.com --web -y
```

### Scan réseau combiné à l'OSINT (`--osint`)

```bash
sentinel-net -A --osint -R exemple.com -oA audit-complet -y
```

Modules OSINT exécutés en parallèle :
- **DNS & messagerie** : `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `PTR` inverse, analyse anti-usurpation **SPF** (`-all`, `~all`, `+all`) et **DMARC** (`p=reject`, `quarantine`, `none`), et empreinte de l'écosystème Cloud/SaaS (`Cloudflare`, `Google Workspace`, `Microsoft 365`, `AWS`, `Proton Mail`, `SendGrid`, `Vercel`, etc.).
- **Transparence des certificats (`crt.sh`)** : énumération passive et dédoublonnée des sous-domaines historiques et des autorités de certification, avec détection automatique des sous-domaines sensibles (`dev`, `staging`, `admin`, `vpn`, `gitlab`, `grafana`...).
- **Attribution RDAP / WHOIS & BGP ASN** : bureau d'enregistrement (`registrar`), état **DNSSEC** (`delegationSigned`), bloc IP alloué, contact `abuse`, numéro d'**ASN**, opérateur et localisation géographique.
- **Surface Web (`--web -y`)** : titre HTML, empreinte technologique passive, directives `/robots.txt`, contact officiel de divulgation `/.well-known/security.txt` (RFC 9116) et certificat X.509.

---

## 4. Équivalence directe avec Nmap

| Intention | Commande Nmap | Equivalent Sentinel Net |
|---|---|---|
| Scanner les ports courants d'un hôte | `nmap 192.168.1.1` | `sentinel-net 192.168.1.1 -y` |
| Scan rapide (ports essentiels) | `nmap -F 192.168.1.1` | `sentinel-net -F 192.168.1.1 -y` |
| Scanner des ports précis et plages | `nmap -p 22,80,443,8000-8050 10.0.0.5` | `sentinel-net -p 22,80,443,8000-8050 10.0.0.5 -y` |
| Scanner les N ports les plus fréquents | `nmap --top-ports 25 10.0.0.5` | `sentinel-net --top-ports 25 10.0.0.5 -y` |
| Les 65535 ports | `nmap -p- 10.0.0.5` | `sentinel-net -p- 10.0.0.5 -y` |
| Identifier les services et bannières | `nmap -sV 10.0.0.5` | `sentinel-net -sV 10.0.0.5 -y` |
| Vérifier les CVE connues et leur scope | `nmap -sV --script=vuln 10.0.0.5` | `sentinel-net -sV --script=vuln 10.0.0.5 -y` |
| Vérifier TLS X.509 et en-têtes HTTP | `nmap -sC 10.0.0.5` | `sentinel-net -sC 10.0.0.5 -y` |
| Audit complet (versions + TLS + HTTP + CVE) | `nmap -A 10.0.0.5` | `sentinel-net -A 10.0.0.5 -y` |
| Reconnaissance OSINT passive | `nmap --script=asn-query,whois-* ...` | `sentinel-net osint exemple.com` |
| Scanner tout un sous-réseau `/24` vite | `nmap -F -T4 192.168.1.0/24` | `sentinel-net -F -T4 192.168.1.0/24 -y` |
| Afficher uniquement les ports ouverts | `nmap --open 192.168.1.0/24` | `sentinel-net --open 192.168.1.0/24 -y` |
| Lire les cibles depuis un fichier | `nmap -iL cibles.txt` | `sentinel-net -iL cibles.txt -y` |
| Exporter tous les formats d'un coup | `nmap -oA audit-prod ...` | `sentinel-net -oA audit-prod ... -y` |

---

## 5. Cadences (`-T1` a `-T5`), Profils (`-P`) et Codes retour

| Template | Concurrence | Timeout / sonde | Pause inter-sonde | Retries | Usage conseille |
|---|---|---|---|---|---|
| `-T1` | `2` | `3000 ms` | `250 ms` | `1` | Équipements anciens ou liens WAN fragiles |
| `-T2` | `8` | `2000 ms` | `60 ms` | `1` | Objets connectés (IoT), imprimantes, automates |
| `-T3` | `24` | `1000 ms` | `0 ms` | `0` | Cadence équilibrée par défaut |
| `-T4` | `64` | `500 ms` | `0 ms` | `1` | Réseau local (LAN Ethernet / Wi-Fi fiable) |
| `-T5` | `128` | `250 ms` | `0 ms` | `0` | Machine locale (`127.0.0.1`) ou lien gigabit dédié |

Profils disponibles (`sentinel-net profiles`) : `quick` (`-F`), `top100`, `web`, `database`, `infra`, `containers`, `iot`.

| Code sortie | Signification |
|---|---|
| `0` | Exécution terminée avec succès |
| `2` | Erreur d'arguments ou absence de `-y` / `--authorized` |
| `3` | Échec d'une règle de politique (`--fail-on-drift` ou `--fail-on-severity` sur constat ou CVE) |
| `130` | Scan interrompu par l'utilisateur (`Ctrl+C` / `SIGINT` / `SIGTERM`) |

## 6. Base CVE hors ligne

Une base NVD et CISA KEV est intégrée au binaire. `sentinel-net update-db` l'actualise depuis les sources officielles et ajoute les correctifs Debian et Ubuntu (deux à trois minutes, quelques secondes avec une clé dans `NVD_API_KEY`). C'est la seule étape qui demande Internet : les scans restent hors ligne.

Pour une machine isolée, générez la base ailleurs puis copiez-la :

```bash
sentinel-net update-db --cve-db cve.json.gz
sentinel-net -A --vuln --cve-db cve.json.gz 10.0.0.5 -y
```

| Confiance | Signification |
|---|---|
| `package-verified` | La distribution confirme que ce paquet précis est vulnérable |
| `banner-version` | La version annoncée est dans la plage affectée |
| `distro-backport-possible` | À vérifier : correctif peut-être rétroporté, ou plateforme particulière. Compte pour moitié dans la note |
| `protocol-verified` | Constaté pendant la négociation TLS |

La révision exacte du paquet n'est connue que si la bannière l'annonce (OpenSSH et PHP sur Debian et Ubuntu). Les CVE déjà corrigées par ce paquet sont écartées et listées dans le champ `patched` du rapport JSON.

## 7. Lire la note

La note ne vaut que pour ce qui a été testé :

| Couverture | Note maximale |
|---|---|
| 65535 ports et services inspectés (`-p- -A --vuln`) | 100 (A+) |
| Au moins 100 ports, services inspectés | 94 (A) |
| Moins de 100 ports, ou services non inspectés | 87 (B) |
| Aucun port n'a répondu | N/D |

Sources des données : [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [OSV](https://osv.dev/). Ce produit utilise les données de l'API NVD mais n'est ni approuvé ni certifié par la NVD.

## 8. Rapport dirigeant et preuve de correction

```bash
# Avant les corrections
sentinel-net -A --vuln 10.0.0.0/24 -y --save-baseline avant.json --executive rapport.html
# Après
sentinel-net -A --vuln 10.0.0.0/24 -y --compare avant.json --executive preuve.html
```

« Plus détecté » signifie que la machine a répondu, que le port a été testé et que le problème n'apparaît plus. Un service qui masque sa version disparaît aussi des CVE : contrôlez la version sur le serveur en cas de doute.

## 9. Surveillance

```bash
sentinel-net watch 10.0.0.0/24 -A --vuln -y --every 24h --alert-email admin@example.com
```

Chaque contrôle est enregistré dans le dossier `--state` avec son rapport dirigeant. Une alerte part pour un nouveau port ouvert, une machine qui ne répond plus ou un nouveau problème confirmé de gravité moyenne ou plus. Si l'envoi échoue, il est retenté au contrôle suivant.

| Variable | Rôle |
|---|---|
| `SENTINEL_WEBHOOK_URL` | Webhook compatible Slack, Mattermost ou Discord |
| `SENTINEL_SMTP_ADDR` | Serveur d'envoi, `hôte:port` (465 ou 587) |
| `SENTINEL_SMTP_FROM` | Adresse d'expéditeur |
| `SENTINEL_SMTP_USER`, `SENTINEL_SMTP_PASSWORD` | Identifiants, si le serveur les demande |

WhatsApp n'accepte pas de webhook direct : il faut passer par un service relais qui reçoit le JSON (`text`) et l'envoie.

Avec cron ou une tâche planifiée, ajoutez `--once` pour un seul contrôle par lancement.
