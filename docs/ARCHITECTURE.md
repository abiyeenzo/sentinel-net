# Architecture - Sentinel Net

## Organisation modulaire

Sentinel Net suit l'architecture standard des projets Go système : un point d'entrée minimal dans `cmd/sentinel-net` et des packages isoles sous `internal/`, sans aucune dépendance tierce dans `go.mod`.

- `internal/netscope` : validation stricte d'adresses via `net/netip`, qualification de portée (`loopback`, `private`, `link-local`, `carrier-nat`, `documentation`, `public`), développement borne des CIDR IPv4 (`/22` a `/32`) et plages IPv4, résolution DNS optionnelle et inventaire des interfaces locales.
- `internal/profiles` : catalogue immuable des 7 profils de ports (`quick`, `web`, `infra`, `database`, `containers`, `iot`, `top100`).
- `internal/scanner` : pool concurrent de goroutines pilote par `context.Context`. Supporté l'injection d'une fonction `DialFunc` pour tester de manière déterministe les timeouts et l'annulation de sondes actives sans dépendre de la pile noyau locale.
- `internal/inspector` et `internal/services` : lecture passive de bannière TCP (avec fermeture immediate du socket sur annulation du contexte), inspection TLS X.509 et vérification des en-têtes HTTP via `HEAD /`.
- `internal/risk` : moteur de règles sans état calculant les constats `SN-*` et le score `0-100`.
- `internal/baseline` : empreinte canonique `SHA-256` et calcul d'écarts entre deux scans.
- `internal/report` : formatage de sortie (`table`, `json`, `sarif`, `markdown`, `csv`, `html`).
- `internal/web` : serveur HTTP local embarquant `static/index.html` via `//go:embed` et diffusant l'avancement des scans en flux `application/x-ndjson`.

## Sémantique des états TCP

- `open` (`reason: "tcp-connect"`) : le handshake TCP a abouti.
- `closed` (`reason: "ECONNREFUSED"`) : l'hôte a répondu par un segment TCP `RST` explicite (gere de manière portable sous Linux, macOS et Windows `WSAECONNREFUSED`).
- `unknown` (`reason: "timeout"` ou code d'erreur réseau) : aucune réponse reçue dans le délai configuré. Un paquet ignore par un pare-feu n'est jamais déclaré `closed`.

## Annulation et arrêt propre

Toutes les opérations bloquantes (`DialContext`, pauses entre sondes, lecture de bannière, handshake TLS, requête HTTP) sont rattachées au `context.Context` racine relié a `SIGINT` / `SIGTERM` (ou au bouton d'annulation de l'API Web). Lorsqu'une annulation survient, les sockets ouverts sont fermés immédiatement et le moteur retourne `scanner.ErrCancelled`.
