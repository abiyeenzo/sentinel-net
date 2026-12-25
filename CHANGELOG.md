# Journal des versions

## 2.0.0

### Ajouts

- `watch` : contrôle répété du même périmètre, avec alerte par e-mail ou webhook quand la situation se dégrade.
- `--executive` : rapport d'une page pour un dirigeant, avec trois priorités et leur correction. Aussi disponible dans l'interface.
- Avec `--compare`, ce rapport montre point par point ce qui n'est plus détecté. Une machine qui ne répond plus n'est jamais comptée comme corrigée.

## 1.4.0

### Ajouts

- `-p-` teste les 65535 ports TCP (4096 auparavant).
- Base CVE hors ligne issue de la NVD et du catalogue CISA KEV, actualisable avec `update-db`.
- Les failles exploitées activement sont signalées et classées en premier.
- Correctifs Debian et Ubuntu pris en compte pour OpenSSH et PHP : un paquet corrigé n'est plus signalé.

### Modifications

- La note tient compte des CVE et de la couverture du scan. Elle peut donc baisser par rapport à la 1.3.0 sans changement sur le réseau.
- Un hôte muet reçoit « N/D » et ne fait plus monter la note globale.
- Au-delà de 4096 ports, les rapports ne détaillent que les ports ouverts.
- Un scan est limité à 5 millions de sondes.

## 1.3.0

### Sécurité

- Console locale : un site ouvert dans le navigateur pouvait lancer des scans via `127.0.0.1` (CSRF, DNS rebinding). Les en-têtes `Host`, `Origin` et `Content-Type` sont maintenant vérifiés.
- `serve` et `gui` refusent d'écouter hors de la machine locale sans `--allow-remote`.
- `install.sh` s'arrête si l'empreinte SHA-256 ne peut pas être vérifiée.
- Les liens des rapports et de l'interface sont limités à HTTP et HTTPS.
- Binaires compilés avec la version stable de Go et accompagnés d'une attestation de provenance.

### Corrections

- Export et comparaison de rapports de plus de 2 Mio depuis l'interface.
- Les erreurs d'export s'affichent au lieu d'être ignorées.
- Colonnes alignées dans les tableaux contenant des accents.

### Modifications

- Accents rétablis dans l'interface, l'aide, les rapports et la documentation.
- CI : contrôle de `gofmt` et `govulncheck`.

### À noter

- Un déploiement qui utilise `--host 0.0.0.0` (conteneur, serveur) doit ajouter `--allow-remote`.
- Derrière un proxy, l'en-tête `Host` transmis doit être une adresse IP ou `localhost`.

## 1.2.0

Corrélation CVE avec versions affectées et liens officiels, reconnaissance OSINT.

## 1.1.0

Interface graphique de bureau, options de type Nmap, guide CLI.

## 1.0.0

Réécriture en Go, installateurs Windows, macOS et Linux.
