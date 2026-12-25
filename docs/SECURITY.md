# Sécurité et Limites - Sentinel Net

## Cadre d'autorisation

L'outil est destine exclusivement aux administrateurs et auditeurs disposant d'une autorisation explicite sur chaque cible.
- En CLI, l'absence du drapeau `--authorized` interrompt l'exécution avec le code `2` avant toute ouverture de socket.
- Sur l'API locale `POST /api/scan`, le champ `authorized: true` est exige côté client et vérifié côté serveur.

## Garde-fous techniques

- **Périmètre borne** : CIDR IPv4 restreints a `/22`..`/32`, plafond `max-hosts` (256 par défaut, maximum 1024), rejet des adresses multicast, broadcast et non spécifiées, résolution DNS désactivée par défaut.
- **Concurrence et délais plafonnés** : `1..128` connexions simultanées, timeout `100..15000 ms`, option `--delay-ms` pour menager les équipements industriels ou anciens.
- **Inspection en lecture seule** : aucune tentative de connexion applicative authentifiée, aucun test d'exploitation, lecture passive limitée à 512 octets sur les bannières et requête `HEAD /` sur les ports Web.
- **Neutralisation des données distantes** : `services.SanitizeText` retire les séquences d'échappement ANSI/CSI (`\x1b...`) et caractères de contrôle avant affichage terminal ou journalisation ; tous les champs injectés dans les rapports HTML et la console Web sont échappés.
- **Intégrité des baselines** : chaque fichier généré par `--save-baseline` embarqué un condensat `SHA-256` vérifié au chargement.

## Console Web locale

- Écoute sur `127.0.0.1` par défaut. Toute autre adresse exige `--allow-remote`, car la console n'a pas d'authentification : placez-la alors derrière un VPN ou un proxy authentifié.
- En-tête `Host` limité à `localhost` ou à une adresse IP, ce qui bloque le DNS rebinding.
- Requêtes `POST` refusées si elles viennent d'une autre origine ou si elles ne sont pas en `application/json` (CSRF).

## Limites connues

- Le condensat SHA-256 d'une baseline détecte une altération accidentelle. Ce n'est pas une signature : quelqu'un qui modifie le fichier peut recalculer le condensat.

- Tout scan actif laisse des traces dans les journaux système et équipements de filtrage.
- En mode `--tls`, le handshake accepte les certificats non reconnus afin d'en extraire les dates d'expiration et l'émetteur, puis exécute une vérification X.509 explicite contre le magasin système pour renseigner `authorized` et signaler les certificats auto-signés ou expirés.
