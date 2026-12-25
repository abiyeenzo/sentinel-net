# Vision Produit - Sentinel Net

## Objectif

Fournir aux administrateurs systèmes et équipes de sécurité un binaire d'audit réseau léger, rapide, lisible et simple à faire évoluer, capable de tourner aussi bien dans un terminal, dans un pipeline CI/CD que via une console Web locale embarquée.

## Choix techniques structurants

1. **Go standard pur (`CGO_ENABLED=0`)** : compilation en une seconde vers un exécutable statique unique d'environ 8 Mo (`sentinel-net.exe` sous Windows, `sentinel-net` sous Linux/macOS), sans dépendances externes à maintenir ni surface d'attaque logicielle tierce.
2. **Explicabilité des constats** : chaque règle du moteur `internal/risk` cite la preuve réseau observée, documente les cas de faux positifs courants et indique la mesure de durcissement associée.
3. **Hors ligne par défaut** : aucune télémétrie, rapports HTML et console Web sans CDN externe. Seules les options demandées explicitement contactent des services tiers : `osint` / `--osint` (DNS, crt.sh, RDAP, géolocalisation IP) et `--cve-online` (API NIST NVD).

## Note juridique sur le nom

Sentinel Net désigne ce dépôt logiciel et son binaire. Aucune vérification d'antériorité de marque commerciale ou de nom de domaine n'a été réalisée ; une validation juridique reste requise avant toute distribution commerciale sous ce nom.
