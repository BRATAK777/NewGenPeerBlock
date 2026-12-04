# Listes intégrées

Dépose ici les fichiers de listes à livrer avec NewGenPeerBlock. À la compilation, ce dossier
est copié à côté de l'exe (`lists\`) et chaque fichier apparaît dans l'onglet **Listes**
(catégorie de la liste, désactivée par défaut : coche-la pour l'utiliser).

Formats acceptés : `.gz`, `.zip`, `.p2p`, `.txt`, `.dat`, `.netset`, `.ipset`, `.cidr`
(contenu P2P « Nom:début-fin », CIDR ou une IP par ligne).

Un fichier dont le nom contient `.hosts` (ex. `HOSTS (Bluetack) [qlprgwgdkojunfdlzsiv].hosts.gz`)
est une liste de **noms de domaine** : il apparaît dans l'onglet **Domaines**, pas dans **Listes**.
Sur iBlocklist, « HOSTS » et « malware domain list » se téléchargent en **File Format : hosts**.

## Sous-dossiers = catégories

Un fichier rangé dans un sous-dossier prend le nom du dossier comme catégorie, et son nom
affiché est celui du fichier sans l'identifiant final (`France [fr].p2p.gz` → « France ») :

| Dossier | Contenu | Catégorie dans l'appli |
|---|---|---|
| `Organisations\` | 21 listes iBlocklist « organization » (Amazon, Facebook, Steam, Tor…) | Organisations (iBlocklist) |
| `FAI\` | 11 listes iBlocklist « isp » (fournisseurs d'accès américains) | FAI américains (iBlocklist) |
| `Pays (Europe)\` | 52 listes iBlocklist « country », pays européens + « European Union » | Pays européens (iBlocklist) |

Ces listes ne contiennent pas des menaces mais des **réseaux entiers** : c'est du filtrage
volontaire (couper un service, géobloquer un pays). Ne bloque pas ton propre pays.
Elles ne sont lues sur le disque que lorsqu'on les coche (démarrage rapide).

Pour en ajouter : télécharge-les une par une, dans l'ordre d'une liste de noms, puis
`tools\OrganizeByOrder.ps1 -Names noms.txt -Folder "Organisations" -Since <heure du 1er téléchargement>`
(pour les pays, nommés `fr.gz`, `de.gz`… : ajoute `-Pattern '^(?<id>[a-z]{2})( \(\d+\))?\.(gz|zip)$'`).

## Depuis iBlocklist

1. Sur https://www.iblocklist.com/lists, choisis **File Format : p2p** et **Archive Format : gz**.
2. Télécharge les listes voulues et place les fichiers ici **sans les renommer** : le nom du
   fichier est l'identifiant de la liste (ex. `ydxerpxkpcfqjaybcssw.gz`), et l'appli affiche
   automatiquement le vrai nom (`level1`), l'auteur et la catégorie.
3. Recompile (`dotnet build`) ou copie les fichiers dans le dossier `lists\` à côté de l'exe.

Plus rapide : après avoir tout téléchargé, lance
`powershell -ExecutionPolicy Bypass -File tools\OrganizeIBlocklist.ps1`.
Le script vérifie chaque archive, la renomme en `Nom (Auteur) [identifiant].p2p.gz`,
la range dans `Téléchargements\iBlocklist\` et la copie ici.

« P2P Allow » et « exclusions » sont des listes d'**autorisation** : leurs adresses sont
ajoutées à la liste blanche au lieu d'être bloquées. Les listes « bogon », « iana-* » et
« fornonlancomputers » sont sans effet (réseaux réservés, déjà toujours autorisés).

## ⚠ Licence

Les listes iBlocklist sont fournies dans le cadre d'un abonnement personnel
(voir https://www.iblocklist.com/tos). Elles peuvent servir sur ta machine et pour la démo,
mais **ne les publie pas** (dépôt GitHub, exe distribué) : ce dossier est exclu de git,
sauf ce README.
