# NewGenPeerBlock

Un PeerBlock « nouvelle génération » pour Windows : il bloque les adresses IP
malveillantes à partir de **sources de threat intelligence maintenues**, et non
des vieilles listes « anti-P2P » abandonnées.

Projet BTS SIO option SLAM, en C# / .NET 8 / WPF.

📖 **Mode d'emploi pour l'utilisateur : [docs/MANUEL.md](docs/MANUEL.md)**

## Pourquoi pas le PeerBlock d'origine ?

| | PeerBlock 1.2 | NewGenPeerBlock |
|---|---|---|
| Listes | Bluetack / I-Blocklist (P2P, Spyware, Ads), plus mises à jour | Spamhaus, abuse.ch, IPsum, Emerging Threats… à jour |
| Volume bloqué | ~726 millions d'IP (≈ 17 % d'Internet), avec Amazon EC2 et des entreprises entières | ~15 millions d'IP, ciblées |
| Faux positifs | Nombreux, critère flou (« organisation anti-P2P ») | Seuil : bloquer seulement si N sources indépendantes signalent l'IP |
| Moteur | Driver noyau maison (pbfilter.sys), difficile à signer et à maintenir | Pare-feu Windows via son API COM officielle |
| Noms de domaine | Non | Filtre DNS intégré (phishing, malware), sans limite de taille |
| IPv6 | Laissé passer | Géré partout : listes, pare-feu, connexions, liste blanche |
| Pays / organisations / FAI | Listes figées, vite fausses | Recalculés chaque jour (registres Internet, numéros d'AS) |
| Visibilité | Journal des paquets | Processus responsable de chaque connexion suspecte |

## Fonctionnalités

- **Protection** : un seul interrupteur, « Activer / Désactiver la protection », qui applique ensemble le pare-feu (adresses IP) et le filtre DNS (domaines), et qui garde les listes cochées pour la fois suivante. Protection activée, on peut cocher des listes en plus (par exemple un profil + des domaines) : si elles ne sont pas encore bloquées (appli lancée sans droits administrateur), un bandeau « Appliquer les changements » le signale et les applique en un clic. « Tout désactiver » (en haut) remet le PC comme avant et décoche toutes les listes. État des listes, dernière mise à jour, historique CSV.
- **Alertes** (l'écran principal façon PeerBlock) : les connexions vers une adresse listée qui se sont **vraiment ouvertes**, repérées dans les connexions TCP toutes les 3 s, sans droits administrateur. Protection activée, l'onglet reste vide, et c'est voulu : le pare-feu arrête ces connexions avant qu'elles s'ouvrent, donc elles n'apparaissent jamais dans la table TCP (la preuve de ce qui est arrêté est dans « Paquets bloqués »). Il se remplit quand la protection est éteinte (ce qui aurait été bloqué), quand des listes cochées ne sont pas encore appliquées, ou pour une connexion ouverte avant l'activation. Vide, il affiche un message qui l'explique.
- **Après un redémarrage, il ne reste rien** : à chaque ouverture de session Windows, la protection de la session d'avant est retirée (règles du pare-feu supprimées, y compris le coupe-circuit VPN et les programmes bloqués, DNS de Windows remis), même si l'appli avait été quittée ou avait planté. La désinstallation fait de même avant d'effacer les fichiers (`NewGenPeerBlock.exe --desinstaller`). La protection n'est jamais réactivée toute seule : les listes restent cochées, et c'est l'utilisateur qui clique sur « Activer la protection ».
- **Paramètres → Lancer au démarrage de Windows** : l'appli s'ouvre à l'ouverture de session, en arrière-plan (icône près de l'horloge), protection désactivée. Une seule appli à la fois : la relancer affiche un message au lieu d'ouvrir un deuxième filtre DNS.
- **Ports autorisés** (comme « Allow HTTP » de PeerBlock) : web (HTTP 80, HTTPS 443 et QUIC, 443 en UDP), e-mail, FTP et ports personnalisés (`27015, 3074-3075`) passent même vers une adresse listée : un site hébergé chez Amazon reste joignable malgré une vieille liste, le P2P vers cette adresse reste coupé. Le pare-feu Windows donne toujours raison à une règle de blocage contre une autorisation : ce sont donc les règles de blocage sortantes qui excluent ces ports (une règle TCP « 1-79, 81-442, 444-65535 » et une règle UDP par bloc d'adresses, `AllowedPorts.Complement`). Depuis l'icône de l'horloge : « Autoriser le web pendant 15 min / 60 min », puis le pare-feu rebloque tout seul.
- **Menu de l'icône de l'horloge** (comme celui de PeerBlock) : afficher / cacher la fenêtre, protection activée / désactivée, autoriser le web (toujours, 15 min, 60 min), toujours au premier plan, mettre à jour les listes, quitter. Dessiné sur mesure façon Windows 11 (`TrayMenuRenderer.cs`) : en-tête avec le logo et l'état de la protection, icônes Segoe Fluent, coins arrondis, coche bleue ou rouge, et thème clair ou sombre comme Windows (relu à chaque ouverture).
- **Paramètres** : notifications des paquets bloqués (une toutes les 15 s au plus) et clignotement de l'icône à chaque blocage ; durée de l'historique des détections (7 jours à 1 an, ou tout garder : les lignes plus vieilles sont effacées de `detections.csv`) ; fréquence de mise à jour des listes (6 h à une semaine, ou à la main) et vérification à l'ouverture ; toujours démarrer caché ; toujours au premier plan.
- **Barre de chargement** : une seule, en bas de la fenêtre, pour tout ce qui prend du temps (téléchargement des listes, règles du pare-feu une par une, filtre DNS, profils), avec l'étape en cours (« Téléchargement des listes : 3 / 8 », « Écriture des règles du pare-feu : 40 / 120 »…). Elle devient rouge en cas d'échec.
- **Interface « Dark Cyber Minimalism »** : barre latérale avec logo et onglets à icônes, cartes arrondies façon « bento », grande carte « Protection active » avec interrupteur, halo de couleur discret. **Toute l'interface change de couleur avec la protection** : bleu activée, rouge désactivée (fond, barre latérale, cartes, bordures, boutons, graphiques, barre de titre de Windows 11), en fondu d'une demi-seconde (`Theme.cs`).
- **Logo** : bleu quand la protection est activée, rouge sinon (fenêtre, barre des tâches, icône près de l'horloge) ; le survol dit ce qui bloque vraiment. Deux variantes : le logo carré (`logo-bleu.png`, `logo-rouge.png`) dans la fenêtre, le tesseract seul sur fond transparent (`icone-bleue.png`, `icone-rouge.png`) pour les icônes de l'exe, de la barre des tâches et de l'horloge. Images d'origine dans [docs/logo/](docs/logo/), converties en PNG et en icônes 16 à 256 px par `tools/LogoTool`.
- **Paquets bloqués** : la preuve que le blocage a eu lieu. Avec la protection, l'appli allume l'enregistrement des paquets refusés du pare-feu Windows (`pfirewall.log`) et le lit toutes les 2 secondes : heure, sens (sortant / entrant), protocole (TCP, UDP, ICMP), adresse distante, port, processus, liste et nom de la plage. Contrairement à l'onglet Connexions, on voit aussi l'UDP et les paquets entrants. Le réglage d'origine du journal est remis avec la protection (et au redémarrage). Lecture en administrateur.
- **Tableau de bord** : paquets bloqués, adresses visées, programmes touchés et connexions détectées ; un graphique des paquets bloqués par heure (24 dernières heures, détail au survol) ; les listes, plages, pays et programmes qui reviennent le plus ; la répartition TCP / UDP / ICMP et sortant / entrant. Les compteurs sont **gardés d'un lancement à l'autre** (`statistiques.json`, enregistré toutes les 30 s et à l'arrêt, heures de plus de 31 jours oubliées) : « depuis le 1er décembre 2026 ».
- **Carte du monde des blocages** : chaque adresse bloquée reçoit son pays, hors ligne, d'après les fichiers publics des cinq registres Internet (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC : 334 000 blocs chargés en 0,4 s, recherche par dichotomie, retéléchargés une fois par mois). La carte (contours Natural Earth convertis en chemins WPF par `tools/world.py`) colore chaque pays d'une seule teinte, plus ou moins opaque sur une échelle logarithmique ; colonne « Pays » dans Paquets bloqués. C'est le pays du titulaire du bloc, pas forcément celui du serveur.
- **Nom de domaine à côté de chaque IP** (Alertes, Connexions, Paquets bloqués) : d'après les réponses du filtre DNS (lecture des réponses DNS, pointeurs de compression compris), le cache DNS de Windows (WMI `MSFT_DNSClientCache`), ou à défaut le DNS inverse, marqué « ≈ ». Exemple : 13.227.231.73, que la liste level1 appelle « Xerox », est en fait `www.fbi.gov` chez Amazon CloudFront.
- **Rapport HTML exportable** (tableau de bord → « Exporter un rapport ») : une page web autonome, à garder, envoyer ou imprimer en PDF : chiffres clés, réglages, graphique par jour (SVG), carte, classements, alertes. Thème clair ou sombre selon le navigateur. Sécurité : aucune ressource externe, Content-Security-Policy qui interdit les scripts, et tout texte venu du réseau (domaines, noms de programmes) est échappé : un domaine `<script>…` s'affiche sans s'exécuter (testé).
- **Coupe-circuit VPN (kill switch)** : si le VPN tombe, plus rien ne sort par la vraie connexion. Deux règles de blocage sortantes (IPv4, IPv6) sur toutes les cartes réseau **sauf** celle du VPN, vers toutes les adresses **sauf** le serveur VPN (pour la reconnexion) et, au choix, le réseau local. Une règle de blocage l'emporte sur toute autorisation : aucun programme ne passe à côté. Cartes VPN reconnues (WireGuard, OpenVPN/TAP, CyberGhost, Mullvad, Proton…, tunnels IPv6 de Windows exclus), notification quand le VPN tombe ou revient, nouvelle carte réseau couverte automatiquement. Jamais activé tout seul, groupe de règles séparé.
- **DNS chiffré** : (1) le filtre peut poser ses questions en **DNS sur HTTPS** (RFC 8484) à Cloudflare, Mullvad, Google ou AdGuard : le fournisseur d'accès ne voit plus les noms des sites. Connexion directe aux IP du service (sinon la question « où est cloudflare-dns.com ? » passerait par le filtre, en boucle), certificat vérifié, DNS habituel en secours. Quad9 n'est pas proposé : il répond REFUSED depuis la France (« French legal constraints », découvert en testant). (2) **Contournement** : les programmes qui parlent à un résolveur DoH connu ou en DoT (port 853) sont signalés, car leurs recherches échappent au filtre ; le filtre répond « n'existe pas » à `use-application-dns.net`, le signal officiel par lequel Firefox désactive son DoH automatique.
- **Programmes** (onglet) : priver un programme d'Internet (règles sortante et entrante sur son `.exe`), toujours ou pendant une **plage horaire** (tous les jours, en semaine, le week-end ; une plage qui passe minuit appartient au jour où elle commence). Les règles suivent la protection et l'horloge de l'appli.
- **Listes périmées** : les vieilles listes (Bluetack, iBlocklist) ne sont plus mises à jour, et des plages ont changé de propriétaire depuis. L'appli compare chaque liste cochée aux listes officielles, toujours à jour, d'Amazon, Google, Cloudflare et Microsoft (retéléchargées une fois par semaine) et prévient à l'activation et dans le tableau de bord. Mesuré sur les listes livrées : level1 bloquerait 50 millions d'adresses d'Amazon AWS qu'elle appelle encore « General Electric Company », et 12 millions d'adresses de Google qu'elle appelle « Halliburton Company ». Une liste qui nomme déjà le service (« Amazon EC2 ») le bloque exprès : elle est signalée comme telle.
- **Clic droit sur une ligne** (Alertes, Connexions, Paquets bloqués) : « Ajouter l'adresse à la liste blanche » (après confirmation, seule cette adresse, pare-feu mis à jour tout de suite), « Copier l'adresse », ou **vérifier l'adresse en ligne** sur AbuseIPDB (signalements d'abus), VirusTotal (réputation) ou Shodan (ports ouverts).
- **Noms des plages, comme PeerBlock** : les listes au format P2P ou DAT nomment leurs plages (`FBI:12.5.248.128-12.5.248.255`). Ces noms sont gardés et affichés partout : « level1 (Bluetack) · FBI », « Government (I-Blocklist) · Central Intelligence Agency (United States) » (le pays collé au nom par iBlocklist est séparé). Les plages imbriquées donnent le nom le plus précis.
- **Surveillance** : toutes les connexions TCP de la machine toutes les 3 s, avec le processus, et en rouge celles qui visent une IP listée. Fonctionne sans droits admin.
- **Gestionnaire de listes** : sources à cocher, avec cache local et mise à jour automatique (toutes les 12 h par défaut, réglable dans Paramètres, aussi pendant que l'appli tourne).
  - **Profils** : une liste déroulante coche d'un coup les listes qui vont ensemble (IP et domaines), comme l'assistant de PeerBlock : Sécurité (recommandé), Sécurité renforcée, Serveur exposé, Jeux en ligne, P2P, Tor et proxys, Anti-pub / pistage, Contrôle parental, PeerBlock (listes d'origine, pour comparer), Russie et Biélorussie (géoblocage), Vie privée / télémétrie (télémétrie Windows et Office, pisteurs). Choisir un profil coche ses listes pour les montrer (Annuler pour revenir) ; « Appliquer » les active, avec une seule confirmation qui résume ce qui change et prévient des risques (P2P : environ 21 % d'Internet bloqué). L'appli affiche le profil actuel, ou « personnalisé » dès qu'une case est changée à la main.
  - **Menaces** (16) : Spamhaus DROP et DROPv6, DShield Top 20, abuse.ch Feodo, IPsum, Emerging Threats, CINS, blocklist.de, GreenSnow, FireHOL 1 et 2, ipblocklist.fr, Tor, plus les anciennes listes P2P pour comparer.
  - **Pays européens (à jour)** (52) : plages IPv4 + IPv6 de chaque pays d'après les registres Internet (ipdeny.com, régénéré chaque jour).
  - **Organisations (à jour)** (12) : listes officielles d'Amazon, Google et Cloudflare, et plages annoncées par le numéro d'AS (RIPEstat) de Meta, Microsoft, Apple, X, TikTok, Netflix, Steam, Riot, GitHub. On peut ajouter n'importe quelle organisation en tapant son numéro d'AS (ex. `AS32934`) dans la case URL.
  - **FAI français et américains (à jour)** (4 + 8) : Orange, Free, SFR, Bouygues, Comcast, AT&T, Verizon, Charter… avec tous les AS hérités des rachats (Time Warner Cable, Embarq, Sprint…). Les listes FAI d'iBlocklist n'ont aucune IPv6 et n'en couvrent qu'une partie : voir le comparatif.
  - Les listes JSON (Amazon, Google, RIPEstat) sont lues sans code spécifique : on extrait tous les réseaux CIDR écrits entre guillemets.
- **IPv6** : adresses sur 128 bits (`UInt128`), mêmes algorithmes qu'en IPv4 (fusion, dichotomie, soustraction, seuil), règles pare-feu IPv6 séparées, connexions IPv6 dans la surveillance, réseaux réservés IPv6 (`::1`, `fe80::/10`, `fc00::/7`, multicast) toujours autorisés.
- **Garde-fou** : avant d'activer, l'appli prévient si le blocage couperait un DNS public (8.8.8.8, 1.1.1.1, Quad9…), le DNS configuré sur le PC, ou plus de 1 % de l'Internet IPv4.
- **Cache initial** : toutes les listes par défaut (menaces, pays, organisations, FAI, domaines) sont livrées avec l'exe dans `cache-initial/`, téléchargées juste avant le build par `tools/SeedLists`. Rien à télécharger au premier lancement, seulement les mises à jour ensuite.
- **Listes intégrées** : les fichiers du dossier [lists/](lists/README.md) sont livrés avec l'exe. Les fichiers iBlocklist sont reconnus par leur identifiant (nom, auteur, catégorie), et les listes d'autorisation (« P2P Allow », « exclusions ») complètent la liste blanche. Les sous-dossiers donnent la catégorie : 21 organisations (Amazon, Facebook, Steam…), 11 FAI américains et 52 pays européens, pour du filtrage volontaire façon PeerBlock. Ces listes ne sont lues qu'une fois cochées, et un champ « Filtrer » retrouve une liste parmi les 215.
- **Domaines (filtre DNS intégré)** : blocage par nom de domaine (HaGeZi Threat Intelligence, Phishing Army, StevenBlack, HaGeZi télémétrie Windows / Office et Pro mini, TikTok de The Block List Project, HOSTS de Bluetack) par un petit serveur DNS intégré à l'appli, sur 127.0.0.1 et ::1 (port 53), comme Pi-hole. Windows lui envoie ses requêtes : un domaine listé (ou un de ses sous-domaines) reçoit « introuvable » (NXDOMAIN), le reste part vers le serveur DNS habituel. Recherche en table de hachage : pas de limite de taille, et cocher ou décocher une liste agit tout de suite, sans droits administrateur. Le DNS d'origine reste en second sur chaque carte réseau : application fermée, Windows l'utilise (internet marche toujours, sans filtrage), et le filtre reprend au lancement suivant. « Bloqués récemment » montre les domaines bloqués en direct. Exceptions (sous-domaines compris) et « Vérifier un domaine » (accepte une URL collée). Les navigateurs réglés en « DNS sécurisé » (DNS over HTTPS) contournent le filtre : l'appli les repère (voir « DNS chiffré »).
- **Listes personnelles** : importer un fichier (`.txt`, `.p2p` au format PeerBlock, `.netset`, `.gz`, `.zip`) ou ajouter une URL.
- **Icône tesseract dans la barre des tâches** : la croix réduit l'appli en arrière-plan, une notification Windows s'affiche à chaque paquet bloqué ou connexion suspecte (au plus une toutes les 15 s), et l'icône clignote.
- **Score / seuil** : bloquer une IP seulement si au moins N **sources indépendantes** la signalent. Un agrégat (IPsum, FireHOL, ipblocklist.fr) ne compte pas en plus des listes qu'il reprend, et DROP + DROPv6 comptent pour une. Les pays, organisations et FAI cochés sont des choix volontaires : toujours bloqués, sans seuil. « Vérifier une IP » affiche le nombre de listes et de sources indépendantes.
- **Liste blanche** : tes exceptions, plus les réseaux privés et réservés et les DNS publics (1.1.1.1, 8.8.8.8, 9.9.9.9…) toujours exclus. Des listes figées en contiennent par erreur : la liste « Pornography » de Squidblacklist contient 1.1.1.1 et 9.9.9.9 (des sites morts qui pointent vers ces adresses).
- **Vérifier une IP** : dans quelles listes est-elle, et serait-elle bloquée ?

Le comparatif chiffré des listes (part d'Internet bloquée, sites populaires touchés, analyse des
scripts Naunter et Wael) est dans [docs/comparatif-listes.md](docs/comparatif-listes.md).

## Architecture

```
src/NewGenPeerBlock.Core      Logique métier, testable
  Net/        IPv4, IPv6 (UInt128), IpRange / Ip6Range, RangeSet / RangeSet6, IpSet (fusion, soustraction, score, dichotomie) ;
              pays d'une IP (CountryDatabase, fichiers des registres Internet) ; nom de domaine d'une IP (DomainNames)
  Lists/      Parseur multi-format, sources, collecteur HTTP + cache, liste blanche, noms des plages (segments sans chevauchement + dichotomie),
              listes périmées (intersection avec les listes officielles d'Amazon, Google, Cloudflare, Microsoft)
  Monitoring/ Connexions TCP via GetExtendedTcpTable (iphlpapi), journal CSV
  Firewall/   Règles du pare-feu Windows (HNetCfg.FwPolicy2), groupe "NewGenPeerBlock" ; journal pfirewall.log (lecture façon tail -f, réglage LogBlocked) ;
              statistiques du tableau de bord (compteurs par heure, liste, plage, pays, domaine, programme, enregistrés en JSON) ;
              ports autorisés (AllowedPorts : saisie, fusion, complément) ; coupe-circuit VPN (VpnKillSwitch : plan des règles, puis écriture) ;
              programmes bloqués et plages horaires (ProgramRules)
  Dns/        Listes de domaines, filtre DNS (serveur 127.0.0.1:53, format des messages DNS), redirection du DNS de Windows ;
              DNS chiffré (EncryptedDns : services DoH connus, détection du contournement, client DoH RFC 8484)
  Reports/    Rapport HTML autonome (HtmlReport)
  Settings/   Réglages JSON dans %LocalAppData%\NewGenPeerBlock
  Startup/    Tâche planifiée d'ouverture de session (schtasks + XML) et nettoyage de la session précédente
src/NewGenPeerBlock.App       Interface WPF (MVVM) + icône de barre des tâches (TrayIcon.cs) + thème bleu / rouge (Theme.cs)
  App.xaml.cs           Démarrage : une seule appli à la fois, nettoyage à l'ouverture de session, fenêtre cachée ou non, --desinstaller
  WorldMap.cs           Carte du tableau de bord (Assets/world.txt, généré par tools/world.py)
  TrayMenuRenderer.cs   Menu de l'icône de l'horloge façon Windows 11, clair ou sombre
  ViewModels/
    MainViewModel       Relie les parties : interrupteur de protection, mise à jour des listes, changements en attente
    IpListsViewModel    Listes d'IP (onglet Listes), base de menaces, seuil, « Vérifier une IP », listes personnelles
    FirewallViewModel   Règles du pare-feu (écriture, retrait, en accord ou non avec les cases cochées)
    DomainsViewModel    Listes de domaines et filtre DNS (onglet Domaines)
    ProfilesViewModel   Profils et aperçu (Sécurité, P2P, Anti-pub…)
    MonitoringViewModel Connexions en direct et journal des détections
    BlockedPacketsViewModel  Onglet Paquets bloqués (journal du pare-feu)
    DashboardViewModel  Onglet Tableau de bord (chiffres clés, graphique par heure, carte, classements, listes périmées)
    ProgramsViewModel   Onglet Programmes (blocage par programme, plages horaires)
    WhitelistViewModel  Onglet Liste blanche, clic droit (liste blanche, vérification en ligne)
    SettingsViewModel   Onglet Paramètres (démarrage, ports autorisés, notifications, historique, mises à jour, fenêtre)
    KillSwitchViewModel Coupe-circuit VPN (Paramètres)
    ProgressViewModel   Barre de chargement
tools/LogoTool               Logo : centre les images de docs/logo dans un carré et écrit les PNG et les .ico (16 à 256 px) de Assets
tools/GenerateIcon.ps1        Ancien logo dessiné par programme (projection 4D → 2D d'un tesseract) : ne plus le lancer, il écraserait le nouveau
tools/world.py                Contours Natural Earth (GeoJSON) → chemins WPF de la carte
tools/Publier.ps1             Exe unique + installateur, comme la CI
installer/NewGenPeerBlock.iss Installateur Inno Setup (français, désinstallation propre)
.github/workflows/build.yml   CI : compilation, tests, publication, installateur à chaque envoi sur GitHub
tests/NewGenPeerBlock.Tests   Tests xUnit (169)
```

## Lancer

```powershell
dotnet build
dotnet test
dotnet run --project src/NewGenPeerBlock.App
```

Pour bloquer, l'application doit tourner **en administrateur** (bouton « Relancer en administrateur »).
Les règles restent dans le pare-feu après fermeture, jusqu'à la prochaine ouverture de session. Pendant ce temps, le pare-feu
enregistre les paquets refusés (« Enregistrer les paquets ignorés » dans `wf.msc` → Propriétés → chaque profil) ; le réglage
d'origine est gardé dans `%LocalAppData%\NewGenPeerBlock\journal-pare-feu-origine.json` et remis avec la protection. On les retire avec
« Désactiver la protection », ou à la main dans `wf.msc` (groupe *NewGenPeerBlock*).

Le retrait au redémarrage passe par une tâche **NewGenPeerBlock** du Planificateur de tâches (`taskschd.msc`), déclenchée à
l'ouverture de session avec les autorisations maximales (retirer des règles du pare-feu demande les droits administrateur,
sans nouvelle demande de Windows à chaque démarrage). Elle lance `NewGenPeerBlock.exe --demarrage-windows`, qui nettoie puis
reste ouvert dans la barre des tâches si l'option est cochée, ou se ferme et supprime la tâche sinon. La tâche n'existe que tant
qu'une protection est en place ou que l'option est cochée.

Le filtre DNS (listes de l'onglet **Domaines**) met `127.0.0.1` (et `::1`) en premier serveur DNS des cartes réseau actives,
le serveur d'origine en second. Les réglages d'origine sont gardés dans `%LocalAppData%\NewGenPeerBlock\dns-origine.json` ;
« Désactiver la protection » les remet exactement. À la main : paramètres de la carte réseau → DNS automatique,
ou `Set-DnsClientServerAddress -InterfaceIndex <n> -ResetServerAddresses` en administrateur.
L'ancien blocage par fichier hosts (versions précédentes) est retiré automatiquement à la première activation.

> Teste le blocage dans une machine virtuelle avant de l'activer sur ton PC principal.

## Créer l'exe à distribuer

D'abord, rafraîchir le cache initial (toutes les listes par défaut, IP et domaines, compressées dans `cache-initial/`) :

```powershell
dotnet run --project tools/SeedLists
```

Le build copie ce dossier à côté de l'exe : au premier lancement, rien à télécharger. Une liste cochée pour la première fois est lue depuis ce dossier, sans réseau ; elle est ensuite mise à jour comme les autres (au démarrage, quand elle a plus de 12 h). Une liste en échec garde sa copie précédente : relancer l'outil plus tard suffit.

Puis :

```powershell
powershell -ExecutionPolicy Bypass -File tools\Publier.ps1
```

Ça donne `publish\NewGenPeerBlock.exe` (un seul fichier, .NET inclus, environ 120 Mo) et, si
[Inno Setup 6](https://jrsoftware.org/isinfo.php) est installé, `installer\Output\NewGenPeerBlock-<version>-installation.exe`.

La **CI GitHub Actions** (`.github/workflows/build.yml`) fait la même chose à chaque envoi : compilation, tests,
publication et installateur, téléchargeables dans l'onglet *Actions* du dépôt. Les dossiers `lists/` et
`cache-initial/` n'étant pas dans le dépôt, l'installateur de la CI télécharge les listes au premier lancement.

## Sources des données

- **Contours des pays** : [Natural Earth](https://www.naturalearthdata.com/) 1:110m, domaine public.
- **Pays des adresses IP** : fichiers « delegated-extended » publiés chaque jour par les cinq registres Internet
  régionaux (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC), libres d'accès.
- **Listes de blocage** : voir chaque liste dans l'onglet Listes (auteur, URL) et [docs/comparatif-listes.md](docs/comparatif-listes.md).

## Pistes pour la suite

- Signature de l'exe (certificat de signature de code), pour éviter l'avertissement SmartScreen
- Plages horaires appliquées même appli fermée (tâches planifiées)
- Détection du DNS chiffré en QUIC (UDP 443) et des services DoH inconnus (par leur nom de domaine)

## Licence

MIT : voir [LICENSE](LICENSE). Tu peux réutiliser, modifier et redistribuer le code, à condition de garder la mention de copyright.
