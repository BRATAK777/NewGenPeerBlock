# Manuel d'utilisation de NewGenPeerBlock

NewGenPeerBlock bloque les connexions de ton PC vers des adresses IP et des noms de domaine
réputés dangereux, d'après des listes publiques (« threat intelligence »). C'est un héritier de
PeerBlock, mais sans pilote noyau. Il s'appuie sur le **pare-feu Windows** et sur un petit
**serveur DNS** intégré.

> **Principe de sécurité : rien n'est jamais activé tout seul, et rien ne reste après un redémarrage.**
> La protection démarre quand **tu** cliques sur « Activer la protection ». À la prochaine ouverture
> de session, tout ce que l'appli avait posé dans Windows est retiré :
> - les règles du pare-feu ;
> - le DNS ;
> - le coupe-circuit VPN ;
> - les programmes bloqués.
>
> Si quelque chose tourne mal, un redémarrage remet le PC comme avant.

---

## 1. Installation

1. Lance `NewGenPeerBlock-<version>-installation.exe`, puis accepte la demande d'administrateur.
2. Choisis le dossier (par défaut `C:\Program Files\NewGenPeerBlock`) et, si tu veux, une icône sur le bureau.
3. À la fin, coche « Exécuter NewGenPeerBlock ».

Windows 10 ou 11 (64 bits) suffit : .NET est inclus dans le programme.

**Les droits administrateur.** Sans eux, l'appli surveille les connexions et affiche les alertes, mais ne
peut rien bloquer. Le bouton « Relancer en administrateur » apparaît alors en haut de la fenêtre.

## 2. Premier lancement : activer la protection

1. Onglet **Listes** : choisis un **profil** (par exemple « Sécurité (recommandé) »), puis clique sur « Appliquer ».
   Tu peux aussi cocher les listes une par une.
2. Clique sur **Activer la protection**, sur le tableau de bord ou depuis l'icône près de l'horloge.
3. Une confirmation résume ce qui va être bloqué. Le garde-fou prévient si une liste couperait trop
   d'Internet, par exemple un DNS public ou un gros hébergeur.

Une fois la protection active, l'icône **tesseract** près de l'horloge devient bleue.

## 3. Les onglets

### Tableau de bord
- **La protection.** L'interrupteur, avec les ports laissés passer s'il y en a.
- **Les chiffres clés.**
  - Paquets bloqués : ils sont gardés d'un lancement à l'autre, d'où la mention « depuis le … ».
  - Adresses visées.
  - Programmes touchés.
  - Alertes.
- **Le graphique par heure.** Les paquets bloqués sur les 24 dernières heures.
- **La carte du monde.** Plus un pays est foncé, plus il y a de paquets bloqués vers lui. Le pays est
  celui du titulaire du bloc d'adresses, d'après les cinq registres Internet (RIPE NCC, ARIN, APNIC,
  LACNIC, AFRINIC). Un hébergeur américain peut avoir des serveurs ailleurs.
- **Les classements.** Les listes, les plages, les pays et les programmes qui reviennent le plus.
- **« Exporter un rapport ».** Crée une page web autonome : chiffres, graphique par jour, carte,
  classements et alertes. Tu peux la garder, la joindre à un mail ou l'imprimer en PDF depuis le
  navigateur. Elle ne charge rien depuis Internet et ne contient aucun script.

### Alertes
Les connexions vers une adresse de tes listes **qui se sont vraiment ouvertes**.
Quand la protection est active, ce tableau reste normalement vide : le pare-feu arrête ces connexions
avant qu'elles s'ouvrent, et la preuve se trouve dans « Paquets bloqués ».
Il se remplit dans trois cas :
- la protection est désactivée : il montre ce qui *aurait* été bloqué ;
- des listes cochées n'ont pas encore été appliquées ;
- une connexion a été ouverte avant l'activation.

L'historique complet se trouve dans `detections.csv` (bouton « Voir l'historique »).

### Connexions
Toutes les connexions TCP en cours : programme, adresse distante, **nom de domaine**, et liste(s) qui
la signalent. Celles en rouge sont « suspectes ».

### Paquets bloqués
Ce que le pare-feu Windows a réellement refusé à cause de tes listes : heure, sens, protocole,
programme, adresse, **domaine**, **pays**, liste et nom de la plage (« FBI », « Tor exit »…).

**Le clic droit sur une adresse** permet de :
- l'ajouter à la liste blanche ;
- la **vérifier en ligne** sur AbuseIPDB, VirusTotal ou Shodan (le navigateur s'ouvre sur la fiche de l'adresse).

**Le domaine à côté de l'IP** vient de trois sources :
- le filtre DNS ;
- le cache DNS de Windows ;
- à défaut, le DNS inverse, marqué « ≈ » parce que moins fiable.

### Listes
- **Profils.** Ils cochent d'un coup les listes qui vont ensemble.
- **Seuil.** Une IP n'est bloquée que si *au moins N sources* la signalent. Monter le seuil donne moins
  de faux positifs.
- **Vérifier une IP.** Indique dans quelles listes une adresse apparaît.
- **Importer un fichier.** Formats acceptés : `.txt`, `.p2p` (format PeerBlock), `.netset`, `.gz`,
  `.zip`. Tu peux aussi **ajouter une URL**, ou un numéro d'AS pour bloquer toute une organisation
  (`AS32934`).
- **Listes périmées.** Le tableau de bord prévient quand une liste cochée bloque des adresses d'Amazon,
  de Google… : c'est souvent le signe d'une liste qui n'est plus tenue à jour.

### Domaines
Le **filtre DNS** intégré, qui fonctionne comme un Pi-hole. Pour les domaines des listes cochées, il
répond « introuvable » ; tout le reste part vers ton serveur DNS habituel.
- **Exceptions.** Domaines jamais bloqués, sous-domaines compris.
- **Bloqués récemment.** Les derniers domaines arrêtés par le filtre.
- **Bandeau orange.** Il signale un programme qui contourne le filtre avec son propre DNS chiffré (voir 4.3).

### Programmes
Prive un programme d'Internet, soit **toujours**, soit **pendant une plage horaire**.
1. « Ajouter un programme », puis choisis son `.exe`.
2. Règle « Bloqué : Toujours » ou « Pendant une plage horaire ». Exemple : de 22:00 à 07:00, du lundi au
   vendredi.

Une plage qui passe minuit appartient au jour où elle commence. Ainsi, « du lundi au vendredi,
22:00 → 07:00 » bloque aussi le samedi matin jusqu'à 7 h, mais pas le lundi matin.

Ces règles suivent la protection : elles sont posées quand elle est activée et retirées avec elle.
Les plages horaires ne sont suivies que tant que l'appli est ouverte.

### Liste blanche
Les adresses **jamais bloquées**, même si une liste les contient : ton serveur, un faux positif…
Les réseaux réservés (réseau local, etc.) sont toujours exclus d'office.

### Paramètres
Voir la partie 4.

## 4. Paramètres

### 4.1 Ports autorisés
Comme « Allow HTTP » dans PeerBlock, ces ports passent même vers une adresse listée. Choix possibles :
- le web (80, 443) ;
- l'e-mail ;
- le FTP ;
- des ports personnalisés (`27015, 3074-3075`).

Pour quelques minutes seulement, passe par le clic droit sur l'icône, puis « Autoriser le web pendant
15 min » ou « 60 min ».

### 4.2 Coupe-circuit VPN (« kill switch »)
**Le but.** Si ton VPN tombe, rien ne sort par ta vraie connexion, donc ton adresse IP réelle ne fuit pas.

**Mise en place :**
1. Lance ton VPN, puis clique sur ⟳ pour relire les cartes réseau.
2. Choisis la **carte réseau du VPN**. Les cartes qui ressemblent à un VPN sont en tête de liste.
3. Indique le **serveur VPN** (adresse IP ou nom). Il reste joignable pour que le VPN puisse se
   reconnecter.
4. Choisis de laisser passer ou non le **réseau local** (box, imprimante).
5. « Activer le coupe-circuit » : une confirmation détaille quelles cartes seront coupées.

**Le fonctionnement.** Deux règles de blocage (IPv4 et IPv6) visent **toutes les cartes sauf celle du
VPN**, vers **toutes les adresses sauf le serveur VPN**. Une règle de blocage l'emporte toujours dans
le pare-feu Windows. Une notification prévient quand le VPN tombe ou revient.

**Le retrait.** Bouton « Retirer le coupe-circuit », « Tout désactiver », ou redémarrage.

### 4.3 DNS chiffré
- **Envoyer les questions du filtre en DoH.** Les questions DNS partent en HTTPS (Cloudflare, Mullvad,
  Google, AdGuard) : ton fournisseur d'accès ne voit plus les noms des sites. Si le service ne répond
  pas, ton DNS habituel prend le relais, donc Internet n'est jamais coupé. Quad9 n'est pas proposé,
  car il refuse les requêtes venant de France.
- **Navigateurs qui contournent le filtre.** Un navigateur en « DNS sécurisé » envoie ses questions
  directement à Cloudflare ou Google. L'appli liste les programmes vus en train de le faire.
  - **Firefox** : la case « Demander à Firefox de garder le filtre » s'en charge. C'est le signal
    officiel de Mozilla (`use-application-dns.net`).
  - **Chrome et Edge** : Paramètres → Confidentialité → « Utiliser un DNS sécurisé » → « Avec ton
    fournisseur de services actuel ».

### 4.4 Démarrage, notifications, mises à jour
- **Démarrage :**
  - lancer au démarrage de Windows : l'appli s'ouvre dans la barre des tâches, protection *désactivée* ;
  - démarrer caché ;
  - toujours au premier plan.
- **Notifications** : une notification à chaque blocage (une toutes les 15 secondes au plus), et une
  icône qui clignote.
- **Mises à jour** : les listes trop vieilles sont retéléchargées (toutes les 12 h par défaut).
  L'historique des détections est gardé 30 jours.

## 5. L'icône près de l'horloge
Clic droit dessus :
- afficher ou cacher la fenêtre ;
- activer ou désactiver la protection ;
- autoriser le web (toujours, 15 min, 60 min) ;
- toujours au premier plan ;
- mettre à jour les listes ;
- **Quitter**.

Fermer la fenêtre ne quitte pas l'appli : elle continue de surveiller depuis la barre des tâches. Le
menu suit le thème clair ou sombre de Windows.

## 6. En cas de problème

| Problème | Solution |
|---|---|
| Un site ne marche plus | Onglet **Paquets bloqués** : clic droit sur l'adresse, puis « Ajouter l'adresse à la liste blanche ». Autre solution : « Autoriser le web 15 min ». |
| Plus rien ne marche | **Tout désactiver**, ou redémarrer le PC : tout est retiré à l'ouverture de session. |
| Internet coupé avec le coupe-circuit | Le VPN est tombé : relance-le, ou « Retirer le coupe-circuit ». |
| « Relancer en administrateur » s'affiche | Sans droits administrateur, l'appli ne peut rien bloquer. Clique sur le bouton. |
| Le filtre DNS ne bloque rien dans un navigateur | Le navigateur utilise son propre DNS chiffré : voir 4.3. |

## 7. Désinstallation
Paramètres de Windows → Applications → NewGenPeerBlock → Désinstaller. Le désinstalleur commence par
remettre Windows comme avant :
- règles du pare-feu retirées ;
- DNS d'origine rétabli ;
- fichier hosts nettoyé ;
- journal du pare-feu et tâche planifiée remis comme avant.

Ensuite seulement, il efface les fichiers. Tes réglages et les listes téléchargées restent dans
`%LocalAppData%\NewGenPeerBlock`, au cas où tu réinstallerais. Supprime ce dossier pour tout effacer.

## 8. Limites (à savoir)
- **Ce qui est bloqué.** Une liste d'adresses ne bloque que ce qu'elle contient. Les listes anciennes
  (Bluetack, level1) contiennent beaucoup d'adresses réattribuées depuis à Amazon ou Google : c'est
  l'alerte « listes périmées ».
- **Le P2P.** Bloquer les adresses d'une agence ou d'un ayant droit ne rend pas anonyme : les
  surveillances passent par des sociétés et des serveurs loués qui changent sans cesse. Pour la vie
  privée, un VPN (avec le coupe-circuit) est bien plus efficace.
- **Le DNS chiffré.** La détection ne voit que les services connus en TCP : un service inconnu, ou le
  DoH en QUIC (UDP), passe inaperçu.
- **Les plages horaires.** Elles ne sont appliquées que pendant que l'appli est ouverte.
