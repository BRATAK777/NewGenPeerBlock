# Comparatif des listes de blocage (mesuré le 3 décembre 2026)

Mesures faites avec le moteur de NewGenPeerBlock (`RangeSet` : plages fusionnées, sans doublon).
« Part d'Internet » = adresses couvertes / ~3,7 milliards d'adresses IPv4 publiques.
« Réservées » = adresses de réseaux privés, multicast, loopback… contenues dans la liste
(NewGenPeerBlock les retire toujours avant de bloquer).

| Liste | Type | Plages | Adresses | Part d'Internet | Réservées |
|---|---|---:|---:|---:|---:|
| Spamhaus DROP | Threat intel | 1 482 | 15 112 448 | 0,408 % | 0 |
| abuse.ch Feodo Tracker | Threat intel | 1 | 1 | 0 % | 0 |
| IPsum (score ≥ 3) | Threat intel | 11 726 | 16 990 | 0 % | 0 |
| Emerging Threats | Threat intel | 607 | 618 | 0 % | 0 |
| CINS Army | Threat intel | 12 593 | 15 000 | 0 % | 0 |
| blocklist.de | Threat intel | 15 434 | 24 592 | 0,001 % | 0 |
| Nœuds de sortie Tor | Anonymisation | 626 | 1 281 | 0 % | 0 |
| ipblocklist.fr (IP seules) | Threat intel FR | 887 216 | 1 093 074 | 0,029 % | 7 |
| ipblocklist.fr (complète) | Threat intel FR + CIDR | 757 888 | 123 297 985 | 3,3 % | 7 |
| FireHOL niveau 1 | Agrégat | 3 938 | 611 267 137 | 16,5 % | 592 576 512 |
| BT_BlockLists (Naunter) | Anti-P2P historique | 396 032 | 2 115 513 351 | **57 %** | 592 576 512 |
| Wael's Best P2P Blocklist | Anti-P2P historique | 348 845 | 2 269 670 714 | **61 %** | 592 576 512 |

Pour FireHOL, presque tout le volume vient des réseaux réservés (« bogons ») : une fois ceux-ci
retirés, il reste environ 18,7 millions d'adresses. C'est voulu chez FireHOL (pour un routeur),
et c'est pour ça que NewGenPeerBlock applique toujours la liste blanche des réseaux réservés.

## Sites populaires qui seraient bloqués

IP résolues le 3 décembre 2026 pour 17 sites (amazon.fr, google.com, youtube.com, github.com,
discord.com, Steam, netflix.com, microsoft.com, wikipedia.org, twitch.tv, riotgames.com,
epicgames.com, openai.com, anthropic.com, lemonde.fr…).

| Site | Listes qui le bloquent |
|---|---|
| amazon.fr, aws.amazon.com | Naunter, Wael, ipblocklist.fr complète |
| steamcommunity.com, store.steampowered.com | Naunter, Wael |
| netflix.com | Naunter, Wael |
| microsoft.com | Naunter, Wael |
| epicgames.com | Naunter, Wael, ipblocklist.fr complète |
| openai.com | Naunter, Wael |

**Aucune liste de threat intel ne bloque l'un de ces 17 sites.**

## Ce que révèle la lecture des scripts de construction

- **Boucle de sources** : le script de Naunter (`update.sh`) ajoute `wael.list.txt`, et celui de
  Wael (`Blocklist-builder.sh`) ajoute `bt_blocklists.gz` de Naunter. Les deux listes se
  nourrissent l'une l'autre : une plage ajoutée un jour n'en ressort jamais.
- **Filtrage annoncé mais absent** : le README de Wael promet de retirer les plages de seedbox
  (« Precision Filtering »). Le script ne fait que fusionner les plages. Il repère les réseaux
  réservés (`0.0.0.0`, `127.0.0.0`, `169.254.0.0`)… et les garde en leur donnant un nom.
- **Bug de filtre chez Naunter** : `grep -Ev "^[0-9][0-9][0-9]\.[0-9][0-9][0-9].*"` supprime de la
  liste de Wael toutes les IP dont les deux premiers octets ont 3 chiffres (ex. `185.220.x.x`).
- **iBlocklist toujours aspiré** : le README de Naunter dit ne plus utiliser iBlocklist, mais
  `update.sh` télécharge encore toutes les listes de `iblocklist.com/lists.php`.
- **Projet en pilote automatique** : notice du 22/10/2024 : « will not be maintained actively »,
  la liste est régénérée par un robot GitHub.

## Conclusion

Les listes « à la PeerBlock » bloquent plus de la moitié d'Internet, dont des services
légitimes très utilisés, sur un critère flou (« organisation anti-P2P »). Les listes de
threat intelligence bloquent 100 à 1000 fois moins d'adresses, ciblées sur des menaces
observées, et ne touchent aucun site populaire testé.

## Listes figées contre listes à jour (mesure du 03/12/2026)

Les listes « country » d'iBlocklist téléchargées le jour même, comparées aux plages attribuées
par les registres Internet (ipdeny.com, régénéré chaque jour) :

| Pays | Adresses manquantes | Adresses en trop (plus attribuées au pays) |
|---|---|---|
| France | 2,8 % | 3,9 % |
| Allemagne | 6,6 % (8,3 millions) | 4,3 % |
| Russie | 2,9 % | 4,7 % |

Les organisations sont encore plus incomplètes : « Apple » tient en 1 plage chez iBlocklist,
« Amazon » en 73, alors qu'Amazon publie lui-même 948 plages IPv4 et 2 169 IPv6 (ip-ranges.json).
D'où les catégories « Pays européens (à jour) » et « Organisations (à jour) », recalculées à chaque
mise à jour, en IPv4 et IPv6. Les copies iBlocklist restent disponibles, marquées « figé », pour la comparaison.

Volumes relevés au téléchargement (même jour) :

| Liste | Plages IPv4 | Adresses IPv4 | Réseaux IPv6 |
|---|---|---|---|
| Spamhaus DROPv6 | 0 | 0 | 80 |
| DShield Top 20 | 19 | 5 120 | 0 |
| GreenSnow | 1 918 | 2 048 | 0 |
| FireHOL niveau 2 | 17 170 | 34 897 | 0 |
| France (ipdeny) | 3 849 | 81 587 792 | 1 399 |
| Amazon Web Services | 948 | 102 105 771 | 2 169 |
| Google | 100 | 24 235 776 | 16 |
| Meta (AS32934) | 30 | 449 024 | 2 |
| Microsoft (AS8075) | 818 | 81 117 952 | 96 |

Le garde-fou se déclenche sur Google (contient les DNS 8.8.8.8 / 8.8.4.4), Cloudflare (DNS IPv6),
AWS, Microsoft et les grands pays (plus de 1 % de l'Internet IPv4).

### Les FAI (mesure du 03/12/2026)

Aucune liste iBlocklist ne contient d'IPv6 : 0 ligne sur 54 listes testées (ISP, Organization, General),
même avec l'option « ipv6 » cochée sur le site. Les listes de FAI sont aussi restées sur les
entreprises d'avant les rachats. Les catégories « FAI français (à jour) » et « FAI américains (à jour) »
regroupent donc tous les AS de chaque FAI d'aujourd'hui (RIPEstat) :

| Liste iBlocklist (figée) | Adresses | FAI d'aujourd'hui (AS) | Adresses | Plages figées encore valides |
|---|---|---|---|---|
| Comcast | 45,1 M | Comcast (AS7922) | 68,2 M | 100 % |
| AT&T | 55,9 M | AT&T (AS7018) | 96,4 M | 84,7 % |
| Verizon | 18,1 M | Verizon fixe + mobile (AS701, AS6167) | 59,9 M | 74,4 % |
| Charter | 6,1 M | Charter / Spectrum (7 AS) | 44,3 M | 95,5 % |
| Time Warner Cable | 15,0 M | racheté par Charter en 2016 | | 74,2 % |
| Cox Communications | 8,4 M | Cox (AS22773) | 14,0 M | 100 % |
| Embarq | 2,7 M | rachetée par CenturyLink / Lumen (3 AS) | 20,0 M | 100 % |
| Cablevision | 1,8 M | devenue Optimum / Altice USA (2 AS) | 7,8 M | 92,5 % |
| Suddenlink | 0,5 M | devenue Optimum / Altice USA | | 100 % |
| Sprint | 6,3 M | fusionnée dans T-Mobile US (AS21928) | 13,1 M | 0 % |

Les listes figées couvrent donc entre un tiers et deux tiers des adresses actuelles de chaque FAI,
et aucune adresse IPv6, alors que Verizon annonce 532 réseaux IPv6 et Charter 126. Les anciennes
plages de Sprint ne sont plus annoncées par T-Mobile. AOL n'est plus un FAI : pas d'équivalent.

FAI français (absents d'iBlocklist), plages fusionnées :

| FAI | Plages IPv4 | Adresses IPv4 | Réseaux IPv6 |
|---|---|---|---|
| Orange (AS3215) | 193 | 20,1 M | 13 |
| SFR (AS15557) | 114 | 15,8 M | 8 |
| Free (AS12322) | 14 | 9,9 M | 1 (527 annonces fusionnées en un seul /26) |
| Bouygues Telecom (AS5410) | 17 | 7,1 M | 2 |

AT&T, Comcast, Verizon et Charter dépassent chacun 1 % de l'Internet IPv4 : le garde-fou prévient avant de les bloquer.

## Le seuil compte des sources, pas des listes (mesure du 03/12/2026)

Beaucoup de listes en recopient d'autres. Part des adresses de la liste en ligne déjà présente dans l'agrégat en colonne :

| Liste | FireHOL 1 | FireHOL 2 | IPsum | ipblocklist.fr |
|---|---|---|---|---|
| Spamhaus DROP | 100 % | 0 % | 0 % | |
| DShield | 100 % | 100 % | 53 % | 81 % |
| Feodo Tracker | 100 % | 0 % | 0 % | |
| Emerging Threats | 7 % | 31 % | 70 % | 100 % |
| blocklist.de | 3 % | 92 % | 26 % | 99 % |
| GreenSnow | 9 % | 90 % | 42 % | 100 % |
| CINS | 4 % | 10 % | 29 % | 100 % |
| IPsum | 19 % | 62 % | | 100 % |

Compter les listes faisait donc passer le seuil à des IP signalées par une seule source : une IP de DShield
comptait pour 3 (DShield, FireHOL 1, FireHOL 2). Chaque liste déclare maintenant sa famille et, pour un agrégat,
les familles qu'il reprend. Un agrégat ne compte que si aucune de ces familles ne signale aussi l'IP.

| Listes cochées | Seuil | Ancien calcul (listes) | Nouveau calcul (sources) |
|---|---|---|---|
| Par défaut (6) | 1 | 15 130 695 adresses | 15 130 695 (inchangé) |
| Par défaut (6) | 2 | 4 239 | 1 333 |
| Par défaut (6) | 3 | 240 | 3 |
| Toutes les menaces (13) | 2 | 15 157 765 | 5 980 |
| Toutes les menaces (13) | 3 | 54 601 | 367 |

Avec toutes les listes et un seuil de 2, l'ancien calcul bloquait presque tout Spamhaus DROP, uniquement parce
que FireHOL niveau 1 la recopie. Au seuil 1 (le réglage par défaut), rien ne change.

Les pays, organisations et FAI ne sont pas des signalements mais des choix : ils sont bloqués dès qu'ils sont
cochés, quel que soit le seuil. Avant, cocher « France » avec un seuil de 2 ne bloquait rien.
