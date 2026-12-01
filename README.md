# CMDB maison — inventaire exhaustif de serveurs Linux et AIX pour croisement CVE

Playbooks Ansible qui collectent, sur chaque serveur Linux ou AIX, sans aucun privilège, **tout ce qui permet de savoir quel logiciel tourne dans quelle version** (paquets, JVM, PHP, Python, Node, bases de données, serveurs web, bibliothèques embarquées dans les applications…), puis consolide le tout en une base SQLite, des CSV, une matrice des versions et des **SBOM CycloneDX** directement exploitables par les scanners de vulnérabilités.

Chaque passage de collecte est **étiqueté par application et plate-forme** ; la consolidation est un traitement séparé, qui rassemble autant de passages que l'on veut (voir « Applications et plates-formes »).

Philosophie : **on entasse d'abord, on trie ensuite.** Le collecteur conserve les sorties brutes (manifestes, sorties de `--version`, fichiers de configuration utiles) ; l'interprétation (versions, familles, purl, CPE) est faite à la consolidation, qu'on peut relancer à volonté sans recollecter.

## Arborescence

```
cmdb-ansible/
├── ansible.cfg
├── collect.yml                 # collecte, Linux récents (rôle cmdb_collect)
├── collect_legacy.yml          # collecte sans module Ansible côté cible : AIX, Linux anciens (choix auto Python / shell)
├── consolidate.yml             # consolidation, indépendante des collectes
├── inventory/
│   ├── hosts.yml               # exemple d'inventaire
│   └── local.yml.example       # test sur la machine locale, à copier en local.yml
├── roles/cmdb_collect/
│   ├── defaults/main.yml       # tous les paramètres
│   ├── files/cmdb_collector.py # collecteur principal (stdlib, Python 2.6 / 2.7 / 3.6+)
│   ├── files/cmdb_collector.sh # collecteur de secours en shell POSIX (systèmes très anciens)
│   ├── files/cmdb_collector.ps1 # collecteur Windows (PowerShell 4.0 et plus)
│   └── tasks/                  # main.yml, route.yml (aiguillage), windows.yml, legacy.yml, context.yml, finish.yml
└── tools/
    ├── cmdb_build.py           # consolidation : SQLite, CSV, matrice, SBOM, rapport HTML
    ├── cmdb_report.py          # génération du rapport HTML (appelé par cmdb_build.py)
    ├── cmdb_report_template.html # gabarit du rapport (HTML/CSS/JS sans dépendance)
    ├── cmdb_unpack.py          # décodage du mode « flux » (collect_legacy.yml)
    ├── cmdb_retag.py           # correction des étiquettes (app, plate-forme) d'un lot mal étiqueté
    ├── cmdb_k8s.py             # consolidation : clusters Kubernetes et OpenShift (format cmdb-cluster/1)
    ├── cmdb_cve.py             # croisement avec la base de vulnérabilités de Trivy (--trivy-db)
    ├── cmdb_bolt.py            # lecture seule des bases BoltDB (trivy.db), en Python pur
    ├── cmdb_shell_parse.py     # conversion des collectes shell (Linux et AIX) au format JSON commun
    ├── cmdb_extras.py          # consolidation : Oracle, liens vers les bases, clés, évolutions, fins de support
    ├── cmdb_maps.py            # consolidation : carte des flux, écarts entre plates-formes et serveurs jumeaux
    ├── cmdb_hardening.py       # consolidation : contrôles de durcissement ANSSI
    ├── cmdb_dossier.py         # dossier d'application : un HTML autonome par application et plate-forme
    ├── cmdb_anssi_rules.csv    # règles de durcissement (éditable)
    ├── cmdb_anssi_recos.csv    # les 80 recommandations ANSSI-BP-028 et leur couverture
    ├── cmdb_drift_ignore.txt   # écarts à ne pas signaler (éditable)
    └── cmdb_eol.csv            # référentiel des fins de support (éditable)
tests/                          # python3 -m unittest discover -s tests -t .
```

## Format de collecte (gelé)

Le format des collectes, les options des collecteurs, les variables des playbooks, le magasin et les lots sont **gelés** depuis le 10 novembre 2026 (`cmdb-collector/1`) : une évolution peut ajouter, jamais retirer ni renommer, et la consolidation lit toutes les collectes déjà faites. Détail et règles : [docs/format-collecte.md](docs/format-collecte.md), vérifiés par `tests/test_format_v1.py`.

## Prérequis

| Où | Quoi |
|---|---|
| Contrôleur | ansible-core, Python ≥ 3.8 (pour `cmdb_build.py`, bibliothèque standard uniquement) |
| Cibles | SSH avec un compte dédié **non privilégié** : aucune élévation (ni sudo, ni `become`) ; Python facultatif (voir ci-dessous) |
| Cibles Windows | WinRM (HTTPS + NTLM hors domaine) ou OpenSSH ; `pip install pywinrm` sur le contrôleur pour WinRM ; aucune collection Ansible requise |

ansible-core 2.17 et suivants n'exécutent plus de modules sur des cibles en Python < 3.7. Tout ce qui est plus ancien, et AIX, passe par une collecte qui n'exécute aucun module Ansible sur la cible : **`collect.yml` y bascule tout seul, hôte par hôte** (faits en échec, système autre que Linux, Python hors limites, groupes `aix` et `legacy`, `cmdb_force_shell`, ou échec en cours de collecte moderne, dont la trace reste dans `<run_id>.error.json`), sans rien changer à l'inventaire, et `collect_legacy.yml` y va directement (voir « Systèmes anciens et très anciens »).

## Utilisation

```bash
# 1. Collecte : un passage par application et par plate-forme (étiquetage obligatoire)
#    collect.yml vise tout l'inventaire et choisit la méthode hôte par hôte (AIX et Linux
#    anciens compris) ; collect_legacy.yml vise directement les groupes "legacy" et "aix"
ansible-playbook collect.yml        -i inventaires/appdemo-prod.yml -e cmdb_app=APPDEMO -e cmdb_platform=prod
ansible-playbook collect_legacy.yml -i inventaires/appdemo-prod.yml -l aix -e cmdb_app=APPDEMO -e cmdb_platform=prod

# 2. Consolidation : quand on veut, sur tout ce qui a été collecté
ansible-playbook consolidate.yml
#    ou directement :
python3 tools/cmdb_build.py --store store --out build

# Essai local
cp inventory/local.yml.example inventory/local.yml
ansible-playbook -i inventory/local.yml collect.yml -e cmdb_app=ESSAI -e cmdb_platform=local
```

Paramètres principaux (`roles/cmdb_collect/defaults/main.yml`) :

| Variable | Défaut | Rôle |
|---|---|---|
| `cmdb_app`, `cmdb_platform` | (obligatoires) | Application et plate-forme du passage (voir ci-dessous) |
| `cmdb_tags` | `{}` | Étiquettes libres recopiées dans chaque collecte, ex. `{"site": "Paris"}`. En ligne de commande : `-e cmdb_tags=site=Paris,squad=S3` |
| `cmdb_store` | `store/` | Magasin des collectes sur le contrôleur |
| `cmdb_lot` | false | Produire un lot transférable du passage (`store/_lots/<app>__<pf>__<run_id>.tar.gz`) |
| `cmdb_lot_name` | "" | Nom imposé du lot (sans `.tar.gz`) ; vide : `<app>__<pf>__<run_id>` |
| `cmdb_lot_keep_run_id_name` | true | Garder aussi `<run_id>.tar.gz` (lien dur vers le même fichier, ou copie si le système de fichiers refuse les liens durs ; pour les procédures existantes) |
| `cmdb_keep_runs` | 2 | Collectes gardées par serveur dans le magasin ; les plus anciennes sont déplacées (jamais supprimées) vers l'archive à la fin de chaque passage. `0` : tout garder |
| `cmdb_keep_lots` | = `cmdb_keep_runs` | Lots gardés dans `_lots` par application et plate-forme ; les plus anciens vont dans `_archive/_lots`. `0` : tout garder |
| `cmdb_archive_dir` | "" (= `store/_archive`) | Répertoire d'archive des collectes anciennes |
| `cmdb_scan_max_seconds` | 900 | Budget du parcours disque ; au-delà, résultat partiel signalé (`fs_scan_truncated`) |
| `cmdb_scan_roots` | `[]` (= `/`) | Limiter le parcours à certaines racines |
| `cmdb_scan_extra_excludes` | `[]` | Exclusions supplémentaires (gros volumes de données, maildirs…) |
| `cmdb_include_network_fs` | false | Parcourir aussi NFS/CIFS/GPFS… |
| `cmdb_include_container_storage` | false | Parcourir `/var/lib/docker`, `/var/lib/containers`… |
| `cmdb_container_content` | true | Lire le contenu des conteneurs en marche (`docker`/`podman export`), si le compte de collecte a accès au moteur (voir « Conteneurs ») |
| `cmdb_container_max_seconds` | 600 | Durée maximale de lecture des conteneurs d'un hôte |
| `cmdb_exec_probes` | true | Exécuter les sondes de version (`java -version`, `php -v`…) |
| `cmdb_hash_archives` | true | SHA-1 des `.jar/.war/.ear` (identification exacte) |
| `cmdb_pending_updates` | false | `dnf/yum updateinfo --with-cve`, `apt-get -s`, `debsecan` (peut contacter les dépôts) |
| `cmdb_update_cache` | true | Mises à jour connues du cache local, sans le rafraîchir ni contacter les dépôts : `apt-get -s`, `dnf` / `yum -C check-update` et `updateinfo`, `zypper --no-refresh` ; sous Windows, recherche Windows Update hors ligne (voir « Paquets et mises à jour ») |

## Applications et plates-formes : collecte et consolidation découplées

**Étiquetage.** Chaque passage indique l'application et la plate-forme, par `-e cmdb_app=… -e cmdb_platform=…` ou dans l'inventaire de l'application (`group_vars`). Un passage sans étiquetage valide est refusé avant toute connexion aux cibles. Valeurs autorisées : lettres, chiffres, `.`, `_`, `-`, sans espace (64 caractères au plus). Des étiquettes libres s'ajoutent par `cmdb_tags`, sous l'une de ces formes : `-e cmdb_tags=squad=S3,site=Paris`, `-e '{"cmdb_tags": {"squad": "S3"}}'`, ou dans l'inventaire. Pas d'espace dans `cmdb_tags=…` : Ansible couperait la valeur. Un `-e` remplace les étiquettes de l'inventaire au lieu de s'y ajouter. Dans le rapport, chaque clé d'étiquette devient une colonne triable de la liste des serveurs, et le sélecteur « Étiquette » restreint tout le rapport aux serveurs concernés ; un lien ou un flux reste affiché si l'un de ses deux côtés est retenu. Le dossier d'application les affiche aussi.

Les étiquettes sont **écrites dans chaque collecte** (`meta.tags`, avec l'identifiant de passage `meta.run_id`), pas seulement dans le chemin du fichier : un fichier déplacé, renommé ou transmis reste correctement rattaché. Toutes les tables de la base portent les colonnes `app` et `platform` ; un serveur est identifié par le triplet (application, plate-forme, hôte). Un serveur mutualisé collecté pour deux applications apparaît donc deux fois, une fois par application, et sa fiche dans le rapport renvoie vers l'autre.

**Magasin des collectes** (`store/` par défaut, `cmdb_store` pour le changer) :

```
store/
├── APPDEMO/prod/aixprd01/20261105T090000Z-1a2b.json.gz   # une collecte par passage (les 2 dernières)
│                        /latest.json.gz                  # la plus récente
│                        /20261105T090000Z-1a2b.ansible_facts.json
├── APPDEMO/prod/aixprd01/…error.json                     # trace d'échec, le cas échéant
├── _runs/20261105T090000Z-1a2b/_run.json                 # manifeste du passage : en-tête…
│                              /APPDEMO__prod__aixprd02.json  # …et statut de chaque hôte
├── _lots/APPDEMO__prod__20261105T090000Z-1a2b.tar.gz      # lot transférable (cmdb_lot=true)
├── _lots/20261105T090000Z-1a2b.tar.gz                    # le même lot sous son nom d'origine (lien dur ou copie)
├── _archive/APPDEMO/prod/aixprd01/…                       # collectes plus anciennes (cmdb_keep_runs)
└── _archive/_lots/…                                      # lots plus anciens (cmdb_keep_lots)
```

**Archivage.** Seules les 2 dernières collectes de chaque serveur restent dans le magasin (`cmdb_keep_runs`) : c'est tout ce que lit la consolidation (la dernière, et l'avant-dernière pour les évolutions). À la fin de chaque passage, les plus anciennes (`.json.gz`, faits Ansible, traces d'échec) sont **déplacées** sous `store/_archive/`, au même chemin relatif ; rien n'est supprimé. La consolidation ignore `_archive`. `latest.json.gz` et les manifestes `_runs` ne bougent pas. Même règle pour les lots (`cmdb_keep_lots`) : les 2 derniers de chaque application et plate-forme restent dans `_lots`, avec leur nom d'origine `<run_id>.tar.gz` ; les plus anciens vont dans `_archive/_lots`. Un lot au nom imposé (`cmdb_lot_name`) ne bouge pas. Un lot transmis à une autre équipe reste donc disponible pendant deux passages. Pour ranger un magasin existant sans lancer de collecte :

```bash
python3 roles/cmdb_collect/files/cmdb_archive.py store --dry-run   # ce qui serait déplacé
python3 roles/cmdb_collect/files/cmdb_archive.py store             # --keep 3, --keep-lots 5, --archive /autre/disque
```

Le manifeste du passage enregistre le statut de **chaque hôte visé**, y compris ceux qui étaient injoignables ou en échec (`ok`, `failed`, `unreachable`). Le rapport signale ainsi un serveur non collecté au dernier passage, dont la fiche affichée est plus ancienne. Un hôte en échec reste en échec dans le récapitulatif d'Ansible, après l'écriture du manifeste.

**Consolidation.** `consolidate.yml` (ou `tools/cmdb_build.py`) lit un ou plusieurs magasins et des lots, et garde pour chaque triplet la collecte la plus récente :

```bash
# Tout ce qui a été collecté depuis ce contrôleur, plus des lots reçus d'autres plates-formes
python3 tools/cmdb_build.py --store store --lot '/depot/lots/*.tar.gz' --out build

# Une application, ou une plate-forme (motifs glob, options répétables)
python3 tools/cmdb_build.py --store store --app APPDEMO --platform 'prod*' --out build-appdemo
```

**Saisies hétérogènes.** Avec `--upper-labels` (`-e cmdb_upper_labels=true` pour `consolidate.yml`), l'application, la plate-forme et les valeurs des étiquettes sont mises en majuscules : `prod`, `Prod` et `PROD` deviennent la même plate-forme, et les filtres `--app`/`--platform` ne tiennent plus compte de la casse. Les noms des étiquettes (`site`, `squad`) et les collectes elles-mêmes ne changent pas. L'option n'est pas active par défaut, car elle change les valeurs des tables, des CSV et des noms de fichiers produits.

**Nom réel des serveurs.** Avec `--real-hostnames` (`-e cmdb_real_hostnames=true`), un serveur est nommé par son hostname réel, suivi de son nom d'inventaire Ansible entre parenthèses quand les deux diffèrent : `srv-web-01 (web01)`. Un FQDN et son nom court, ou une simple différence de casse, comptent comme le même nom : le nom d'inventaire est alors gardé seul. Le nom d'inventaire reste dans la colonne `inventory_name` de `hosts`, `--host` accepte l'un ou l'autre, et les manifestes des passages (`runs`) sont rattachés au bon serveur. Option non active par défaut, pour la même raison.

Quand les plates-formes ne sont pas joignables depuis un même contrôleur, chaque passage lancé avec `-e cmdb_lot=true` produit une archive unique, que l'on transfère et que la consolidation lit sans l'extraire. Les anciennes collectes non étiquetées (`output/raw/<hôte>/`) restent lisibles : elles sont rangées sous l'application et la plate-forme `NA` (ou celles données par `--default-app` et `--default-platform`).

**Données réelles.** `store/`, `build/`, `build-*/` et `inventory/local.yml` sont ignorés par git, pour qu'un clone utilisé sur de vrais serveurs ne les publie pas par erreur. `inventory/hosts.yml` reste un exemple suivi par git : gardez vos inventaires réels hors du dépôt, ou dans `inventory/local.yml`.

**Travailler à plusieurs équipes : le dépôt de lots.** Il n'y a pas d'étape de fusion : chaque équipe collecte de son côté, et c'est la consolidation qui met tout en commun. Elle ne modifie pas les collectes et se relance autant de fois que nécessaire, à mesure que les lots arrivent.

1. Chaque équipe collecte avec `-e cmdb_lot=true`, ce qui produit une archive unique par passage, `store/_lots/<app>__<pf>__<run_id>.tar.gz` (collectes et manifeste), par exemple `APP1__prod__20261105T090000Z-1a2b.tar.gz`. Si le passage couvre plusieurs applications ou plates-formes, leurs noms sont joints par `+` (`APP1+APP2__prod__…`), et au-delà de trois remplacés par `multi`. Le même lot reste aussi disponible sous son nom d'origine `<run_id>.tar.gz` (lien dur, sans place en plus), pour les procédures déjà écrites. Sur un partage qui refuse les liens durs (dossier Windows ou VirtualBox monté dans une VM, SMB/CIFS), c'est une copie, signalée par un message, et la consolidation ne lit qu'une fois deux lots identiques ; `-e cmdb_lot_keep_run_id_name=false` évite cette copie :

   ```bash
   ansible-playbook -i inventory/equipe1.yml collect.yml -e cmdb_app=APP1 -e cmdb_platform=prod -e cmdb_lot=true
   ```

2. Elle dépose cette archive dans un répertoire commun, par exemple `/depot/lots/`, sans la renommer : l'application, la plate-forme et l'identifiant du passage figurent dans le nom. La consolidation ne se sert pas du nom : un lot renommé reste lisible, et un même fichier passé sous deux noms n'est lu qu'une fois.

3. Avant la mise en commun, chaque équipe peut contrôler sa partie dans un répertoire de sortie séparé, sans effet sur les autres :

   ```bash
   python3 tools/cmdb_build.py --lot '/depot/lots/*.tar.gz' --app APP1 --out build-app1
   ```

4. Quand les lots attendus sont déposés, une seule personne produit la consolidation commune :

   ```bash
   ansible-playbook consolidate.yml -e '{"cmdb_lots": ["/depot/lots/*.tar.gz"]}'
   ```

**Refaire des lots après coup.** `tools/cmdb_store2lots.py store lots` transforme un magasin en lots, un par passage, nommés comme ceux du playbook ; il accepte aussi des collectes sans manifeste ni rangement `<app>/<pf>/<hôte>/`. Si les `.json.gz` ont disparu mais qu'une consolidation a été faite, `--from-sqlite build/cmdb.sqlite` refait les lots depuis la dernière collecte de chaque serveur gardée dans la base (sans l'historique). Le magasin et la base ne sont jamais modifiés.

**Corriger un lot mal étiqueté.** `tools/cmdb_retag.py` réécrit un lot reçu avec de mauvaises étiquettes, par exemple des lots de plusieurs plates-formes tous étiquetés `APPDEMO`/`prod` :

```bash
python3 tools/cmdb_retag.py lots/APPDEMO__prod__<run_id>.tar.gz                        # contenu du lot
python3 tools/cmdb_retag.py lots/APPDEMO__prod__<run_id>.tar.gz --platform preprod -n  # simulation
python3 tools/cmdb_retag.py lots/APPDEMO__prod__<run_id>.tar.gz --platform preprod
python3 tools/cmdb_retag.py LOT --platform recette --host 'rec-*'   # une partie des serveurs seulement
python3 tools/cmdb_retag.py LOT --app APPAUTRE --tag site=Paris --untag squad
```

Il corrige les étiquettes des collectes (`meta.tags`, l'étiquetage d'origine reste dans `meta.retag`), leurs chemins `<app>/<pf>/<hôte>/` dans le lot et les statuts d'hôtes du manifeste, y compris ceux des hôtes injoignables. Le lot corrigé prend le nom que la collecte lui aurait donné ; l'original est renommé en `.orig` (`-o` : écrire ailleurs sans toucher l'original). Ne laisser aucune copie de l'ancien lot en `.tar.gz` dans le répertoire des lots, notamment `<run_id>.tar.gz`, sinon la consolidation lit les deux et compte les serveurs deux fois. Pour plusieurs plates-formes dans un même lot : un appel par plate-forme avec `--host`, en reprenant à chaque fois le lot produit par l'appel précédent.

Un lot dont le passage figure déjà dans le magasin lu (`_runs/<run_id>/`) est ignoré, avec le message « Lot ignoré ». C'est le cas des lots de `store/_lots/`, déjà présents dans `store/` : inutile de les repasser à `cmdb_lots` sur le contrôleur qui a collecté.

La consolidation ne garde en mémoire que l'en-tête de chaque collecte et relit les collectes une à une. Les écarts se calculent application par application. La mémoire nécessaire dépend donc de la plus grosse collecte et de la plus grosse application, plus le rapport HTML qui contient tout le parc (`cmdb_report_exclude` l'allège).

Dans le rapport, les listes Application, Plate-forme et Étiquette acceptent plusieurs valeurs (cases à cocher) : plusieurs applications ou plates-formes s'additionnent ; pour les étiquettes, deux valeurs d'un même nom s'additionnent (`site=Paris`, `site=Lyon`) et des noms différents se cumulent (`site=Paris` et `squad=S3`). Les tableaux occupent toute la largeur de l'écran et passent à la ligne plutôt que de défiler.

Un rapport partiel ne voit que son périmètre : un lien vers une base collectée par une autre équipe y reste « hors inventaire », et ne se résout que dans la consolidation commune.

À convenir entre équipes avant de commencer :

- **Noms des serveurs.** L'identité d'un serveur est son nom dans l'inventaire Ansible : `srv01` et `srv01.exemple.test` donnent deux fiches.
- **Applications, plates-formes et étiquettes.** Les valeurs sont comparées telles quelles : `PROD` et `prod` sont deux plates-formes. De même pour les clés de `cmdb_tags`.
- **Serveur collecté deux fois.** Pour une même application et plate-forme, la collecte la plus récente l'emporte, d'après l'heure de lancement de la collecte, et la précédente sert au suivi des évolutions. Pour deux applications différentes, le serveur a deux fiches.
- **Version de l'outil.** Toutes les équipes sur le même commit de préférence, et la consolidation sur le plus récent.
- **Accès au dépôt.** Les lots ne contiennent ni clé privée ni mot de passe, mais ils décrivent précisément l'infrastructure : le répertoire commun doit être protégé en conséquence.

`collect.yml` et `collect_legacy.yml` n'enchaînent plus la consolidation, sauf demande explicite (`-e cmdb_build=true`).

## AIX

`collect_legacy.yml` reconnaît AIX (`uname -s`) et y emploie le collecteur shell, exécuté par `/bin/sh` (ksh), **sans root**. Aucun module Ansible ni Python n'est requis sur la cible. Ce qui est relevé :

| Domaine | Commandes (sans privilège) |
|---|---|
| Système | `oslevel -s` (niveau technologique et service pack), `uname -a/-L/-p`, `lparstat -i`, `prtconf`, `lsattr -El sys0`, `instfix -i` |
| Matériel | `lsdev -C`, `lscfg -vp` (emplacements, références, firmwares, WWPN), `lsattr -El` de chaque disque, carte et interface, `lspv`, `lsps -a` |
| Stockage | `df -k`, `mount` : points de montage, types (jfs2, nfs…), tailles |
| Logiciels | `lslpp -Lcq` (tous les filesets installp), `lslpp -f` (index fichier → fileset), RPM de l'AIX Toolbox, `emgr -lv3` (correctifs provisoires : souvent réservé à root, alors vide) ; produits IBM : WebSphere, IHS et greffons (`*.product`), Db2 (`db2ls`), MQ (`dspmqver`) |
| Processus, réseau | `ps -e -o`, `ifconfig -a`, `netstat -in/-rn/-an` (EtherChannel et VLAN via les attributs des cartes `ent`), `lssrc -a` (services SRC) |
| Fichiers | Même parcours que sur Linux (JDK IBM, jars, applications…) ; les binaires XCOFF sont reconnus |

Le contrôleur convertit ces sorties au format commun : système `aix` avec version (`7.3`) et niveau (`7300-02-01-2346`), matériel (modèle, numéro de série, firmware, partition), interfaces avec leur MAC, disques, HBA Fibre Channel, filesets en table `packages` (gestionnaire `lslpp`), etc. Sans root, les ports en écoute sont relevés sans le processus propriétaire.

**FLRTVC.** Pour chaque hôte AIX, la consolidation écrit `build/flrtvc/<app>__<pf>__<hôte>.lslpp.txt` (sortie de `lslpp -Lcq`) et, si la collecte a pu lire les correctifs provisoires, `….emgr.txt` (sortie de `emgr -lv3`). Ce sont les deux fichiers d'entrée de l'outil IBM FLRT Vulnerability Checker en ligne, qui en tire la liste des filesets vulnérables et des bulletins de sécurité correspondants. Sans `emgr.txt`, les correctifs provisoires installés ne sont pas pris en compte et le rapport FLRTVC peut signaler à tort des vulnérabilités déjà corrigées par un ifix.

**Validation.** La branche AIX a été mise au point dans un environnement simulé (commandes AIX reproduites d'après leurs formats de sortie usuels, exécution sous ksh93 et sous un compte non privilégié). Elle doit être validée sur un vrai serveur AIX avant généralisation, en particulier les formats de `lscfg -vp`, `netstat -an` et `lslpp -f` selon les niveaux 7.1 à 7.3.

## Windows

`collect.yml` reconnaît un hôte Windows **avant** toute tentative de faits Ansible : groupe `windows`, connexion `winrm` ou `psrp`, ou `ansible_shell_type: powershell` (OpenSSH pour Windows). `-e cmdb_force_windows=true` l'impose. L'hôte passe alors par `tasks/windows.yml`, qui n'utilise que `raw`, `script` et `fetch` : aucun module ni collection Windows n'est nécessaire.

1. un répertoire temporaire est créé sur la cible ;
2. `cmdb_collector.ps1` y est exécuté en lecture seule, en priorité basse ;
3. le résultat est rapatrié puis décodé par `tools/cmdb_unpack.py`, comme pour la collecte sans module, dans `store/<app>/<pf>/<hôte>/<run_id>.json.gz` ;
4. le répertoire temporaire est supprimé, même en cas d'échec.

Exemple d'inventaire : groupe `windows` de `inventory/hosts.yml`. Les paramètres `cmdb_scan_filesystem`, `cmdb_scan_max_seconds` et `cmdb_hash_archives` valent aussi pour Windows ; `cmdb_win_scan_paths`, `cmdb_win_exclude_paths` et `cmdb_win_archive_max_seconds` lui sont propres. Un compte administrateur local donne un relevé plus complet (configuration IIS, propriétaires des processus des autres comptes) ; un compte simple suffit pour le reste.

Le relevé comprend les programmes installés (registre Uninstall, hors composants système), les KB (`Win32_QuickFixEngineering`) et, sauf `-NoUpdateSearch` (`cmdb_update_cache: false`), les mises à jour que l'agent Windows Update connaît depuis sa dernière recherche : la recherche est faite hors ligne (`Online = false`), sans contacter Windows Update ni WSUS, sans rien télécharger ni installer.

Sans Ansible, le même script se lance à la main (voir son en-tête) et produit le même fichier, à décoder avec `tools/cmdb_unpack.py`.

**Validation.** Le script a été exécuté à la main sur Windows 11. La voie Ansible (WinRM) est testée ici pour l'aiguillage, la ligne de commande et la trace d'un échec, pas encore contre un vrai serveur Windows.

## Systèmes anciens et très anciens

`collect_legacy.yml` ne fait exécuter aucun module Ansible sur la cible : le collecteur est transféré et lancé par le module `script`, qui n'a besoin que de SSH et d'un shell, et son résultat revient par stdout (gzip + base64). Le playbook choisit le collecteur hôte par hôte :

| Systèmes typiques | Python présent | Collecteur utilisé |
|---|---|---|
| RHEL 8 (`platform-python` 3.6), RHEL/CentOS 7, Debian 7 à 9, SLES 12 | 3.6 ou 2.7 | `cmdb_collector.py`, collecte complète |
| RHEL/CentOS 6, Debian 6, SLES 11 | 2.6 | `cmdb_collector.py`, collecte complète (repli optparse) |
| RHEL/CentOS 4 et 5, SLES 9 et 10, Debian ≤ 5, installations sans Python | 2.3 à 2.5, ou aucun | `cmdb_collector.sh` |

Debian 7 fournit Python 2.7.3 : elle relève donc du collecteur Python. `-e cmdb_force_shell=true` (ou la variable posée sur un hôte ou un groupe) impose le collecteur shell.

**Le collecteur shell** (`cmdb_collector.sh`) fonctionne avec bash 3, dash ou busybox et les seuls outils des systèmes des années 2000 (`find`, `sed`, `awk`, `grep`, `dd`, `tar`, `gzip`). Il ne fait aucune interprétation : il entasse les sorties de commandes et des copies tronquées des fichiers utiles (`METADATA`, `package.json`, `installed.json`, `version.php`, fichiers `release` des JDK, en-têtes des bibliothèques JS…). Le contrôleur (`cmdb_shell_parse.py`) rejoue ensuite dessus **les mêmes règles** que le collecteur Python. Le résultat a donc le même format et passe dans la même consolidation. Différences avec le collecteur Python :

- **Archives Java** : inspection complète, archives imbriquées et classes sentinelles comprises, si un Python 2 quelconque est présent (de 2.3 à 2.7 ; c'est toujours le cas sur RHEL/CentOS ≤ 7, dont `yum` est écrit en Python). Sinon, `unzip` lit le premier niveau seulement (les jars imbriqués sont listés et identifiés par leur nom de fichier). À défaut d'`unzip`, seuls le chemin, la taille et le SHA-1 sont relevés.
- **Sondes de version** : une quarantaine, sans les outils récents (Go, conteneurs, Kubernetes). Seuls les binaires ELF appartenant à root dans une arborescence non modifiable par d'autres sont exécutés ; les autres sont listés mais ignorés (pas d'exécution sous l'identité du propriétaire).
- **Non collectés** : binaires Go, conteneurs.
- **Délais** : chaque commande a un délai maximal sans dépendre de `timeout` (absent des vieux coreutils). Au-delà, toute l'arborescence de processus de la commande est tuée. `df` est limité aux systèmes de fichiers locaux. Un appel système bloqué sur un montage réseau figé ne peut en revanche être interrompu par personne : la tâche Ansible porte donc un `timeout` global (`cmdb_task_timeout`, 3 600 s par défaut).

**Connexion SSH.** Les clients OpenSSH récents refusent par défaut les algorithmes des vieux serveurs (OpenSSH 3.9 sur CentOS 4, 4.3 sur CentOS 5, 5.3 sur CentOS 6, 6.0 sur Debian 7) : échange de clés en SHA-1, clés RSA signées en SHA-1, chiffrements CBC. `inventory/hosts.yml` donne les options à ajouter par groupe (`ansible_ssh_common_args`). Deux points à vérifier sur le contrôleur :

- **Politique cryptographique.** Sur un contrôleur RHEL 9 ou équivalent, la politique cryptographique système peut refuser les signatures SHA-1 quelles que soient les options SSH. Prévoyez alors un contrôleur ou un bastion dédié à ces hôtes, plutôt que d'abaisser la politique du poste habituel.
- **Clé SSH du compte de collecte.** Elle doit être de type RSA : les clés ed25519 ne sont reconnues qu'à partir d'OpenSSH 6.5.

**Croisement CVE pour ces systèmes.** Les bases de vulnérabilités des scanners ne couvrent généralement plus les distributions en fin de vie depuis longtemps. Vérifiez la couverture de votre outil : à défaut, ces paquets ne peuvent être évalués qu'au regard des versions amont (CPE), avec le risque de faux positifs lié aux rétroportages. En pratique, l'inventaire sert surtout ici à prioriser : ce qui est exposé (`v_listening_detail`), ce qui tourne réellement, ce qui contient des composants critiques (`v_java_risky`).

## Collecte sans élévation de privilèges

Les playbooks n'utilisent ni sudo ni `become` : tout s'exécute sous le compte de connexion. Les collecteurs détectent seuls qu'ils ne sont pas root et s'adaptent. La table `hosts` indique pour chaque collecte le compte utilisé (`privileged`, `collect_user`) et ce qu'il a pu voir (`processes_visible`, `processes_exe_readable`, `fs_unreadable_dirs`).

| Information | Sans root | Remarque |
|---|---|---|
| Paquets rpm/dpkg/apk, index fichier → paquet | complète | Bases de paquets lisibles par tous |
| Noyau, OS, CPU (vulnérabilités matérielles comprises), mémoire, montages et occupation des systèmes de fichiers | complète | |
| Binaires et bibliothèques système, JDK, jars, paquets Python/npm/composer… | **répertoires lisibles uniquement** | Un répertoire applicatif en `750` d'un autre compte est invisible |
| Processus : ligne de commande, utilisateur, PID parent | complète | Sauf si `/proc` est monté avec `hidepid` (indiqué dans `meta.visibility`) |
| Processus : exécutable, bibliothèques chargées, fichiers ouverts, environnement | **processus du compte de collecte uniquement** | Restriction du noyau sur les processus des autres comptes |
| Ports en écoute | port et compte propriétaire | Sans le nom du processus |
| Numéro de série, `dmidecode`, `sshd -T`, règles de pare-feu, sudoers, crontabs des utilisateurs | non | Réservé à root |

**Installations hors des chemins standard** (une JVM dans `/XXXX/bin/java`, un Apache compilé maison, un Tomcat déposé à la main). Elles sont retrouvées par plusieurs voies indépendantes :

1. **Le parcours du disque**, qui ne se limite pas aux chemins connus. Tout fichier `release` de JDK, toute archive Java (`catalina.jar` donne la version de Tomcat), tout binaire portant un nom connu (`java`, `httpd`, `nginx`, `php`…), où qu'il soit, est relevé.
2. **Les processus en cours**, pour ce qui tourne mais échappe au parcours : montage NFS, répertoire exclu, budget de temps dépassé, binaire renommé. La ligne de commande, lisible pour tous les processus, donne :
   - le binaire lancé ; un lanceur `…/bin/monappli` mène à la JVM via son fichier `release` ou son `rt.jar` ;
   - les jars du classpath (y compris `lib/*`) ;
   - les répertoires `-Dcatalina.home`, `-Dcatalina.base`, `-Djboss.home.dir` et `-Djava.home`.

   Ces fichiers sont ensuite inspectés comme ceux du parcours, s'ils sont lisibles.
3. **Les empreintes statiques.** La version est lue dans le binaire sans l'exécuter : chaînes `Apache/2.4.x`, `nginx/1.x`, `X-Powered-By: PHP/x` (y compris un `mod_php` sans binaire `php`), OpenSSL compilé statiquement. C'est ce qui permet de dater un binaire qu'on refuse d'exécuter.
4. **En root ou pour les processus du compte de collecte seulement** : bibliothèque JVM chargée (lanceurs renommés sans répertoire `bin`), archives réellement ouvertes, binaire supprimé du disque mais encore en mémoire (lu via `/proc/PID/exe`), processus des conteneurs.

Ce qui reste hors de portée sans root : un binaire ou un répertoire applicatif illisible pour le compte de collecte, et un binaire supprimé du disque appartenant à un autre compte. Pour couvrir les répertoires applicatifs sans donner de droits d'administration, la piste habituelle est un droit de **lecture seule** pour le compte de collecte (groupe applicatif ou ACL `setfacl -R -m u:<compte>:rX`). C'est une décision à prendre avec les responsables des applications et la sécurité.

## Ce qui est collecté

Certaines informations ci-dessous exigent root et manquent donc en collecte non privilégiée (voir la section précédente).

| Domaine | Contenu | Utilité pour les CVE |
|---|---|---|
| Système | os-release, noyau, glibc, SELinux, machine-id, uptime, reboot requis, `needs-restarting -r` | Noyau en cours vs installé, redémarrage en attente |
| Systèmes de fichiers | Chaque point de montage : périphérique, type, options, taille totale, utilisée et libre (Go et %), occupation des inodes | Saturation, montages réseau |
| Matériel | Constructeur, modèle, BIOS, carte mère, châssis (DMI), série et barrettes mémoire (`dmidecode`, root), topologie CPU (sockets, cœurs, threads, `lscpu`), mémoire, périphériques PCI (`lspci`, avec pilote), disques (modèle, série, WWN, transport, rotatif/SSD), HBA Fibre Channel (WWPN/WWNN), montages, virtualisation | **`/sys/devices/system/cpu/vulnerabilities/*`** (Spectre, MDS…), firmwares et pilotes |
| Paquets | rpm (avec SOURCERPM, éditeur, signature), dpkg (avec paquet source), apk, pacman, snap, flatpak ; dépôts ; modules DNF ; alternatives | Base des correspondances avec les avis de sécurité de la distribution |
| Propriété des fichiers | Index fichier → paquet (rpm/dpkg/apk) | Distinguer ce qui est **géré par la distribution** de ce qui ne l'est pas |
| Sondes de version | Près de 80 sondes : java (`-XshowSettings`), python (+OpenSSL lié), php (`-v`, `-m`, `-i` filtré), php-fpm, node (`process.versions`), ruby, perl, go, dotnet, postgres, mysqld/mariadbd, mongod, redis, nginx (`-V`), httpd, haproxy, openssl, openssh, sudo, curl, docker, containerd, runc, kubelet, ImageMagick, Ghostscript, ffmpeg, exiftool, xz, polkit… | Toutes les installations trouvées, pas seulement celle du PATH |
| Java | Toutes les archives `.jar/.war/.ear` du disque, **y compris imbriquées** (WEB-INF/lib, BOOT-INF/lib, EAR) : MANIFEST, `pom.properties`, SHA-1 ; classes sentinelles (JndiLookup log4j même **ombragé**, JMSAppender, InvokerTransformer…) ; JDK/JRE via le fichier `release` ; Tomcat via `ServerInfo.properties` | log4shell & co., dépendances embarquées invisibles du gestionnaire de paquets |
| Python | Tous les `*.dist-info` / `*.egg-info` (site-packages système, venvs, conda) | Paquets pip hors distribution |
| Node | `node_modules/*/package.json` (parcours optimisé), `package-lock.json` sans `node_modules`, `package.json` applicatifs | Dépendances npm |
| PHP | `vendor/composer/installed.json`, `composer.lock` ; WordPress, Drupal, Joomla, GLPI, Moodle, MediaWiki, Nextcloud, phpMyAdmin, SPIP, Dolibarr, Roundcube, LimeSurvey, Matomo, CodeIgniter, Zend Framework 1, Smarty, PHPMailer | Applications et frameworks déposés à la main |
| Autres écosystèmes | Gems Ruby, `*.deps.json` .NET, binaires Go (section `.go.buildinfo` : version de Go et modules), bibliothèques JS en vrac (jQuery, Bootstrap, AngularJS, Moment, TinyMCE…), `.so` hors répertoires système (OpenSSL/curl/zlib embarqués) | Composants vendorisés |
| Données | Répertoires de données PostgreSQL (`PG_VERSION`) et MySQL/MariaDB, inventaire Oracle (`oratab`, `inventory.xml`, `comps.xml`) | Version réelle du cluster |
| Oracle | Pour chaque `ORACLE_HOME` (oratab, inventaire central, `olr.loc`, processus) : produit, version, édition, correctifs (`comps.xml`, `inventory/oneoffs`, `.patch_storage`), OPatch, listeners, `tnsnames.ora`, SID configurés | Niveau de correctif réel (voir « Oracle ») |
| Références de bases | Moteur, hôte, port et base trouvés dans les configurations applicatives. Jamais d'identifiant | Liens applicatifs (voir « Liens vers les bases ») |
| Modules | Directives de chargement d'Apache, IHS, nginx, PHP, PostgreSQL, Redis, MySQL ; `httpd -M`, `php -m`, `nginx -V` | Ce qui est réellement activé |
| Points d'entrée | Virtualhosts, connecteurs, contextes et proxys d'Apache, IHS, nginx, Tomcat, JBoss, HAProxy ; `.war` déployés | Ce que le serveur présente, et vers quoi il relaie |
| Clés et certificats | Tout fichier `.key`, `.pem`, `.crt`, `.p12`, `.jks`, `.keystore`, `.kdb`, `.sth`, `cwallet.sso`, `id_rsa`… : droits, propriétaire, protection ; DN, CN, SAN, dates, algorithmes des certificats | Voir « Clés et certificats » |
| Réglages PHP | `php -i` et `php-fpm -i` complets, sans l'environnement ni les secrets | Équivalent d'un `phpinfo()`, sans rien déposer sur le serveur |
| Processus | Ligne de commande (secrets masqués), exécutable et paquet propriétaire, utilisateur, unité systemd, conteneur, variables d'environnement utiles (liste blanche), bibliothèques chargées, **fichiers supprimés encore mappés**, archives Java ouvertes | Ce qui tourne réellement ; processus à redémarrer après correctif |
| Réseau | Interfaces avec MAC, MAC d'usine (même membre d'un agrégat), type (physique, bond, bridge, VLAN…), rattachements, débit, MTU, pilote, version et firmware (`ethtool -i`), carte PCI ; adresses **avec leur interface** et leurs alias ; routes, DNS, ports en écoute, connexions établies agrégées | Exposition, cartographie des flux, firmwares de cartes |
| Services | Unités systemd (ExecStart, utilisateur, état), timers, SysV, cron, `at` | |
| Sécurité | `sshd -T`, sudoers, iptables/nftables/firewalld, auditd, FIPS, politique crypto, lockdown | |
| Noyau | Modules chargés, `sysctl -a`, taint, livepatch (kpatch, Canonical) | Correctifs noyau appliqués à chaud |
| Conteneurs | docker/podman (info, conteneurs, images avec digests), crictl ; contenu des conteneurs en marche (voir « Conteneurs ») | |
| Répertoires logiciels | Deux niveaux de `/opt`, `/usr/local`, `/srv`, `/app*`, `/u01`, `/var/www`… | Repérer à l'œil les installations manuelles |

## Conteneurs

Pour chaque hôte docker ou podman, la collecte lit le **contenu des conteneurs en marche**, dès que le compte de collecte peut parler au moteur (`cmdb_container_content: false` pour s'en passer) :

- les conteneurs sont regroupés par image ; **une seule lecture par image**, par `docker export` (ou `podman export`) du premier conteneur, lue au fil de l'eau, sans rien écrire sur le disque (sauf une copie temporaire de la base rpm, lue par le `rpm` de l'hôte puis supprimée) ;
- rien n'est exécuté dans les conteneurs (pas de `docker exec`) ; ni leurs variables d'environnement ni leurs fichiers de configuration ne sont relevés ;
- sont relevés : système de l'image (`os-release`), paquets dpkg, apk et rpm, archives Java, paquets Python, npm et composer, JDK (`release`) ; les montages de chaque conteneur ;
- durée totale bornée (`cmdb_container_max_seconds`), 50 images au plus par moteur, archives Java de plus de 128 Mo ignorées.

Résultats : tables `container_images` (image, conteneurs, système, nombre de paquets et de composants, remarques) et `container_packages` (paquets de chaque image, séparés de ceux de l'hôte). Les autres composants vont dans `software`, l'emplacement préfixé par `moteur:conteneur:` (ex. `docker:web-1 (+1):/app/lib/log4j-core-2.14.1.jar`) : la recherche du rapport les trouve (`docker:`), et ils sont croisés avec les CVE comme ceux de l'hôte. Les paquets d'une image sont croisés avec les avis de **sa** distribution (onglet « Conteneurs » de la page Vulnérabilités). Dans le rapport, la fiche du serveur (onglet « Ports et services ») liste les images lues.

**Droits.** Être dans le groupe `docker` **équivaut à être root sur l'hôte** (`docker run -v /:/host …`) : le collecteur ne fait que lire, mais le compte en a le pouvoir. C'est une décision de sécurité à prendre hôte par hôte. Avec podman sans root, le compte ne voit que ses propres conteneurs. Sans accès au moteur, la collecte continue et la table `container_images` porte « moteur non lisible par le compte de collecte ».

**Limites.** Les volumes ne font pas partie d'un `export` : ceux montés depuis un répertoire de l'hôte sont vus par le parcours habituel, les volumes nommés (`/var/lib/docker/volumes`) sont réservés à root. Une image sans `rpm` sur l'hôte (hôte Debian avec des images UBI, par exemple) a ses paquets rpm non lus, ce qui est signalé. Les conteneurs arrêtés et Kubernetes ne sont pas couverts. Mis au point avec un moteur simulé (sorties de `ps`, `inspect` et `export` reproduites) : à valider sur un vrai hôte docker.

## Clusters Kubernetes et OpenShift

Les clusters ne se collectent pas par SSH mais par leur API, avec un collecteur à part : le dépôt
**cmdb-k8s-collector** (`cmdb_k8s_collector.py`, Python 3 sans dépendance). Il lit, en lecture seule et
sans jamais toucher aux Secrets, le cluster (version, nœuds, opérateurs, stockage, certificats d'entrée)
et chaque namespace (charges, pods et images, Routes, Ingress, Services exposés, volumes, quotas, droits),
depuis le contrôleur (kubeconfig, Teleport, jeton), depuis le cluster (CronJob) ou depuis un dump `kubectl`.

Ses documents (format `cmdb-cluster/1`, décrit dans ce dépôt-là) vont dans le **même magasin et les mêmes
lots** que les serveurs : `cmdb_build.py --store` ou `--lot` les reconnaît et remplit les tables `k8s_*`
(`k8s_clusters`, `k8s_nodes`, `k8s_operators`, `k8s_namespaces`, `k8s_workloads`, `k8s_images`,
`k8s_exposures`, `k8s_storage`, `k8s_access`, `k8s_findings`). Les serveurs ne sont pas touchés.

- **Un document par namespace**, étiqueté avec l'application et la plate-forme du namespace (étiquette
  `cmdb/app` / `cmdb/platform`, ou règle de rattachement du collecteur). Les filtres `--app`, `--platform`,
  le périmètre du rapport et `cmdb_retag.py` s'appliquent donc aux namespaces comme aux serveurs. Le
  cluster lui-même et ses namespaces système sont rangés sous l'application `CLUSTERS`.
- **Nœuds rapprochés des serveurs** inventoriés par leur machine-id, sinon leur adresse IP : un nœud
  collecté aussi par SSH est relié à sa fiche serveur.
- **Fins de support** d'OpenShift (maintenance, puis EUS des versions paires) et de Kubernetes amont dans
  `cmdb_eol.csv`, dates relevées de mémoire, à vérifier.
- **Constats** (`k8s_findings`) : cluster hors support ou à moins de 6 mois, mise à jour en échec, opérateur
  dégradé, nœud non prêt, certificat de l'API ou d'une Route à moins de 30 jours, conteneur privilégié ou
  accédant à l'hôte, image sans version fixe, répliques manquantes, namespace non rattaché ; pour
  information, namespaces sans NetworkPolicy et ressources non lisibles par le compte de collecte. Les
  namespaces de la plateforme ne sont pas jugés sur les privilèges, qui y sont attendus.

Dans le rapport, page **Clusters et namespaces** (rubrique Inventaire) : onglets À traiter, Clusters, Nœuds,
Opérateurs, Namespaces, Charges, Images, Exposition, Stockage, Droits ; l'accueil signale les constats. Un
cluster non lu au dernier passage figure dans l'onglet À traiter, pas parmi les serveurs non collectés.

Pas encore : contenu des images (paquets, CVE ; les digests sont relevés pour y brancher un scanner), flux
des namespaces dans la carte des flux, dossiers d'application, évolutions d'une collecte à l'autre.

## Sécurité et impact sur les serveurs

- **Lecture seule** : rien n'est modifié sur la cible hormis un répertoire temporaire supprimé en fin d'exécution. Le collecteur shell utilise `TMPDIR` s'il est défini. Sont en plus lus : les fichiers de configuration applicatifs (limités aux références de bases) et les fichiers de clés (seules les métadonnées sont retenues). Priorité basse (`nice 19`, `ionice` idle), budget de temps sur le parcours disque, pas de descente dans les systèmes de fichiers réseau ni dans les données de bases (PostgreSQL, MySQL), les dépôts Git ou les caches `.m2/.gradle/.npm`.
- **Exécution de binaires** : seuls les ELF (et une courte liste de scripts appartenant à un paquet) dont le nom correspond à une sonde connue sont exécutés, avec un environnement propre, et **seulement si le binaire et tous ses répertoires parents sont sous le contrôle de root** (ou du compte de collecte lui-même) et non modifiables par d'autres. Un binaire déposé par un autre compte n'est jamais exécuté, puisqu'il ferait tourner son code sous l'identité du compte de collecte ; sa version est alors lue par empreinte statique. Un lien symbolique homonyme vers un autre programme n'est pas suivi. (Si le collecteur est un jour lancé en root hors de ces playbooks, un binaire non fiable est exécuté sous l'identité de son propriétaire, jamais en root.)
- **Secrets** : les mots de passe, jetons et identifiants dans les URL sont masqués (`***`) dans les lignes de commande, `ExecStart`, crontabs, fichiers de dépôts et `profile.d`. Les variables d'environnement des processus sont filtrées par liste blanche (`JAVA_HOME`, `CATALINA_HOME`, `PATH`…). Le masquage est heuristique : **les fichiers produits restent sensibles** (comptes, sudoers, règles de pare-feu, cartographie réseau) et doivent être protégés et classifiés en conséquence.

## Oracle

Aucune connexion aux bases et aucune exécution d'`opatch` : il appartient au compte `oracle`, il échapperait donc à la règle d'exécution ci-dessus, et il écrit dans `cfgtoollogs`. Seuls des fichiers sont lus.

Le collecteur tourne sous un compte non privilégié : ce qu'il voit dépend des droits sur chaque serveur. La colonne `visibility` de `oracle_homes` l'indique :

| Valeur | Sens |
|---|---|
| `complet` | `comps.xml` lisible : liste complète des correctifs. Ajouter le compte de collecte au groupe `oinstall` donne en général ce niveau |
| `partiel` | Seuls les noms de répertoires des correctifs sont visibles : numéros connus, descriptions absentes |
| `aucun` | `ORACLE_HOME` illisible ; la version est déduite du chemin. Le rapport affiche « non visible » plutôt qu'un niveau faux |

- **Niveau de correctif** (`patch_level`) : la Release Update, le PSU ou le Bundle Patch le plus récent, avec sa date tirée du numéro de version. `behind_fleet` signale un home plus ancien qu'un autre de la même branche sur le parc. Oracle n'étant pas couvert par les scanners de SBOM, cette comparaison remplace le croisement CVE ; `famille:oracle-database <19.23` fonctionne dans la recherche du rapport.
- **Limite importante** : un binaire corrigé ne prouve pas que `datapatch` a été passé sur la base. Seule une requête SQL pourrait le vérifier, et l'outil n'en fait aucune.
- **Instances** (`db_instances`) : `oratab` confronté aux processus `*_pmon_*`, soit démarrée, arrêtée, ou démarrée hors `oratab`. Rôle standby déduit de `mrp0`/`pr00`, RAC de `lms0`, Grid de `ocssd`. Avec `hidepid`, l'état est « inconnu ». PostgreSQL, MySQL, MongoDB et Redis y figurent aussi.
- **Licences** (`oracle_licence`) : édition, cœurs, partitionnement, estimation avec les facteurs de cœur x86 (0,5) et POWER (1,0). **Purement indicatif** : les options utilisées ne sont pas visibles sans SQL, et une VM ne dit rien du cluster qu'Oracle peut exiger de licencier. L'édition est lue dans l'inventaire ; la vérifier.

## Liens vers les bases

La table `db_links` répond à « quels serveurs utilisent cette base ? » et « de quelles bases dépend cette application ? ». Elle couvre Oracle, PostgreSQL, MySQL/MariaDB, SQL Server, DB2, MongoDB, Redis, pgbouncer et pgpool, en combinant :

| Source | Apporte | Limite |
|---|---|---|
| Connexions établies, côté client et côté serveur | Ce qui se passe réellement, y compris les clients hors inventaire | Photo de l'instant de la collecte |
| Titres des processus PostgreSQL (`postgres: compte base 10.0.0.5(4500) idle`) | Base, compte et client, sans se connecter ; réplication via `walsender` | Invisible avec `hidepid` |
| Configurations applicatives | Les liens inactifs au moment du passage | Une configuration peut être obsolète |
| Alias TNS et `tnsnames.ora` | Résolution d'un `jdbc:oracle:thin:@ALIAS` | Le fichier doit être sur le serveur client |
| Lignes de commande | `-Dspring.datasource.url=jdbc:...` | |

`status` vaut `actif` si le lien a été observé, `configuré` s'il n'existe que dans un fichier. Un client ou un serveur hors de l'inventaire est conservé avec son adresse. Les noms sont résolus depuis la cible (`getent`, 40 noms et 30 secondes au plus, collecteur Python) ou par `/etc/hosts` ; le collecteur shell ne résout pas, et un alias DNS inconnu reste alors « hors inventaire ». Un même IP privé sur deux plates-formes est rattaché de préférence à la plate-forme du client.

Formats reconnus : JDBC (PostgreSQL, MySQL, MariaDB, Oracle sous toutes ses formes, SQL Server, DB2), URI (`postgres://`, SQLAlchemy, `mongodb://`, `redis://`), PDO, libpq, ADO.NET, `.env` et variables `DB_*`/`PG*`, WordPress, Rails, Django, ODBC, `pg_service.conf`, `my.cnf`, pgbouncer, `tnsnames.ora`, descripteurs Oracle en ligne.

**Secrets** : seuls moteur, hôte, port et base sortent du serveur. Le collecteur Python n'en retient rien d'autre ; le collecteur shell, qui n'interprète pas, expurge ces fichiers sur le serveur avant de les transmettre. Les tests vérifient qu'un mot de passe placé dans chaque format n'apparaît ni dans l'archive ni dans le JSON. Fichiers lus : 256 Ko au plus, 20 000 fichiers au plus ; les répertoires d'exemples, de tests et de dépendances sont ignorés.

## Services système

Page « Services système » du rapport, table `services` de la base : chaque service avec son état, son activation au démarrage et le composant (avec sa version) qu'il exécute, par exemple `postgresql@15-main` → `postgres 15.1`. Onglets : par service sur tout le parc, détail, **en échec**, **activés mais arrêtés** (services ponctuels exclus). Les services en échec remontent aussi dans les alertes de l'accueil. Tout se lit sans privilège :

- **systemd** : unités, état, PID principal, `ExecStart`, type. Le composant est trouvé par les processus du service (unité systemd de chaque processus, lue dans son cgroup), leur ligne de commande et l'exécutable déclaré par `ExecStart`. Un service en marche marque aussi son composant « en cours », même quand l'exécutable du processus est illisible pour un compte non root.
- **SysV** (sans systemd) : activation d'après `chkconfig --list` ou les liens `S`/`K` des répertoires `rcN.d` ; état d'après les fichiers PID de `/run` et `/var/run` (processus vivant : en marche, absent : « fichier PID périmé »), à défaut un processus du nom du script. Sinon l'état reste « inconnu » : `service X status` n'est jamais lancé, ce serait exécuter un script du serveur.
- **AIX** : sous-systèmes du SRC (`lssrc -a`), avec leur PID.
- **Windows** : services Win32 (état, mode de démarrage, exécutable, compte).

Ne sont exportées dans le rapport que les unités en marche, en échec, activées au démarrage ou d'état inconnu ; la base les garde toutes.

## Services réseau

- **Points d'entrée** (`endpoints`) : virtualhosts, ports, TLS, certificat, racine, alias et cibles de proxy. `listening` indique si le port est réellement en écoute. Les directives `Include` ne sont pas suivies : les fichiers sont trouvés par leur emplacement habituel (`sites-enabled`, `conf.d`, `vhosts.d`).
- **Langages exposés** (`runtime_services`) : pour chaque port en écoute, le langage qui répond (Java, Python, Node, PHP, Ruby, Perl, .NET), sa version, l'application (classe principale, jar, script) et les options de JVM.
- **Modules** (`service_modules`) : `source` précise la configuration ou la commande. Les directives entourées de `<IfModule>` sont comptées comme actives.
- **Réglages PHP** (`runtime_settings`) : tout `php -i` et `php-fpm -i`. `php-fpm -i` reflète la configuration du service, là où `php -i` reflète celle de la ligne de commande. Une configuration propre à un virtualhost (`php_admin_value`, `.user.ini`) n'y figure pas : aucune page `phpinfo()` n'est déposée ni appelée.
- **Réglages de configuration** (`config_settings`) : une ligne par serveur, produit, source, portée et directive. Pour PHP, `php -i` et `php-fpm -i` donnent la valeur effective (source `php -i`, portée `cli` ou `fpm`) ; un jeu de php.ini qu'aucun binaire collecté ne lit (celui du module Apache, `/etc/php/8.2/apache2`) donne sa valeur explicite, la dernière lue l'emporte (php.ini puis `conf.d` par ordre alphabétique), sinon le défaut de PHP pour les directives courantes (source `défaut PHP`) ; `php_value` et `php_admin_value` des pools PHP-FPM (source `pool PHP-FPM`) et d'Apache (source `Apache (php_value)`) sont relevés avec leur pool, hôte virtuel ou répertoire. Les booléens sont ramenés à `On` / `Off`. Apache, IHS et nginx : une liste fermée de directives (ServerTokens, ServerSignature, TraceEnable, Options, SSLProtocol, SSLCipherSuite, en-têtes de sécurité, limites et délais, `server_tokens`, `ssl_protocols`, `autoindex`…) des fichiers actifs (`conf-enabled`, `sites-enabled`, `mods-enabled`, `conf.d`, jamais `*-available`), avec leur portée. PostgreSQL et MySQL (sections serveur) : toutes les directives actives ; Redis : une liste fermée. Une directive dont le nom ressemble à un secret (`pass`, `secret`, `token`, `_key`…) est relevée sans sa valeur (`***`) par le collecteur Python, et n'est pas copiée du tout par le collecteur shell. Les `.htaccess`, `.user.ini` et `ini_set()` du code ne sont pas lus.

## Clés et certificats

Tout fichier repéré figure dans `crypto_files`, même illisible, hors magasins de confiance du système (`/etc/ssl/certs`, `ca-trust`, `certifi`).

| Format | Sans mot de passe, on obtient |
|---|---|
| PEM, DER | Certificats complets ; présence d'une clé, type, chiffrée ou non |
| JKS, JCEKS | Alias et certificats (en clair dans ces formats) ; collecteur shell : uniquement si `keytool` est présent |
| PKCS#12 | **Mot de passe vide uniquement** via `openssl`, aucun autre n'est essayé. Un succès est une anomalie signalée. Sinon : « protégé par un mot de passe » |
| Clés OpenSSH, PuTTY | Type, chiffrée ou non |
| GSKit `.kdb`, `.sth`, portefeuille Oracle `.sso` | Mentionnés. `.sth` et `.sso` signalés : ils donnent accès sans mot de passe |

`cert_usage` relie chaque service (virtualhost Apache ou nginx, connecteur Tomcat, frontal HAProxy) à son certificat : état (`expiré`, `à renouveler` sous 30 jours, `valide`, `illisible`, `non inventorié`) et `name_match`, qui signale un certificat ne couvrant pas le nom du virtualhost. `v_certs_shared` liste les certificats présents sur plusieurs serveurs : leur clé y est donc aussi, et son renouvellement les concerne tous. Le rapprochement se fait par empreinte du certificat, jamais de la clé.

Dans le rapport, les onglets Certificats, Services concernés et Partagés se filtrent par état (expirés, non expirés, à moins de 30, 90 ou 365 jours) et par période d'expiration (du… au…). Les autorités de certification sont masquées par défaut ; une case les réaffiche. Les filtres restent dans l'adresse de la page, qui peut donc être partagée.

Le contenu d'une clé n'est jamais conservé ni transmis. Le collecteur shell n'en lit que l'en-tête et ne copie que les blocs `CERTIFICATE`. Alertes : `v_private_keys_exposed` (lisible par tous, ou PKCS#12 sans mot de passe), `v_certs_expiring` (moins de 90 jours). Une clé en clair lisible par son seul propriétaire n'est pas une alerte : c'est le cas normal d'un serveur web.

## Carte des flux

`app_flows` relie les serveurs entre eux, à partir des liens vers les bases (`base`, `réplication`), des proxys déclarés dans Apache, nginx et HAProxy (`proxy`), des montages NFS et CIFS (`stockage`), des disques SAN vus par plusieurs serveurs (`disque partagé`, d'après leur WWN) et des connexions observées (`réseau`, à l'exclusion des ports d'infrastructure : SSH, DNS, NTP, supervision…). Le rapport dessine la carte ; un clic sur un serveur montre ce qui est touché s'il s'arrête et ce dont il dépend. `build/graphes/<app>__<pf>.dot` donne le même graphe pour Graphviz (`dot -Tsvg`).

Un flux rare (traitement mensuel, sauvegarde) peut être absent d'une photo de l'instant : l'absence de flux ne prouve pas l'absence de dépendance. La réplication et les disques partagés n'entrent pas dans l'analyse d'impact : ils ne disent pas qui dépend de qui. Un serveur NFS hors inventaire reste visible. Un WWN vu par plus de 16 serveurs est ignoré, et un hyperviseur qui réutilise un même identifiant peut créer de faux partages. Au-delà de 150 serveurs, le rapport demande de choisir une application.

## Écarts

`drift` compare, sans nouvelle collecte, les versions de composants, le système, les niveaux de correctifs Oracle, les modules, les réglages PHP et les contrôles de durcissement :

- **entre plates-formes** d'une même application : une ligne par élément, une colonne par plate-forme (table `drift_matrix`) ;
- **entre serveurs jumeaux** d'une même plate-forme : ceux qui ont les mêmes ports d'écoute et les mêmes moteurs. Au-delà de deux, un serveur est comparé à la majorité du groupe.

Entre plates-formes, les colonnes suivent l'ordre de promotion et chaque ligne reçoit un constat, une action et une gravité :

| Constat | Gravité | Sens |
|---|---|---|
| `prod en avance sur rec` | critique | une version en aval n'est jamais passée par la plate-forme en amont : non testée |
| `à promouvoir en prod` | à traiter | une version plus récente est validée en amont ; l'action donne la version cible |
| `hétérogène en prod` | à traiter | les serveurs d'une même plate-forme n'ont pas la même valeur (mise à jour inachevée) |
| `non conforme en prod` | à traiter | contrôle de durcissement non conforme sur cette plate-forme seulement |
| `absent de prod`, `différent` | à examiner | élément présent ailleurs, ou valeurs non comparables (modules, réglages) |

L'ordre par défaut reconnaît les noms courants et leurs variantes (`prod2`, `rec-a`, `PROD_DR`) : dev, int, rec/recette/qualif/test/uat, preprod/staging, prod/production. Pour d'autres noms : `-e '{"cmdb_platform_order": ["dev", "vabf", "vsr", "prod"]}'` (ou `--platform-order dev,vabf,vsr,prod`). Une plate-forme hors de cet ordre (formation, PRA…) est affichée sans constat d'avance ou de retard.

Les lignes sont rangées par importance : socle, produits et bibliothèques sensibles (log4j, Spring…), puis configuration (modules, réglages PHP, durcissement). Les autres bibliothèques sont repliées dans le rapport et seulement comptées dans les dossiers. Une simple différence de révision de distribution (même version amont) n'est pas un écart. La liste deux à deux reste disponible : onglet « Détail par paire », table `drift` (`scope = 'plates-formes'`).

Les jumeaux sont déduits, pas déclarés : deux serveurs de rôles différents mais de même profil peuvent être rapprochés. `tools/cmdb_drift_ignore.txt` retire les écarts assumés.

## Durcissement

Contrôle des collectes selon le guide **ANSSI-BP-028 v2.0** (*Recommandations de configuration d'un système GNU/Linux*), sans rien exécuter de plus sur les serveurs.

**Ce n'est pas un audit de conformité.** Seules 18 recommandations sur 80 sont contrôlées, dont 9 entièrement : paramètres noyau (R8, R9, R11, R12, R14), partitionnement (R28), sudo (R39, R40, R42, R43), SELinux et AppArmor (R45, R46), mises à jour, services hérités, journalisation (R33, R61, R62, R71, R73, R74). Le mot de passe de démarrage, la politique de mots de passe, les droits des fichiers sensibles, les options de compilation du noyau et bien d'autres ne le sont pas, faute de données. L'onglet « Couverture du guide » du rapport le détaille pour les 80, comme `tools/cmdb_anssi_recos.csv`.

- **Score** : conformes / (conformes + non conformes), pour chaque niveau du guide (minimal, intermédiaire, renforcé, élevé), chaque niveau incluant les précédents. Le niveau à viser dépend du système : le guide ne demande pas à tous d'atteindre « élevé ».
- **Non vérifiable** : donnée absente, en général faute de droits (`sudoers` et `sshd -T` exigent souvent root ; le collecteur shell ne relève pas `hidepid`). Un tel contrôle est exclu du score et compté à part : une collecte non privilégiée peut donc afficher un score flatteur sur peu de contrôles. Regarder aussi cette colonne.
- **Faux positifs assumés** : `ip_forward=1` est normal sur un hôte de conteneurs ; une règle sudo `(ALL)` est fréquente pour les administrateurs ; `/proc` en `hidepid` rend les processus invisibles à la collecte elle-même. Écart à justifier, ou ligne à retirer de `tools/cmdb_anssi_rules.csv`.
- **AIX** : hors périmètre, ce guide ne concerne que Linux.
- **Provenance** : recommandations, niveaux et correspondance avec les contrôles relevés dans le projet ComplianceAsCode (`controls/anssi.yml`, 5 novembre 2026). Les valeurs attendues n'ont pas été comparées ligne à ligne au PDF de l'ANSSI, à faire avant tout usage officiel. Les réglages détaillés d'OpenSSH relèvent d'un autre guide ANSSI et ne sont pas contrôlés, hormis la connexion directe en root (R33).

## Dossier d'application

`build/dossiers/<app>__<pf>.html` : un fichier autonome et sans script par application et plate-forme, regroupant points d'attention, serveurs, schéma d'architecture, bases, points d'entrée, certificats et clés, composants, fins de support, durcissement et écarts. Il s'imprime ou s'enregistre en PDF depuis le navigateur. Le rapport y renvoie quand une application et une plate-forme sont choisies, à condition que le répertoire `dossiers/` soit resté à côté de lui.

À la différence du rapport, il **ne contient que son périmètre** : un serveur d'une autre application n'y figure que par son lien avec celui-ci. Il peut donc être remis à un tiers sans donner le reste du parc, après relecture : il reste sensible (chemins de clés, adresses, faiblesses). `--dossier-mention "Diffusion restreinte"` porte la mention de votre choix en tête de document ; `--no-dossiers` désactive leur production.

## Évolutions

Le magasin garde chaque collecte : `cmdb_build.py` compare les deux dernières de chaque serveur et alimente `changes` (paquets, composants, ports, comptes, correctifs Oracle, instances, modules, points d'entrée, clés). Ce qui apparaît avec une nouvelle version du collecteur n'est pas compté comme une évolution. `--no-history` désactive la comparaison.

## Paquets et mises à jour

La fiche serveur a un onglet **Paquets et mises à jour** : les paquets installés (rpm, dpkg, apk, lslpp…) ou, sous Windows, les programmes installés et les KB, avec pour chacun la mise à jour connue. Les programmes Windows sont aussi dans `packages` (`manager = windows`) et `software` (`ecosystem = windows`), donc dans la recherche des logiciels ; les KB dans `hotfixes`, la version de Windows (build, révision UBR, version de fonctionnalités, dates de Windows Update) dans `windows_os`.

Sans privilège, le cache des dépôts d'un serveur n'est pas rafraîchi : il peut avoir des semaines. La table `updates` croise donc quatre sources (`kind`), chacune avec ses limites :

| Source | Ce qu'elle dit | Limite |
|---|---|---|
| `cache local` | mises à jour connues du gestionnaire de paquets (`apt-get -s dist-upgrade`, `dnf` / `yum -C check-update`, `updateinfo list --security` pour les avis de sécurité, `zypper --no-refresh`), lu sans rafraîchir le cache | aussi récent que le cache, dont la date est relevée (`update_sources.cache_date`) |
| `Windows Update` | mises à jour connues de l'agent depuis sa dernière recherche (titre, KB, sévérité MSRC ; les signatures antivirus sont écartées) | aussi récent que cette recherche (`last_search`) |
| `écart au parc` | une version plus récente du même paquet est installée ailleurs sur le parc, sur le même système (identifiant et version majeure, même architecture, même éditeur en rpm) ; sous Windows, une révision (UBR) plus haute pour le même build | ne voit rien si tout le parc est en retard ; un dépôt tiers ou une version figée sur certains serveurs peut créer un écart voulu |
| `base CVE` | la version qui corrige les CVE corrigeables relevées par `--trivy-db` | demande la base trivy.db à jour sur le contrôleur ; sans avis pour Windows et AIX |

`update_status` donne un état par serveur (`à jour`, `mises à jour disponibles`, `à traiter`, `inconnu`) et ses alertes, reprises par `v_update_alerts` :
- **aucune mise à jour depuis plus de N jours**. La date est celle de la dernière installation ou mise à jour de paquet : `INSTALLTIME` le plus récent en rpm, fichiers `/var/lib/dpkg/info/*.list` en dpkg, dernier KB ou dernière installation Windows Update ;
- **correctifs de sécurité non appliqués**, selon le serveur (avis de sécurité, origine `-security`, mise à jour Windows de sécurité ou critique) ou selon la base CVE ;
- **cache des mises à jour plus vieux que N jours**, et **lecture en erreur** (cache absent, gestionnaire en échec) ;
- **système hors support, ou à moins de 6 mois** de sa fin de support.

N vaut 60 par défaut : `--update-alert-days` (`cmdb_update_alert_days` pour `consolidate.yml`). La page **Mises à jour** du rapport présente ces états par serveur et par paquet, le détail des mises à jour et, pour Windows, le build et la révision de chaque serveur face à la plus haute du parc.

## Fins de support

`tools/cmdb_eol.csv` donne les dates par produit et par cycle : `eol_status` les applique aux systèmes et composants, `v_eol_expired` liste les dépassements. Ce fichier est un relevé de <https://endoflife.date> du 5 novembre 2026, à tenir à jour et à confirmer auprès des éditeurs. Pour un composant issu d'un paquet de distribution (`managed = 1`), la date amont est indicative : le support suit celui du système, et le rapport n'en fait pas une alerte. Windows Server et Windows 10 et 11 y figurent. Pour eux, `eol` est la fin du support étendu (fin des correctifs de sécurité) et `extended` la fin des ESU payants. Windows 11 suit la version de fonctionnalités (24H2…) : `eol` vaut pour les éditions Famille et Professionnel, `extended` pour Entreprise et Éducation. Le système de chaque serveur, avec sa fin de support, apparaît dans sa fiche (Synthèse), dans l'onglet Systèmes de la page Fins de support et dans les alertes, dès qu'il est hors support ou à moins de 6 mois.

## Résultats de la consolidation (`build/`)

| Fichier | Contenu |
|---|---|
| `cmdb_rapport.html` | **Rapport consolidé interrogeable** : un fichier unique, hors ligne (voir ci-dessous) |
| `cmdb.sqlite` | Base complète, y compris les documents bruts (`raw_documents`, interrogeables avec `json_extract`) |
| `runtimes_matrix.csv` | Une ligne par (application, plate-forme, hôte), une colonne par composant (noyau, glibc, openssl, java, php, python, postgresql, nginx, tomcat, log4j-core, wordpress…). **`*` = installation hors paquet de la distribution** |
| `csv/*.csv` | Chaque table et vue (séparateur `;`) |
| `dossiers/<app>__<pf>.html` | Dossier d'application, autonome et limité à son périmètre |
| `graphes/<app>__<pf>.dot` | Carte des flux pour Graphviz |
| `flrtvc/<app>__<pf>__<hôte>.lslpp.txt` | AIX : entrée de l'outil IBM FLRTVC (voir « AIX ») |
| `sbom/<app>__<pf>__<hôte>.cdx.json` | SBOM CycloneDX 1.5 (propriétés `cmdb:app` et `cmdb:platform`) : paquets OS (purl avec qualificatif `distro`) + composants non gérés par la distribution (purl maven/pypi/npm/composer/gem/golang/nuget, CPE pour les runtimes) |

Toutes les tables commencent par les colonnes `app`, `platform`, `host`. Tables principales : `hosts` (dont `run_id`, `tags`, `ip_addresses` au format `eth0=10.1.2.3/24 bond0.100=10.9.0.4/24`, `mac_addresses`, CPU, BIOS, châssis), `interfaces`, `addresses` (adresse, interface, alias, MAC), **`filesystems`** (point de montage, périphérique, type, `size_gb`, `used_gb`, `free_gb`, `used_pct`, `free_pct`, `inodes_used_pct`, `network`), `disks`, `pci_devices`, `fc_hosts`, `memory_modules`, `packages`, **`software`** (vue unifiée de tout ce qui a une version : `category`, `ecosystem`, `family`, `name`, `version`, `location`, `owner_pkg`, `managed`, `purl`, `cpe`, `running`, `distribution`, `distribution_evidence`, `java_licence`), **`cpus`** (une ligne par serveur : `vendor`, `model_name`, `family`, `model`, `stepping`, `microcode`, `isa_level` (x86-64-v2 à v4), `notable` (extensions utiles : avx2, avx512, aes, sha_ni, sgx, tsx…), `flags` complets, `bugs`, `flags_source`), `updates`, `update_sources`, `update_status`, `hotfixes`, `windows_os` (voir « Paquets et mises à jour »), `java_markers`, `processes`, `listening`, `connections`, **`services`** (une ligne par service systemd, script SysV, sous-système SRC d'AIX ou service Windows : `kind`, `active`, `sub`, `unit_file_state`, `service_type`, `main_pid`, `user`, et `software` / `software_location`, le composant exécuté), `containers`, `cpu_vulnerabilities`, `kernel_modules`, `accounts`, `probe_outputs` (sorties brutes des sondes), `runs` (statut de chaque hôte à chaque passage). `software.running` dit si un composant tourne au moment de la collecte : `1` quand un processus du serveur l'exécute (même exécutable, répertoire de l'exécutable, chemin cité dans sa ligne de commande, ou paquet propriétaire de l'exécutable), `0` quand aucun ne l'exécute alors que tous les exécutables étaient lisibles, vide sinon (collecte non privilégiée, bibliothèques, webapps). Le rapport l'affiche par « en cours » ou « non lancé » à côté de l'emplacement : sur un serveur où PostgreSQL 9.6, 12 et 15 sont installés, seul le 15 est « en cours ». `software.distribution` donne l'éditeur des composants Java (Oracle JDK, Oracle OpenJDK, OpenJDK Red Hat, OpenJDK Debian, Eclipse Temurin, Azul Zulu, Amazon Corretto, IBM Semeru / J9, BellSoft Liberica, Microsoft OpenJDK, SapMachine, GraalVM…), d'après le fichier `release` du JDK, puis les propriétés de la JVM, le paquet propriétaire et le chemin ; « Inconnue » si rien ne permet de le dire (un Java 8 sans fichier `release` ni binaire interrogeable, par exemple). `distribution_evidence` garde la preuve retenue (« release : IMPLEMENTOR=…, BUILD_TYPE=… », « JVM : java.vm.name=… », « paquet jdk-17 (éditeur Oracle Corporation) »). « Oracle JDK » exige une preuve du JDK commercial : JVM « Java(TM) » ou « HotSpot(TM) », `BUILD_TYPE="commercial"` dans le fichier `release`, ou paquet `jdk-NN` / `jdk1.8` publié par Oracle. L'éditeur `Oracle Corporation` seul ne suffit pas, car des builds OpenJDK le portent aussi (jdk.java.net, Oracle Linux, anciens OpenJDK de distribution) : il donne « Oracle (JDK ou OpenJDK ?) », à vérifier sur le serveur, et un paquet OpenJDK de la distribution l'emporte. `java_licence` donne la licence probable d'un JDK Oracle d'après sa version exacte : 8 « gratuit (BCL) » jusqu'à 8u202 puis « payant en production (OTN) » à partir de 8u211 ; 11 à 16 payants en production ; 17, 21, 25 « gratuit (NFTC) » jusqu'à la mise à jour .12 puis payants à partir de .13 (17.0.13 en octobre 2024, 21.0.13 en octobre 2026) ; versions non LTS gratuites ; 6 et 7 au-delà de la dernière mise à jour publique (6u45, 7u80) : « support Oracle ». Un JDK situé dans un `ORACLE_HOME` collecté est « embarqué : <produit> (<home>) », couvert par la licence du produit tant qu'il ne sert qu'à lui ; sous un chemin de produit Oracle (`oracle_common`, `wlserver`, `Middleware`, `product/<version>/…`), « embarqué dans un produit Oracle ? (chemin) ». Indicatif, à faire valider par le gestionnaire des licences. Vues : `v_applications` (synthèse par application et plate-forme), `v_filesystems_full` (occupation ou inodes ≥ 90 %), `v_unmanaged_software`, `v_runtimes`, `v_java_risky`, `v_restart_needed`, `v_listening_detail`.

### Exemples de requêtes

Les pourcentages des systèmes de fichiers suivent la convention de `df` : `used_pct` = utilisé / (utilisé + disponible), la réserve de root étant exclue de l'espace libre. `free_gb` est l'espace réellement disponible pour les applications ; `size_gb` peut donc dépasser la somme de `used_gb` et `free_gb`.

```sql
-- Où trouve-t-on log4j-core, y compris imbriqué dans des WAR/fat JAR ? (filtrer ensuite sur la version)
SELECT host, version, location FROM software
WHERE family = 'log4j-core' ORDER BY version, host;

-- JndiLookup présent, même ombragé (renommé) dans une autre archive
SELECT * FROM v_java_risky;

-- Toutes les JVM, gérées ou non par la distribution
SELECT host, version, managed, location, json_extract(extra, '$.vendor') AS vendor
FROM software WHERE family = 'java' AND category = 'runtime';

-- Versions de PHP sur le parc (paquets + binaires réellement présents)
SELECT version, COUNT(DISTINCT host) AS nb_hotes FROM software
WHERE family IN ('php', 'php-fpm') GROUP BY version ORDER BY nb_hotes DESC;

-- Écart entre binaires PostgreSQL et version des données
SELECT host, family, version, location FROM software
WHERE family IN ('postgresql', 'postgresql-datadir') ORDER BY host;

-- Services exposés dont l'exécutable n'appartient à aucun paquet
SELECT host, port, process, exe FROM v_listening_detail
WHERE exe_managed = 0 AND address NOT IN ('127.0.0.1', '::1');

-- Processus utilisant encore une bibliothèque supprimée (correctif appliqué, pas redémarré)
SELECT * FROM v_restart_needed;

-- Java par application et plate-forme
SELECT app, platform, version, COUNT(DISTINCT host) AS nb_hotes FROM software
WHERE family = 'java' AND category = 'runtime' GROUP BY app, platform, version;

-- Systèmes de fichiers à plus de 85 % : taille, utilisé, libre
SELECT app, platform, host, mountpoint, size_gb, used_gb, free_gb, used_pct, free_pct
FROM filesystems WHERE used_pct >= 85 ORDER BY used_pct DESC;

-- Hôtes non collectés au dernier passage de leur application
SELECT * FROM runs r WHERE status != 'ok' AND started_at = (SELECT MAX(started_at) FROM runs x
  WHERE x.app = r.app AND x.platform = r.platform AND x.host = r.host);

-- Quelles applications utilisent cette base ?
SELECT client_host, client_addr, database, db_user, status, sources FROM db_links
WHERE server_host = 'pg01.exemple.test' ORDER BY status, client_host;

-- De quelles bases dépend une application ?
SELECT DISTINCT client_host, engine, COALESCE(server_host, server_addr) AS serveur, port, database, status
FROM db_links WHERE client_app = 'APPDEMO' AND client_platform = 'prod';

-- Niveau de correctif Oracle du parc
SELECT product, patch_level, COUNT(*) AS homes FROM oracle_homes GROUP BY product, patch_level ORDER BY patch_level;

-- ORACLE_HOME dont on ne connaît pas le niveau (droits insuffisants)
SELECT * FROM v_oracle_patch_unknown;

-- Tous les virtualhosts en TLS
SELECT host, product, server_name, port, cert FROM endpoints WHERE kind = 'vhost' AND tls = 1;

-- Certificats par expiration
SELECT host, cn, not_after, days_left, path FROM crypto_certs WHERE is_ca = 0 ORDER BY days_left;

-- Ce qui a changé sur un serveur
SELECT to_at, kind, change, item, before, after FROM changes WHERE host = 'web01.exemple.test';

-- Services dont le certificat expire sous 30 jours
SELECT host, server_name, port, cn, not_after, days_left FROM cert_usage WHERE days_left <= 30 ORDER BY days_left;

-- Certificats présents sur plusieurs serveurs
SELECT cn, hosts, host_list, not_after FROM v_certs_shared;

-- Serveurs dépendant d'un partage NFS
SELECT src_host, dst_host, dst_addr, detail FROM app_flows WHERE kind = 'stockage';

-- Qui appelle ce serveur ?
SELECT COALESCE(src_host, src_addr) AS source, port, kind, detail, status FROM app_flows WHERE dst_host = 'app01.exemple.test';

-- Écarts entre plates-formes d'une application, les plus graves d'abord (valeurs par plate-forme en JSON)
SELECT kind, item, finding, action, cells FROM drift_matrix
WHERE app = 'APPDEMO' AND importance <= 2 ORDER BY severity DESC, kind, item;

-- Serveurs les moins durcis au niveau intermédiaire
SELECT app, platform, host, score, ok, ko, unknown FROM hardening_scores WHERE level = 'intermédiaire' ORDER BY score;

-- Contrôles les plus souvent en échec sur le parc
SELECT ref, title, non_conformes, non_verifiables FROM v_hardening_by_rule LIMIT 20;

-- Une information brute non modélisée : recherche dans le document JSON d'origine
SELECT host, json_extract(document, '$.security.crypto_policy') FROM raw_documents;
```

## Rapport HTML

`build/cmdb_rapport.html` est régénéré à chaque consolidation. C'est un fichier unique, sans aucune ressource externe : il s'ouvre par un double clic, y compris sur un poste sans accès Internet, et se transmet comme une pièce jointe. Les données y sont embarquées compressées. Il faut un navigateur récent (Firefox 113 et plus, Chrome ou Edge 80 et plus, Safari 16.4 et plus).

`python3 tools/cmdb_report.py build/cmdb.sqlite rapport.html` refait le rapport seul. Il accepte une base produite par une version précédente : ce qui y manque (colonnes, tables apparues depuis) est lu comme vide, et un message le liste. La base n'est pas modifiée ; relancer la consolidation remplit ces informations.

- **Périmètre** : deux listes dans le bandeau de gauche restreignent tout le rapport à une application et/ou une plate-forme. Le périmètre est conservé dans l'adresse de la page, qu'on peut donc mettre en favori ou transmettre.
- **Accueil** : la recherche, les chiffres du parc, la synthèse par application et plate-forme (serveurs, composants hors paquet, ports exposés, alertes, serveurs non collectés), ce qui est à traiter, la répartition des systèmes et des versions.
- **Logiciels** : recherche dans tout l'inventaire (paquets, runtimes, jars, pip, npm, composer, applications web…), avec filtres par nature et par gestion (paquet de distribution ou non), vue « une ligne par installation » ou « regrouper par version » (une ligne par composant, distribution Java et version), export CSV de la vue affichée.
- **Export CSV** : chaque tableau du rapport a son bouton « Exporter en CSV » : les colonnes affichées, toutes les lignes retenues par les filtres (y compris celles qui ne sont pas encore affichées), dans l'ordre du tri choisi, le serveur précédé de son application et de sa plate-forme. Les nombres restent des nombres (virgule décimale, séparateur `;`, pour Excel en français). Logiciels, Serveurs et Versions gardent leur bouton dans la barre d'outils, avec toutes les colonnes de la base pour les lignes filtrées.
- **Versions** : la matrice serveur × composant ; les installations hors paquet apparaissent en étiquettes ambre ; un clic sur une version liste les serveurs concernés.
- **Serveurs** et **fiche serveur** : synthèse (application, plate-forme, passage, matériel, BIOS, série, visibilité de la collecte), réseau (interfaces, IP, MAC, MAC d'usine, pilotes et firmwares), stockage (systèmes de fichiers avec jauge d'occupation, disques) et matériel, composants, ports et services, alertes.
- **Bases de données** : instances, liens applicatifs, `ORACLE_HOME`, correctifs, licences. **Services réseau** : points d'entrée, langages exposés, modules, réglages PHP. **Services système** : services systemd, SysV, SRC et Windows avec le composant qu'ils exécutent. **Carte des flux** et analyse d'impact, **Durcissement**, **Écarts**, **Clés et certificats**, **Fins de support**, **Évolutions**. La fiche serveur reprend ces vues pour le serveur affiché.
- **Socle logiciel** : une famille par onglet (Java, PHP, Python, Node.js, PostgreSQL, MySQL, MariaDB, Apache httpd, Nginx, Tomcat, OpenSSL…, et les systèmes), par version majeure (serveurs, installations, hors paquet, applications et plates-formes, versions exactes) ; pour Java, aussi par distribution, avec les preuves relevées, et la licence probable des JDK Oracle (filtre `licence:` dans Logiciels : `licence:payant`, `licence:embarqué`). Oracle JDK et Oracle GraalVM peuvent relever d'une licence payante selon la version et la date du correctif. L'onglet **Réglages** liste, par produit (PHP, PHP-FPM, Apache httpd, Nginx, PostgreSQL, MySQL / MariaDB, Redis), chaque directive relevée avec le nombre de serveurs et la répartition des valeurs ; un clic sur une directive (`session.upload_progress.enabled`, `ServerTokens`…) donne la répartition par valeur, avec les sources, les applications et les plates-formes, puis la valeur serveur par serveur, avec la portée et le fichier. « (non relevé) » compte les serveurs du produit où la directive n'apparaît pas. L'onglet **Modules** compte les serveurs qui chargent chaque module ou extension.
- **Exposition**, **Matériel** (interfaces, systèmes de fichiers triés par occupation, disques, PCI, Fibre Channel, mémoire, processeurs de tout le parc) et **Alertes**. L'onglet Processeurs regroupe les serveurs par modèle (famille, modèle, stepping, microcode, niveau x86-64, extensions notables, failles CPU non corrigées) et se filtre par extension : `avx512f`, `avx512` pour toute la famille, `!avx2` pour son absence, ou par modèle. Sur une VM, ce sont les extensions que l'hyperviseur expose ; Windows n'en donne qu'une liste partielle (sse3 à avx512f), AIX le type et le mode du processeur POWER.

Syntaxe de recherche : les mots se combinent (ET) ; `<2.17.1`, `<=`, `>`, `>=`, `=` comparent la version, collés ou non (`java >17`, `java > 17`, `java>17`), à la précision donnée : `>17` retient 18 et au-delà (pas 17.0.9), `=17` toute 17.x, `<=2.17` jusqu'à 2.17.x ; l'epoch (`1:`) est ignorée ; `serveur:`, `app:`, `pf:`, `famille:`, `cat:`, `chemin:`, `paquet:`, `purl:`, `distrib:` (distribution Java : `distrib:temurin`, `distrib:oracle-jdk`) restreignent un champ. Exemples : `log4j-core <2.17.1`, `famille:java <11`, `php <8 serveur:web`, `chemin:/opt =5.4.2`. Une adresse IP ou MAC tapée dans la recherche retrouve le serveur. Quand le résultat touche plusieurs applications ou plates-formes, un tableau les récapitule (serveurs, occurrences, versions trouvées) et la vue « Regrouper par version » indique, pour chaque version, les applications et plates-formes où elle est installée.

Ordres de grandeur mesurés : 300 000 composants donnent un fichier de quelques mégaoctets, qui s'ouvre en moins d'une seconde, avec des recherches en un dixième de seconde. Pour alléger un très grand parc : `cmdb_build.py --report-exclude-categories go-module,npm-package` (les données restent complètes dans la base et les CSV) ; `--no-report` désactive le rapport.

Le rapport contient tout l'inventaire (comptes, ports, chemins, numéros de série) : il se protège et se classifie comme la base elle-même.

## Croiser avec les CVE

### Avec la base de Trivy, sans autre outil

La consolidation croise elle-même l'inventaire avec une copie locale de la base de vulnérabilités de Trivy (`trivy.db`, lue en Python, sans Go ni Trivy sur le contrôleur). Rien ne sort du contrôleur.

```bash
# Une fois par jour, sur une machine qui a accès au registre, puis copier le répertoire sur le contrôleur
trivy image --download-db-only --cache-dir /srv/trivy        # donne /srv/trivy/db/trivy.db (≈ 1,7 Go) et metadata.json

ansible-playbook consolidate.yml -e cmdb_trivy_db=/srv/trivy/db/trivy.db
python3 tools/cmdb_build.py --store store --trivy-db /srv/trivy/db/trivy.db --out build
```

Sans Trivy, la base se télécharge aussi avec `oras pull ghcr.io/aquasecurity/trivy-db:2` (archive `db.tar.gz`).

Chaque source est comparée à la base qui lui correspond :

| Source | Base | Comparaison |
|---|---|---|
| Paquets de la distribution (RHEL, CentOS, Rocky, Alma, Oracle Linux, Debian, Ubuntu, SUSE, Amazon, Alpine) | avis de l'éditeur | rpm ou dpkg, **correctifs rétroportés compris** ; RHEL 8/9 : modules (`postgresql:10`…) déduits de la version ; noyau : **seul celui qui tourne** (`uname -r`) |
| Bibliothèques (Maven, pip, npm, composer, RubyGems, Go, NuGet), y compris sous Windows | GitHub Security Advisory | plages de versions amont |
| Produits hors distribution : PostgreSQL, Tomcat, nginx, httpd, PHP, Redis, MariaDB, Node, Kafka, Elasticsearch… installés à la main, ou par un dépôt tiers (PGDG, nginx.org) | Bitnami | version amont |

Résultats :

- `vulnerabilities` : une ligne par hôte, composant et CVE (gravité de l'éditeur, CVSS, version qui corrige, statut `corrigeable` ou sans correctif) ;
- `vuln_by_app` et `vuln_components` : une ligne par composant et version installée, par application et plate-forme ou pour tout le parc : nombre de serveurs, de CVE critiques et hautes, **version qui corrige tout**, CVE principales ;
- rapport HTML, page **Vulnérabilités** (onglet « À corriger » : critiques ou hautes avec correctif) ;
- résumé dans la sortie de la consolidation.

Les CVE sans correctif ne sont gardées que si elles sont hautes ou critiques (`--cve-unfixed all|high|none`, `cmdb_cve_unfixed`).

```sql
-- Quelle version du noyau, de PostgreSQL… pose problème, et où
SELECT component, installed, hosts, critical, high, fix_to, apps FROM vuln_components
WHERE critical + high > 0 ORDER BY critical DESC, high DESC;
-- Une CVE donnée dans tout le parc
SELECT app, platform, host, component, installed, fixed_version FROM vulnerabilities WHERE vuln_id = 'CVE-2024-6387';
```

**Limites.**
- **Windows et AIX** : la base n'a aucun avis pour eux. Les bibliothèques et produits trouvés sur ces systèmes sont évalués, mais ni le système ni les KB.
- **Version déduite** : les produits sont comparés sur leur version amont. Un binaire recompilé avec un correctif rétroporté peut donc être signalé à tort.
- **Modules RHEL** : leur flux est déduit de la version, la collecte ne relevant pas l'étiquette de modularité.
- **Base datée** : sa date figure dans le rapport ; elle se met à jour chaque jour.

### Avec un outil externe (SBOM)

Règle essentielle, déjà appliquée ci-dessus : **ne jamais comparer la version d'un paquet de distribution aux plages de versions amont d'une CVE.** Red Hat, Debian, Ubuntu ou SUSE rétroportent les correctifs : un `openssl-1.1.1k-12.el8_9` est corrigé de CVE postérieures à la 1.1.1k. La colonne `managed` sépare les deux mondes :

1. **Composants gérés par la distribution** (`managed = 1`) : à confronter aux avis de l'éditeur (OVAL/CSAF Red Hat, Debian Security Tracker, USN), à partir des purl `pkg:rpm/…?distro=rhel-8.9` / `pkg:deb/…?distro=ubuntu-24.04` des SBOM. Sur RHEL, `-e cmdb_pending_updates=true` remonte en plus `dnf updateinfo list --with-cve`.
2. **Composants hors distribution** (`managed = 0` : JDK dans `/opt`, jars, pip, npm, composer, binaires Go, applications PHP) : à confronter aux bases amont via leur purl (OSV, GitHub Advisory) ou, à défaut, leur CPE (NVD). Les CPE sont **indicatifs** : la table `CPE_MAP` de `cmdb_build.py` est à ajuster.

Commandes (outils à installer sur un poste d'analyse, non testées dans cet environnement) :

```bash
grype sbom:build/sbom/APPDEMO__prod__web01.cdx.json
trivy sbom build/sbom/APPDEMO__prod__web01.cdx.json

# Dependency-Track : un projet par serveur, mis à jour à chaque collecte
curl -X POST "https://dtrack.exemple/api/v1/bom" -H "X-Api-Key: $DT_API_KEY" \
     -F "autoCreate=true" -F "projectName=APPDEMO-prod-web01" -F "projectVersion=courant" \
     -F "bom=@build/sbom/APPDEMO__prod__web01.cdx.json"
```

Pour AIX, les paquets installp n'ont pas d'équivalent dans les bases des scanners de SBOM : utilisez FLRTVC (fichiers `build/flrtvc/`, voir « AIX »).

Les images de conteneurs (table `containers`) sont à scanner séparément (`trivy image`, `grype <image>`), comme les composants des conteneurs rootless, invisibles depuis root.

### Identifier les archives Java sans `pom.properties`

Une archive sans `pom.properties`, fréquente pour les bibliothèques anciennes, reste `maven-unidentified` : sans purl, elle n'entre pas dans les SBOM et n'est donc pas analysée. `--java-db` la reconnaît par son SHA-1 relevé à la collecte, dans une copie locale de la base de Trivy. Aucune empreinte ne sort du contrôleur et il n'y a rien à recollecter.

```bash
# Une fois, sur une machine qui a accès au registre, puis copier le fichier sur le contrôleur
trivy image --download-java-db-only --cache-dir /srv/trivy     # donne /srv/trivy/java-db/trivy-java.db

ansible-playbook consolidate.yml -e cmdb_java_db=/srv/trivy/java-db/trivy-java.db
python3 tools/cmdb_build.py --store store --java-db /srv/trivy/java-db/trivy-java.db --out build
```

La consolidation affiche le nombre d'archives sans `pom.properties`, avec empreinte, et identifiées. Les archives reconnues sont celles publiées sur Maven Central, avec un fichier identique : un jar propre à un éditeur ou recompilé reste non identifié. Elles portent la preuve `sha1 trivy-java-db` :

```sql
SELECT name, version, COUNT(*) FROM software WHERE evidence LIKE 'sha1 trivy-java-db%' GROUP BY 1, 2 ORDER BY 3 DESC;
```

## Limites connues

- Les fonctions Oracle, liens, modules, points d'entrée et clés ont été validées sur des fichiers et des collectes fabriqués, pas sur de vrais serveurs Oracle, Tomcat ou AIX : les formats d'inventaire Oracle viennent de la documentation et d'exemples, à confronter à vos fichiers. Le collecteur shell a été exécuté sous dash, bash, `bash --posix` et busybox, pas sous ksh.
- Les binaires compilés statiquement (hors Go) et les bibliothèques C recopiées sous un autre nom ne sont pas identifiés ; OpenSSL, curl et zlib embarqués le sont par recherche de chaînes.
- Les versions issues de noms de fichiers (jars sans `pom.properties`, bibliothèques JS) sont des indices, pas des preuves ; le SHA-1 des archives permet une identification exacte a posteriori (recherche par empreinte sur Maven Central).
- Le format de buildinfo des binaires Go antérieurs à Go 1.18 n'est pas décodé (signalé comme tel).
- Les ports en écoute sont ceux de l'espace de noms réseau de l'hôte.
- AIX : validé en environnement simulé seulement (voir « AIX ») ; `df` y porte sur tous les systèmes de fichiers montés, réseau compris, sous le délai maximal de la commande.
- Testé de bout en bout sur Ubuntu 24.04, en root et sous un compte non privilégié (playbooks compris) : collecteur Python exécuté en 3.8 et 3.13 ; collecteur shell exécuté sous bash, `bash --posix`, dash et busybox (y compris dans un environnement réduit à busybox, sans Python, unzip ni base64). La compatibilité Python 2.6/2.7/3.6 du collecteur et Python 2.3 de l'inspecteur Java embarqué dans le shell est vérifiée par analyse statique (`vermin`) et, pour ce dernier, par un harnais simulant la sémantique des chaînes Python 2. À confirmer sur un hôte réel de chaque génération (CentOS 4/5/6/7, Debian 7) avant généralisation.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

Les collecteurs y sont réellement exécutés (Python, dash, bash, busybox) sur une arborescence fabriquée, les clés sont produites par `openssl`, et le JavaScript du rapport tourne sous Node sur chaque page si `node` est installé.

## Étendre

- **Nouvelle sonde de version** : ajouter une ligne à `PROBES` dans `cmdb_collector.py` (nom, regex du nom de binaire, arguments) et, si besoin, une regex dans `PROBE_VERSION_RX` de `cmdb_build.py`.
- **Nouvelle application PHP** : une ligne dans `WEBAPP_RULES` (fichier, suffixe de répertoire, produit, regex).
- **Nouveau format de chaîne de connexion** : `extract_db_refs` dans `cmdb_collector.py`, plus un cas dans `tests/test_db_refs.py` (`Secrets` pour vérifier qu'aucun identifiant ne sort). Le collecteur shell doit laisser passer les lignes utiles : voir `grab_dbcfg`.
- **Nouveau produit web** : `parse_endpoints` ; **nouveau type de module** : `parse_modules`. Ajouter les fichiers à `grab_mod` côté shell.
- **Fin de support** : une ligne dans `tools/cmdb_eol.csv`.
- **Contrôle de durcissement** : une ligne dans `tools/cmdb_anssi_rules.csv` (types `sysctl`, `mount`, `sshd`, `sudo_default`, `service`, `package_absent`), ou une fonction dans `BUILTIN` de `cmdb_hardening.py` pour le type `check`.
- **Nouvelle colonne de matrice** : ajouter la famille à `MATRIX_FAMILIES` ; pour la rattacher à des paquets OS, compléter `PKG_FAMILIES`.
- Les règles de parsing étant côté consolidation, une amélioration s'applique à tout l'historique en relançant `cmdb_build.py`, sans recollecter.

## Sources

- Trivy, scan de SBOM : <https://trivy.dev/latest/docs/target/sbom/>
- Grype, cibles de scan et qualificatif `distro` des purl : <https://oss.anchore.com/docs/guides/vulnerability/scan-targets/>
- Dependency-Track, envoi de BOM par l'API : <https://docs.dependencytrack.org/usage/cicd/>
- IBM FLRT Vulnerability Checker en ligne (entrées `lslpp -Lcq`, obligatoire, et `emgr -lv3`, facultative) : <https://esupport.ibm.com/customercare/flrt/vc>
- Module Ansible `ibm.power_aix.flrtvc` (relance `emgr` par sudo quand le compte ne peut l'exécuter) : <https://ansible-aix.github.io/ansible-power-aix/modules/flrtvc.html>
