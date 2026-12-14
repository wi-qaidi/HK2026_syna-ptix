# Équipe syna-pticx — Chronique de confiance

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer (base, archives)
python -m pytest api/tests -q          # 41 tests : vecteurs officiels + nos tests (structure, secrets, chiffrement)
```

Aucune autre commande n'est nécessaire : au démarrage, l'API relit la tête des chaînes, recalcule les chaînes de
garde et d'audit, remet en attente les copies manquantes et lance ses tâches de fond. Le schéma est complété par
`db/migrations/002_syna_pticx.sql` (index de recherche, table `erasure_proofs`), appliqué automatiquement sur une base neuve.

## Notre architecture

1. `POST /ingest/batch` lit le corps, puis applique les **7 contrôles dans l'ordre** : structure (422), preuve de travail
   sur le `payload_hash` annoncé (429), hash (422), empreinte de clé (403), signature avec la clé **configurée** (403),
   fraîcheur ±120 s (422), rejeu (409). Au premier échec, seule une ligne `rejections` est écrite (par paquets toutes les 200 ms).
2. Lot accepté : nettoyage (pseudonymes, secrets masqués), puis **une seule transaction** `COPY events` + maillon `custody`.
   La tête de chaîne est prise sous verrou, un lot à la fois ; `UNIQUE(previous_hash)` reste le filet de sécurité,
   `UNIQUE(batch_id)` attrape un rejeu concurrent. `hk_ingestion_seconds` s'arrête au `COMMIT`.
3. Tâche de fond juste après le `COMMIT` : chiffrement par sujet, objet archivé `batches/<batch_id>.json`, SHA-256 inscrit
   dans `custody.storage.object`, puis copie vers N1, et vers N2/N3 avec le manifeste `manifests/<batch_id>.json`
   (feuilles Merkle, racine, `payload_hash`, hash de l'objet).
4. Réplication : une file par nœud. Si un nœud tombe, l'ingestion continue (aucun 5xx) ; les copies attendent en mémoire
   (256 Mio au plus, au-delà elles seront relues sur un autre nœud et vérifiées par SHA-256) et sont rattrapées au retour.
5. Vérificateur (toutes les `HK_INTEGRITY_INTERVAL_SECONDS / 2` secondes, entre 2 et 5 s) : liste N1, compare les ETag,
   relit le contenu des objets suspects et des plus anciennement vérifiés (3 s de budget par passage), compare au SHA-256
   de `custody` — **jamais** à une valeur posée dans N1. Corruption ou disparition : incident, audit, recopie depuis N2
   (sinon N3) après vérification du SHA-256, nouvelle version N1, relecture, incident clos.
6. Les chaînes de garde et d'audit sont recalculées à chaque passage (incrémental), en entier toutes les minutes :
   `hk_chain_valid{chain="custody"|"audit"}`.

Tâches de fond : sondes des stockages (3 s), fenêtre PoW (200 ms), écriture des refus (200 ms), réplication (3 files),
enregistrement des copies dans `custody` (1 s), vérificateur, statistiques des archives (10 s), compteurs lus en base (10 s).

## Nos choix de vie privée

- **Gardé en clair dans Hot** : `log_id`, horodatage, type de source, nœud source, action, statut HTTP, type d'événement,
  index et hash de feuille. Ce sont les champs utiles à l'analyse de sécurité.
- **Pseudonymisé** (HMAC-SHA256 avec `HK_HMAC_KEY`, 16 caractères, jamais un SHA-256 seul) : `src_ip`, `dst_ip`,
  `subject_id`, `actor`. Les IP et adresses e-mail trouvées dans le texte libre sont aussi remplacées par `[IP:…]`, `[EMAIL:…]`.
- **Secrets masqués avant tout stockage** (`free_text`, `action`, `source_node`) : en-têtes `Authorization`/Bearer, JWT,
  jetons connus (GitHub, Slack, GitLab), clés AWS/Stripe/Google, clés privées PEM (même sur plusieurs lignes),
  cookies et identifiants de session, `clé=valeur`/`clé: valeur`/JSON pour password, passwd, pwd, secret, api_key,
  client_secret, token…, identifiants dans les URL. Remplacement : `[REDACTED:token|password|cookie|key]`, compté dans
  `hk_secret_redactions_total{kind}`. Nous n'utilisons pas la forme `[SECRET:…]` : le détecteur du jury
  (`hk_db_secret_scan`) la prend pour un secret en clair (`secret:` suivi d'une lettre).
  Le texte d'origine n'est jamais stocké, même chiffré.
- **Chiffrement par sujet** : chaque sujet a une clé de données AES-256 (`subject_keys.wrapped_key`), enveloppée par
  AES-GCM avec une clé dérivée de `HK_MASTER_KEY` (le pseudonyme du sujet sert de donnée associée). Dans l'objet archivé,
  IP source/destination, `subject_id` et `actor` d'origine sont chiffrés en AES-256-GCM avec cette clé
  (le `log_id` sert de donnée associée). Effacer = mettre `wrapped_key` à `NULL` : les objets WORM, leurs hash, Merkle
  et la chaîne de garde ne changent pas, mais personne ne peut plus lire ces champs. Les événements reçus ensuite pour
  un sujet effacé ne gardent aucune donnée personnelle chiffrée.
- **Recherche forensique** : trois en-têtes obligatoires, résultats masqués (pseudonymes), déchiffrement seulement avec
  les deux approbations. **Limite d'export** : 100 résultats par page et 1 000 au total (page × limit), sinon `403` ;
  60 requêtes ou 500 résultats par dossier et par minute, sinon `429`. Chaque recherche, refus, déchiffrement, export
  refusé, effacement et lecture du journal est audité ; la valeur recherchée n'est jamais écrite en clair dans l'audit.
- **Refus** : seule une preuve minimale (date, `batch_id`, cause, code, expéditeur pseudonymisé). Jamais le contenu du lot.

## Nos choix techniques

- **Un seul processus, travail CPU dans un pool de threads** : la fenêtre glissante, la tête de chaîne et les verrous sont
  en mémoire, ce qui garantit une chaîne sans branche sans aller-retour en base ; `/health` reste servi pendant un pic.
  Écarté : plusieurs workers uvicorn (il faudrait une tête de chaîne et une fenêtre PoW partagées en base).
- **Archivage après le `COMMIT`** : l'écriture durable (Hot + custody) ne contient que le nettoyage ; chiffrement et objet
  archivé suivent juste après, puis la copie vers N1/N2/N3 en moins de 5 s. Mesuré sur un poste de test : nettoyage
  21 ms → 7,6 ms par lot de 500 grâce à un pré-filtre et un cache du masquage, `COPY` en un seul bloc.
- **Compteurs réalignés sur la base au démarrage** (refus par cause, lots, audit, incidents, effacements) : après un
  redémarrage de l'API, « déclaré par l'API » reste égal à « constaté en base » sur les tableaux de bord D et G.

## Limites connues

- Débit : sur notre poste de développement (Intel Core i5-6300U de 2016, 2 cœurs physiques, qui fait aussi tourner les
  12 conteneurs et le générateur), le plus haut débit soutenu est d'environ 4 000 événements/s, sans erreur ni lot perdu,
  mais avec un p99 d'environ 100 ms à 600 ms. Un lot de 500 événements y coûte environ 100 ms, dont 52 ms d'écriture
  et de commit en base (mesures `hk_team_ingest_stage_seconds`). Sur un poste à 4 cœurs plus récent, le même code mesure
  23 ms par lot et 317 lots sur 320 sous 50 ms à 8 000 événements/s. Nous n'avons pas pu vérifier 15 000 événements/s
  avec un p99 ≤ 50 ms sur la machine du jury (API 1,5 vCPU, base 1 vCPU).
- Surcharge : au-delà de la capacité, les lots attendent leur tour (4 traités à la fois) ; un lot à preuve de travail
  invalide est refusé avant cette file, pour un coût d'environ un SHA-256 plus la lecture du JSON.
- Vérification de contenu : chaque passage relit les objets suspects (ETag changé ou objet absent) plus ce que permettent
  3 s de lecture, en commençant par les jamais/plus anciennement vérifiés. Une modification sur disque qui ne change pas
  l'ETag d'un objet très ancien peut demander plusieurs passages quand N1 contient des dizaines de milliers d'objets.
- Si l'API s'arrête entre le `COMMIT` et l'archivage d'un lot, l'objet est reconstruit au redémarrage depuis la base Hot :
  ses données personnelles chiffrées sont alors absentes (`personal_state: unavailable`).
- La recherche forensique porte sur la base Hot (24 h) ; au-delà, les manifestes N2/N3 gardent les preuves Merkle.

## Outils d'assistance et licences

- **Claude (Anthropic), assistant d'IA, nous a aidés tout au long de la Phase 1**, et nous le déclarons comme l'exige
  le règlement (§ 6). Il a :
  - écrit le code de l'API : `api/app/main.py` (parties 2 à 5) et `api/app/security.py` (contrôles, masquage des
    secrets, chiffrement par sujet), la migration `db/migrations/002_syna_pticx.sql` et les tests `api/tests/test_team.py` ;
  - testé ce code avant de nous le livrer (base PostgreSQL réelle et MinIO simulé : 84 scénarios, 41 tests unitaires),
    puis diagnostiqué et corrigé la performance à partir de nos mesures ;
  - aidé à l'installation (image MinIO récupérée par son empreinte exacte, voir plus bas) ;
  - rédigé ce README et mis en forme `PREUVES.md` à partir des commandes que **nous avons lancées nous-mêmes** et des
    résultats obtenus sur notre machine.
  L'équipe a exécuté chaque vérification, relu le code et sait expliquer chaque partie ; elle en reste responsable.
- Aucun code repris d'ailleurs. Aucune bibliothèque ajoutée : uniquement celles du socle (`vendor/wheels/`) —
  FastAPI (MIT), Uvicorn (BSD-3), psycopg (LGPL-3), MinIO Python (Apache-2.0), cryptography (Apache-2.0/BSD),
  prometheus-client (Apache-2.0).
- Image MinIO : `docker.io/minio/minio` n'étant plus téléchargeable, nous l'avons récupérée par son empreinte exacte
  `sha256:a1ea29fa…` (celle de `images.lock.json`) depuis une copie publique, puis nommée `hk2026/minio:2025-04-22`.
  Aucun fichier du kit ni `docker-compose.yml` n'a été modifié pour cela.
