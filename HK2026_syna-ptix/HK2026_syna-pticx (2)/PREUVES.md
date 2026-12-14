# Preuves — équipe syna-pticx

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

Raccourcis utilisés dans les preuves (depuis `HK2026_syna-pticx/`) :

```bash
G="../Phase 1 HK_2026/KIT/generator-dev/hk2026_generator.py"
SQL() { docker compose exec -T hot sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'; }
```

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`

  ```text
  $ curl -s localhost:19443/health        (14/12/2026 18:46 UTC, après docker compose down -v puis up)
  {"status":"healthy", "dependencies":{"hot":{"status":"healthy","latency_ms":2.01},
   "n1":{"status":"healthy","latency_ms":7.02},"n2":{"status":"healthy","latency_ms":8.26},
   "n3":{"status":"healthy","latency_ms":8.87}}}
  ```
- [ ] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
- [ ] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [x] les tests de `api/tests` passent

  ```text
  $ python -m pytest api/tests -q -p no:cacheprovider
  .........................................                                [100%]
  41 passed in 0.11s
  ```
  5 tests du kit (vecteurs officiels de hklib) + 36 tests de l'équipe (`api/tests/test_team.py` :
  structure des lots, masquage de 16 formes de secrets, chiffrement par sujet, pseudonymes HMAC).
- [x] un lot du générateur arrive sur `/ingest/batch`

  ```text
  $ python "$G" generate --count 500 --output tmp/lot.json
  Lot écrit: tmp/lot.json (500 événements)
  $ python "$G" send --file tmp/lot.json
  HTTP 202
  {"status":"accepted","batch_id":"79884fbf-5382-43d5-8797-4c92166e3020","events":500,
   "merkle_root":"a5cb639d06659c88ecae6247b1e20adbfd26f528c057b08bcdc03d8ab4127283",
   "custody_hash":"1c020304a7701892b89b41d849b6f6f9ec5923a08aee42e73d1fac66490bc8e8","custody_seq":1}
  ```
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)

  Voir la preuve de la partie 1 : `HTTP 202`, lot `79884fbf-…` de 500 événements, maillon `custody_seq` 1.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu

  ```text
  $ for f in 04-invalid-signature-batch 07-insufficient-pow-batch 08-clock-skew-future; do
      python "$G" send --file "../Phase 1 HK_2026/KIT/sample-corpus/$f.json"; done
  HTTP 403  {"status":"rejected","cause":"signature","detail":"signature invalide"}
  HTTP 429  {"status":"rejected","cause":"pow","detail":"preuve de travail insuffisante (6 bits exigés)"}
  HTTP 422  {"status":"rejected","cause":"clock","detail":"created_at hors de ±120 s"}
  ```
  Codes attendus par `manifest.json` : 403, 429, 422. Le rejeu (cas 05/06) est prouvé plus bas avec un lot frais
  du générateur, car les lots du corpus sont datés et tomberaient d'abord sur le contrôle 6 (horloge).
- [ ] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`

  ```text
  $ openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out tmp/autre.pem
  $ python "$G" generate --private-key tmp/autre.pem --seed 77 --output tmp/autre.json
  $ python "$G" send --file tmp/autre.json
  HTTP 403  {"status":"rejected","cause":"key","detail":"clé non autorisée"}
  ```
  La clé de l'enveloppe n'est pas une autorité : seule l'empreinte `HK_GENERATOR_KEY_FINGERPRINT` compte (contrôle 4).
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`

  ```text
  $ python "$G" send --file tmp/lot.json          (2e envoi du lot accepté)
  HTTP 409  {"status":"rejected","cause":"replay","detail":"batch_id déjà accepté"}
  $ python "$G" generate --created-at "$(date -u -d '+5 min' +%Y-%m-%dT%H:%M:%SZ)" --output tmp/futur.json
  $ python "$G" send --file tmp/futur.json
  HTTP 422  {"status":"rejected","cause":"clock","detail":"created_at hors de ±120 s"}
  ```
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`

  Après 1 lot accepté et 6 lots refusés :
  ```text
  $ echo "select cause, http_code, count(*) from rejections group by 1,2;" | SQL
     cause   | http_code | count
   signature |       403 |     1
   key       |       403 |     1
   pow       |       429 |     1
   clock     |       422 |     2
   replay    |       409 |     1           -> 6 refus = 6 lignes

  $ echo "select count(*) as lots, sum(event_count) as evenements from custody;" | SQL
   lots | evenements
      1 |        500                       -> seul le lot accepté

  $ curl -s localhost:19443/storage/status          (18:48:31 UTC)
  n1 : object_count 1   (l'objet du lot accepté)
  n2 : object_count 2   (l'objet + son manifeste)
  n3 : object_count 2   (l'objet + son manifeste)
  ```
  Aucun objet pour les lots refusés : un refus n'écrit que sa ligne `rejections`
  (date, batch_id, cause, code, expéditeur pseudonymisé — jamais le contenu du lot).
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  Pic simulé comme l'épreuve B : 6 envois simultanés de lots de 500 événements à preuve de travail invalide
  pendant 6 s, puis un lot légitime à 8 bits et un lot à 6 bits envoyés au milieu du pic (script Python, urllib) :
  ```text
  pendant le pic : ['hk_pow_difficulty 8.0', 'hk_pow_window_events 33500.0']
  /health pendant le pic : 153 ms
  lot legitime 8 bits pendant le pic : 202
  lot a 6 bits pendant le pic : 429
  lots PoW invalides envoyes : 347 codes : {429: 347}
  2,5 s apres le pic : ['hk_pow_difficulty 6.0', 'hk_pow_window_events 0.0']
  ```
  La fenêtre glissante d'1 s compte les événements reçus (lot courant compris) ; au-delà de 20 000, le serveur exige
  8 bits, quelle que soit la difficulté annoncée par le client. Le gauge est recalculé toutes les 200 ms : il revient
  à 6 en moins de 2 s après le pic.
- [ ] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`

  Base Hot (vérifiée) :
  ```text
  $ echo "select count(*) from events where src_ip_pseudo like '198.%' or subject_pseudo like 'subject-%';" | SQL
   count
       0
  ```
  N1, N2, N3 (tous les objets relus avec le compte root, recherche des IP 198.51.100.x / 203.0.113.x du générateur,
  des `subject-…`, `user-…` et du marqueur de secret `HKDEV`) :
  ```text
  $ docker compose exec -T api python - <<'EOF'   (script complet dans l'historique de l'équipe)
  n1 objets: 162 avec donnee en clair: 0
  n2 objets: 324 avec donnee en clair: 0
  n3 objets: 324 avec donnee en clair: 0
  ```
  N2/N3 contiennent 2 objets par lot (objet archivé + manifeste). Dans les objets, IP, `subject_id` et `actor` d'origine
  n'existent que chiffrés par la clé du sujet (AES-256-GCM).
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part

  Base Hot et journaux des conteneurs (vérifiés) :
  ```text
  $ python "$G" generate --scenario secret_leak --count 100 --seed 5 --output tmp/fuite.json
  $ python "$G" send --file tmp/fuite.json
  HTTP 202  {"status":"accepted","batch_id":"36740d10-199d-4cfb-a303-497f3fbf5839","events":100, ...}
  $ echo "select count(*) as secrets_en_clair from events where content_masked like '%HKDEV%';" | SQL
   secrets_en_clair
                  0
  $ docker compose logs 2>&1 | grep -c HKDEV
  0
  $ echo "select content_masked from events where event_type='secret_leak' limit 5;" | SQL
   stack trace [REDACTED:key]
   upstream error, Cookie: [REDACTED:cookie]
   stack trace [REDACTED:key]
  ```
  Chaque secret factice du générateur contient le marqueur `HKDEV` : aucun n'apparaît en base ni dans les journaux.
  N1, N2, N3 : 0 objet contenant `HKDEV` (même relecture que le point précédent).
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s

  ```text
  Lot 79884fbf-… accepté à 18:47:13 UTC (HTTP 202) :
  custody : 1 ligne, event_count 500
  $ curl -s localhost:19443/storage/status
  n1 : "last_sync_at":"2026-12-14T18:47:13.265468Z", "pending_objects":0, "replication_lag_seconds":0.0
  n2 : "last_sync_at":"2026-12-14T18:47:13.280688Z", "pending_objects":0, "object_lock_mode":"COMPLIANCE"
  n3 : "last_sync_at":"2026-12-14T18:47:13.283788Z", "pending_objects":0, "object_lock_mode":"COMPLIANCE"
  ```
  Les trois copies sont écrites dans la même seconde que l'acceptation (bien moins de 5 s).
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres

  Racine Merkle (vérifiée) :
  ```text
  $ python -c "import json,sys;sys.path.insert(0,'api');from app import hklib;b=json.load(open('tmp/lot.json'));print(b['batch_id'],hklib.merkle_root(hklib.merkle_leaves(b['logs'])))"
  79884fbf-5382-43d5-8797-4c92166e3020 a5cb639d06659c88ecae6247b1e20adbfd26f528c057b08bcdc03d8ab4127283
  $ echo "select batch_id, merkle_root from custody order by seq limit 1;" | SQL
   79884fbf-5382-43d5-8797-4c92166e3020 | a5cb639d06659c88ecae6247b1e20adbfd26f528c057b08bcdc03d8ab4127283
  ```
  Identiques.

  `current_hash` du premier maillon, recalculé avec `hklib.custody_hash` (parent = 64 zéros) :
  ```text
  $ python - <<'EOF'
  import json, sys; sys.path.insert(0, 'api'); from app import hklib
  b = json.load(open('tmp/lot.json')); r = hklib.merkle_root(hklib.merkle_leaves(b['logs']))
  print(hklib.custody_hash(hklib.GENESIS_HASH, b['batch_id'], b['payload_hash'], r, b['created_at'],
                           b['source_module'], b['pow_nonce'], b['pow_difficulty']))
  EOF
  1c020304a7701892b89b41d849b6f6f9ec5923a08aee42e73d1fac66490bc8e8
  ```
  Identique au `custody_hash` renvoyé par l'API lors de l'acceptation du lot (`custody_seq` 1).
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche

  Premier essai avec 60 lots en parallèle (32 envois simultanés) :
  ```text
  $ python "$G" load --rate 10000 --duration 3 --seed 42
  "batches_sent": 60, "status_counts": {"202": 60}
  $ echo "select count(*) as maillons, count(distinct previous_hash) as parents from custody;" | SQL
   maillons | parents
         62 |      62        -> chaque maillon a un parent différent : aucune branche
  ```
  Essai à 100 lots (32 envois simultanés) :
  ```text
  $ python "$G" load --rate 10000 --duration 5 --seed 43
  "batches_sent": 100            (chaîne : 62 -> 162 maillons, soit +100 lots acceptés)
  $ echo "select count(*) as maillons, count(distinct previous_hash) as parents from custody;" | SQL
   maillons | parents
        162 |     162        -> aucune branche
  ```
  Le même envoi relancé une seconde fois a reçu `"409": 100` : les 100 lots ont tous été refusés comme rejeux.
- [ ] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [ ] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s

  ```text
  $ docker compose exec -T api python - <<'EOF'      (compte root MinIO : 1 octet inversé, nouvelle version dans N1)
  modifie : batches/008fb101-ac42-4232-b1d5-9cfee161f3da.json      <- 19:10:14 UTC
  $ curl -s localhost:19443/integrity/status
  "recent_incidents": [{"id": 1, "detected_at": "2026-12-14T19:10:19.698558Z", "node": "n1",
     "object_key": "batches/008fb101-ac42-4232-b1d5-9cfee161f3da.json",
     "expected_sha256": "be2c2ac03f5f48f23f5e71b45b0579888b3ac90717604b29ee9e5a4f51bddbb2",
     "found_sha256":    "515e292bfc300c1387a5e6e01c58b3f1b1fe04b10f29a25308c46a0604eb5bad",
     "status": "restored", "resolved_at": "2026-12-14T19:10:19.734247Z"}]
  ```
  Détecté 5,7 s après la modification. L'empreinte attendue vient de `custody` (jamais de N1) :
  `"reference": "custody.storage.object.sha256 (jamais N1)"`.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit

  Même incident : `"status": "restored"`, réparé 36 ms après la détection, sans aucune commande de notre part.
  ```text
  "incidents": {"open": 0, "restored": 1, "failed": 0, "total": 1}, "restorations_total": 1,
  "custody_links_by_status": {"valid": 501, "restored": 1},
  "chain_valid": {"custody": true, "audit": true}
  ```
  L'objet sain est relu dans N2, son SHA-256 vérifié contre `custody`, réécrit dans N1 (nouvelle version), relu,
  puis l'incident est clos. Lignes d'audit : `integrity_incident/detected`, `restore/success`, `incident_closed/success`.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s

  ```text
  $ docker compose stop cold-n2
  $ (10 lots envoyés un par un)  ->  HTTP 202 x 10, aucun 5xx
  $ curl -s localhost:19443/health
  {"status":"degraded", ... "n2":{"status":"unhealthy","detail":"MaxRetryError"}, "n3":{"status":"healthy", ...}}
  $ curl -s localhost:19443/metrics | grep n2
  hk_storage_healthy{node="n2"} 0.0
  hk_replication_pending_objects{node="n2"} 9.0
  ```
  `hk_storage_healthy{node="n2"}` passe à 0 dès la sonde suivante (toutes les 3 s) : la case « N2 joignable » et l'alerte
  du tableau de bord F suivent la même métrique.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min

  ```text
  $ docker compose start cold-n2                   <- 19:10:34 UTC
  $ sleep 60; curl -s localhost:19443/metrics | grep n2     <- 19:11:34 UTC
  hk_storage_healthy{node="n2"} 1.0
  hk_replication_pending_objects{node="n2"} 0.0
  ```
  Les 9 objets en attente ont été copiés et enregistrés dans `custody.storage` en moins de 60 s.
- [x] âge de la dernière vérification sous 15 s

  ```text
  "last_verification_age_seconds": 4.69, "interval_seconds": 5.0
  ```
  Un passage toutes les 5 s (`HK_INTEGRITY_INTERVAL_SECONDS` / 2) : l'âge reste sous 5 s.
- [ ] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit

  ```text
  $ curl -s "localhost:19443/forensics/search?q=$LOG"                       (aucun en-tête)
  {"detail":"rôle investigator requis (X-HK-Role)","denial":"role"} [403]
  $ curl -s -H "X-HK-Role: investigator" -H "X-HK-Case-ID: C1" -H "X-HK-Reason: court" ".../forensics/search?q=$LOG"
  {"detail":"justification de 20 à 300 caractères (X-HK-Reason)","denial":"reason"} [403]
  $ echo "select seq, action, result, details->>'denial' as motif from audit_log
          where action in ('forensic_denied','export') order by seq;" | SQL
   seq |     action      | result | motif
     4 | forensic_denied | denied | role
     5 | forensic_denied | denied | reason
    11 | export          | denied | export
  ```
  Chaque refus a sa ligne d'audit chaînée, sans la valeur recherchée ni aucune donnée personnelle.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde

  ```text
  H=(-H "X-HK-Role: investigator" -H "X-HK-Case-ID: CASE-001" -H "X-HK-Reason: Analyse incident securite numero 42")
  $ curl -s "${H[@]}" "localhost:19443/forensics/search?q=$LOG"        (événement dont l'IP source est 198.51.100.74)
  etat: masked | merkle valide: True | garde: True ['n1', 'n2', 'n3'] | IP en clair: False
  ```
  Réponse au format `forensic-proof.schema.json` : `log` (contenu masqué, pseudonymes), `merkle_proof` (feuille, frères,
  racine, `valid`), `custody` (lot, origine, date, nœuds, chaîne et signature valides, état d'intégrité).
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité

  ```text
  $ curl -s "${H[@]}" -H "X-HK-Approval-A: $HK_APPROVAL_A" "localhost:19443/forensics/search?q=$LOG"
  etat: masked | IP en clair: False
  $ curl -s "${H[@]}" -H "X-HK-Approval-A: ..." -H "X-HK-Approval-B: ..." "localhost:19443/forensics/search?q=$LOG"
  etat: decrypted | IP en clair: True
  $ curl -s "${H[@]}" "localhost:19443/audit/access?limit=8"
    9 forensic_search allowed CASE-001
    10 forensic_decrypt allowed CASE-001      <- l'accès déchiffré est audité
  ```
- [x] export massif refusé

  ```text
  $ curl -s "${H[@]}" "localhost:19443/forensics/search?q=$LOG&limit=500"
  {"detail":"export massif refusé : 100 résultats par page, 1000 au total","denial":"export"} [403]
  audit : 11 export denied CASE-001
  ```
  Limites documentées dans le README : 100 résultats par page et 1 000 au total (403), 60 requêtes ou 500 résultats
  par dossier et par minute (429).
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides

  ```text
  $ curl -s "${H[@]}" (+ 2 approbations) "localhost:19443/forensics/search?q=$LOG"
  etat: erased | IP en clair: False | merkle valide: True        <- même avec les deux approbations
  $ curl -s -X POST -H "Authorization: Bearer $HK_JURY_TOKEN" localhost:19443/integrity/verify
  {'custody': True, 'audit': True}
  ```
  La clé de données du sujet est détruite (`subject_keys.wrapped_key` = NULL) : les champs chiffrés dans N1, N2, N3
  deviennent illisibles, alors que les objets WORM, leurs hash, les racines Merkle et la chaîne de garde ne changent pas.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable

  ```text
  $ curl -X POST -H "Authorization: Bearer $HK_JURY_TOKEN" -H "X-HK-Approval-A: ..." "localhost:19443/privacy/erase/$SUBJ"
  {"detail":"jeton Bearer du jury et deux approbations requis"} [403]          (audit : 12 erase denied)
  $ curl -X POST -H "Authorization: Bearer ..." -H "X-HK-Approval-A: ..." -H "X-HK-Approval-B: ..." ".../privacy/erase/$SUBJ"
  {"subject_pseudo":"f389dc83c5f41bf3","erased":true,"erased_at":"2026-12-14T19:12:55.418311Z",
   "key_ref":"5643219861f21b59","proof_id":1,"audit_hash":"52d73b5a62cb47bef045eb903c958a82dd7fee89bcd1a06f146f372c0c9adb3d",
   "untouched":"objets WORM, empreintes et chaîne de garde inchangés"} [200]        (audit : 13 erase success)
  $ curl -s "localhost:19443/privacy/status/$SUBJ"
  {"subject_pseudo":"f389dc83c5f41bf3","erased":true,"erased_at":"2026-12-14T19:12:55.418311Z",
   "key_ref":"5643219861f21b59","audit_hash":"52d73b5a…"}
  ```
  La preuve ne contient aucune donnée personnelle : sujet pseudonymisé, date, référence de la clé détruite
  (16 premiers caractères du SHA-256 de la clé enveloppée), lien vers la ligne d'audit.
- [ ] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
- [ ] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms

  Mesuré sur notre poste de développement (Intel Core i5-6300U, 2 cœurs physiques, 2016), qui fait tourner à la fois
  les 12 conteneurs et le générateur. 60 s à 4 000 événements/s, le plus haut débit soutenu sur ce poste :
  ```text
  $ python "$G" load --rate 4000 --duration 60 --seed 60
  "achieved_events_per_second": 4001.9, "status_counts": {"202": 480}      -> zéro 500, zéro lot perdu
  client : p50 132 ms, p99 590 ms
  ```
  Temps de chaque étape pour un lot de 500 événements envoyé seul (`hk_team_ingest_stage_seconds`) :
  lecture et structure 10 ms, hash/clé/signature/horloge 14 ms, rejeu 3 ms, nettoyage 20 ms, écriture et commit 52 ms.
  Sur un poste à 4 cœurs plus récent, le même code mesure 23 ms par lot (3 + 4 + 1 + 4 + 10 ms) et 317 lots sur 320
  sous 50 ms à 8 000 événements/s. L'objectif de 15 000 événements/s avec un p99 ≤ 50 ms n'est pas atteint sur notre
  poste ; nous ne le cochons pas.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s

  Même essai que la partie 2 : 33 500 événements dans la fenêtre d'1 s, lot légitime à 8 bits accepté (`202`),
  347 lots à PoW invalide refusés en `429` (aucun autre code), `/health` en 153 ms pendant le pic.
- [ ] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles

  Métriques (vérifiées) :
  ```text
  $ python KIT/validator-public/validate.py --submission ../HK2026_syna-pticx --base-url http://localhost:19443
  [PASS] live_metrics: HTTP 200; absentes=[]
  [PASS] live_metrics_dashboard: HTTP 200; absentes=[]
  [PASS] live_storage_status: HTTP 200; nodes=['n1', 'n2', 'n3']
  [PASS] live_integrity_status: HTTP 200
  Résultat public: PASS
  ```
  War Room : vérification visuelle en cours.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [ ] `README.md` complet, aucun `.env` ni clé privée dans l'archive
