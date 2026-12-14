-- Équipe syna-pticx : ajouts au schéma 001 (aucune colonne de 001 n'est modifiée).
-- Appliqué automatiquement sur une base neuve (docker compose down -v puis up).

-- Recherche forensique par empreinte (feuille, lot, racine, maillon).
CREATE INDEX IF NOT EXISTS events_leaf_hash      ON events (leaf_hash);
CREATE INDEX IF NOT EXISTS events_dst_ip         ON events (dst_ip_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS custody_payload_hash  ON custody (payload_hash);
CREATE INDEX IF NOT EXISTS custody_merkle_root   ON custody (merkle_root);
-- Vérificateur d'intégrité : objets jamais vérifiés d'abord, puis les plus anciens.
CREATE INDEX IF NOT EXISTS custody_verification  ON custody (last_verified_at ASC NULLS FIRST, seq DESC);
CREATE INDEX IF NOT EXISTS incidents_open        ON integrity_incidents (status, batch_id);
CREATE INDEX IF NOT EXISTS audit_action          ON audit_log (action, at DESC);

-- Preuves d'effacement : aucune donnée personnelle (sujet pseudonymisé, référence de la clé détruite).
CREATE TABLE IF NOT EXISTS erasure_proofs (
    id              bigserial   PRIMARY KEY,
    erased_at       timestamptz NOT NULL DEFAULT now(),
    subject_pseudo  text        NOT NULL UNIQUE,
    key_ref         text        NOT NULL,          -- 16 premiers caractères du SHA-256 de la clé enveloppée détruite
    audit_hash      text                           -- current_hash de la ligne d'audit correspondante
);
