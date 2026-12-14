"""API HK 2026 — équipe syna-pticx.

Parties du sujet couvertes :
  2. POST /ingest/batch : 7 contrôles dans l'ordre, refus sans trace (sauf `rejections`).
  3. nettoyage (pseudonymes HMAC, secrets masqués, chiffrement par sujet), écriture Hot,
     chaîne de garde, archives N1/N2/N3 (+ manifeste sur N2/N3), GET /storage/status.
  4. vérificateur d'intégrité (référence : custody, jamais N1), réparation depuis N2/N3,
     rattrapage d'un nœud revenu, GET /integrity/status, POST /integrity/verify.
  5. recherche forensique contrôlée, journal d'audit chaîné, crypto-effacement,
     GET /privacy/status/{subject_id}, GET /audit/access.
Les noms des métriques sont ceux du socle ; les calculs communs viennent de `hklib`.
"""

from __future__ import annotations

import asyncio
import collections
import hashlib
import hmac
import io
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import base64

import urllib3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg import errors as pg_errors
from psycopg_pool import AsyncConnectionPool

from . import hklib
from .security import (KeyWrapper, Pseudonymizer, Rejected, canonical_parts, check_structure, decrypt_personal,
                       encrypt_personal, is_uuid, iso, new_data_key, parse_datetime, redact, utc_now)

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
TEAM = os.environ.get("HK_TEAM_SLUG", "syna-pticx")

# Réglages de l'équipe (documentés dans README.md)
MAX_BODY_BYTES = 8 * 1024 * 1024        # un lot de 500 événements tient largement dedans
CLOCK_TOLERANCE_S = 120                 # contrôle 6
POW_WINDOW_S = 1.0                      # fenêtre glissante de 1 000 ms
POW_THRESHOLD = 20_000                  # au-delà : 8 bits
FORENSIC_PAGE_MAX = 100                 # résultats par page
FORENSIC_DEEP_MAX = 1_000               # page * limit au-delà : export massif refusé (403)
FORENSIC_RATE_RESULTS = 500             # résultats par dossier et par minute au-delà : 429
FORENSIC_RATE_REQUESTS = 60             # requêtes par dossier et par minute au-delà : 429
PENDING_BYTES_MAX = 256 * 1024 * 1024   # au-delà, les copies en attente sont relues depuis un autre nœud
VERIFY_TIME_BUDGET_S = 0.8              # temps de relecture de contenu par passage
VERIFY_MAX_OBJECTS = 24                 # objets relus en entier par passage (en plus des suspects)
VERIFY_REVISIT_S = 120                  # un objet sain n'est relu en entier qu'au plus toutes les 2 min
INGEST_CONCURRENCY = 4                  # lots traités en même temps (file d'attente FIFO au-delà)


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").strip().lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host={os.environ.get('HK_DB_HOST', 'hot')} dbname={os.environ.get('HK_DB_NAME', 'hk2026')} "
        f"user={os.environ.get('HK_DB_USER', 'hk2026')} password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


# --- les 14 métriques obligatoires (noms exacts, ne pas renommer) ----------------

class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- métriques de tableau de bord (contracts/metrics-dashboard.txt) ---------------
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])
    # métrique de l'équipe (diagnostic) : durée de chaque étape d'un lot accepté
    stage_seconds = Histogram(
        "hk_team_ingest_stage_seconds", "Durée de chaque étape de l'ingestion", ["stage"],
        buckets=(0.001, 0.0025, 0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0))


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    for source in ("n2", "n3"):
        metrics.restorations.labels(source=source, target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    metrics.build_info.labels(team=TEAM).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


# --- état partagé (un seul processus uvicorn) ----------------------------------------

class State:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.pseudo = Pseudonymizer(settings.hmac_key)
        self.wrapper = KeyWrapper(settings.master_key)
        self.trusted_key = None
        try:
            if hklib.key_fingerprint(settings.generator_public_key_b64) == settings.generator_key_fingerprint:
                self.trusted_key = hklib.load_public_key(settings.generator_public_key_b64)
        except Exception:  # noqa: BLE001 - clé absente ou illisible : on utilisera celle de l'enveloppe si l'empreinte colle
            self.trusted_key = None
        self.ready = asyncio.Event()
        self.cpu = ThreadPoolExecutor(max_workers=3, thread_name_prefix="cpu")
        self.io = ThreadPoolExecutor(max_workers=24, thread_name_prefix="io")
        # contrôle 2 : fenêtre glissante
        self.window: collections.deque[tuple[float, int]] = collections.deque()
        self.window_sum = 0
        # chaînes
        self.chain_lock = asyncio.Lock()
        self.chain_head = hklib.GENESIS_HASH
        self.audit_lock = asyncio.Lock()
        self.audit_head = hklib.GENESIS_HASH
        self.custody_checked = (0, hklib.GENESIS_HASH)   # (seq, current_hash) déjà vérifiés
        self.audit_checked = (0, hklib.GENESIS_HASH)
        self.chain_ok = {"custody": True, "audit": True}
        # clés de sujets : pseudonyme -> clé de données (None = effacé)
        self.keys_lock = asyncio.Lock()
        self.subject_keys: dict[str, bytes | None] = {}
        # refus en attente d'écriture groupée
        self.rejection_queue: list[tuple] = []
        # réplication : nœud -> {batch_id: tâche}
        self.pending: dict[str, collections.OrderedDict[str, dict]] = {n: collections.OrderedDict() for n in NODES}
        self.pending_bytes = 0
        self.storage_updates: list[tuple[str, str, dict]] = []
        self.last_sync: dict[str, float | None] = {n: None for n in NODES}
        self.node_up: dict[str, bool] = {n: False for n in NODES}
        # intégrité
        self.expected_n1: dict[str, tuple[str, str, str]] = {}   # clé objet -> (batch_id, sha256, md5)
        self.verify_lock = asyncio.Lock()
        self.repairing: set[str] = set()
        self.last_verification: float | None = None
        self.last_pass: dict[str, Any] = {}
        self.stats: dict[str, dict[str, Any]] = {n: {"object_count": 0, "size_bytes": 0, "version_count": None} for n in NODES}
        self.lock_mode: dict[str, str | None] = {n: None for n in NODES}
        # forensique : dossier -> [(instant, nb résultats)]
        self.case_usage: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self.archiving: set[str] = set()
        self.ingest_slots = asyncio.Semaphore(INGEST_CONCURRENCY)
        self.background: set[asyncio.Task] = set()


def S(app: FastAPI) -> State:
    return app.state.hk


async def in_cpu(app: FastAPI, fn, *args):
    return await asyncio.get_running_loop().run_in_executor(S(app).cpu, fn, *args)


async def in_io(app: FastAPI, fn, *args):
    return await asyncio.get_running_loop().run_in_executor(S(app).io, fn, *args)


# --- dépendances (fourni par le socle, inchangé) --------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(in_io(app, app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        S(app).node_up[node] = bool(ok)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        S(app).node_up[node] = False
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(3)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)


def minio_client(host: str, settings: Settings) -> Minio:
    http = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=2.0, read=15.0), maxsize=24,
        retries=urllib3.Retry(total=1, backoff_factor=0.1, status_forcelist=(500, 502, 503, 504)))
    return Minio(host, access_key=settings.minio_user, secret_key=settings.minio_password, secure=False, http_client=http)


# --- journal d'audit chaîné ------------------------------------------------------------

def audit_hash(previous_hash: str, at: datetime, action: str, role: str | None, case_id: str | None,
               reason: str | None, result: str, details: dict) -> str:
    """current_hash = SHA256(previous_hash + contenu canonique de la ligne)."""
    content = hklib.canonical_json({"at": iso(at), "action": action, "role": role, "case_id": case_id,
                                    "reason": reason, "result": result, "details": details})
    return hashlib.sha256(previous_hash.encode("ascii") + content).hexdigest()


async def audit(app: FastAPI, action: str, result: str, *, role: str | None = None, case_id: str | None = None,
                reason: str | None = None, details: dict | None = None) -> str:
    """Ajoute une ligne chaînée (jamais de donnée personnelle en clair dans `details`)."""
    st = S(app)
    details = details or {}
    case_id = case_id[:128] if case_id else case_id
    reason = reason[:300] if reason else reason
    async with st.audit_lock:
        now = utc_now()
        at = now.replace(microsecond=(now.microsecond // 1000) * 1000)
        current = audit_hash(st.audit_head, at, action, role, case_id, reason, result, details)
        async with app.state.db.connection() as conn:
            await conn.execute(
                "INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (at, action, role, case_id, reason, result, json.dumps(details), st.audit_head, current))
        st.audit_head = current
    metrics.audit_entries.labels(action=action, result=result).inc()
    return current


# --- partie 2 : admission ------------------------------------------------------------------

def _required_bits(st: State, count: int) -> int:
    now = time.monotonic()
    while st.window and now - st.window[0][0] > POW_WINDOW_S:
        st.window_sum -= st.window.popleft()[1]
    st.window.append((now, count))
    st.window_sum += count
    metrics.pow_window_events.set(st.window_sum)
    bits = 8 if st.window_sum > POW_THRESHOLD else 6
    metrics.pow_difficulty.set(bits)
    return bits


async def pow_ticker(app: FastAPI) -> None:
    """Fait redescendre la fenêtre (et la difficulté) quand le trafic s'arrête."""
    st = S(app)
    while True:
        now = time.monotonic()
        while st.window and now - st.window[0][0] > POW_WINDOW_S:
            st.window_sum -= st.window.popleft()[1]
        metrics.pow_window_events.set(st.window_sum)
        metrics.pow_difficulty.set(8 if st.window_sum > POW_THRESHOLD else 6)
        await asyncio.sleep(0.2)


def _parse_and_structure(body: bytes) -> tuple[dict, list]:
    try:
        batch = json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise Rejected("structure", 422, "JSON illisible") from exc
    try:
        return batch, check_structure(batch)
    except Rejected as exc:
        exc.batch = batch   # pour la preuve de refus (batch_id, expéditeur), jamais le contenu
        raise


def _checks_3_to_6(st: State, batch: dict, logs: list) -> tuple[list[bytes], str]:
    """Contrôles 3 (hash), 4 (empreinte), 5 (signature), 6 (fraîcheur). Retourne les feuilles Merkle."""
    parts, whole = canonical_parts(logs)
    if hashlib.sha256(whole).hexdigest() != batch["payload_hash"]:
        raise Rejected("hash", 422, "payload_hash différent du contenu")
    try:
        fingerprint = hklib.key_fingerprint(batch["public_key"])
    except Exception as exc:  # noqa: BLE001
        raise Rejected("key", 403, "clé publique illisible") from exc
    if not hmac.compare_digest(fingerprint, st.settings.generator_key_fingerprint):
        raise Rejected("key", 403, "clé non autorisée")
    key = st.trusted_key
    if key is None:
        try:
            key = hklib.load_public_key(batch["public_key"])
        except Exception as exc:  # noqa: BLE001
            raise Rejected("key", 403, "clé publique illisible") from exc
    if not _verify(key, whole, batch["signature"]):
        raise Rejected("signature", 403, "signature invalide")
    created = parse_datetime(batch["created_at"])
    if abs((utc_now() - created).total_seconds()) > CLOCK_TOLERANCE_S:
        raise Rejected("clock", 422, "created_at hors de ±120 s")
    leaves = [hashlib.sha256(p).digest() for p in parts]
    return leaves, fingerprint


def _verify(key, message: bytes, signature_b64: str) -> bool:
    try:
        key.verify(base64.b64decode(signature_b64, validate=True), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


async def record_rejection(app: FastAPI, batch: Any, ip: str, exc: Rejected) -> JSONResponse:
    st = S(app)
    source = batch.get("source_module") if isinstance(batch, dict) else None
    batch_id = batch.get("batch_id") if isinstance(batch, dict) else None
    source = source if isinstance(source, str) else ""
    batch_id = batch_id[:64] if isinstance(batch_id, str) else None
    sender = hklib.pseudonym(st.settings.hmac_key, f"{source}|{ip}")
    st.rejection_queue.append((utc_now(), batch_id, sender, exc.cause, exc.code))
    metrics.rejections.labels(cause=exc.cause).inc()
    metrics.batches.labels(result="rejected").inc()
    return JSONResponse({"status": "rejected", "cause": exc.cause, "detail": exc.detail}, status_code=exc.code)


async def rejection_flusher(app: FastAPI) -> None:
    st = S(app)
    while True:
        await asyncio.sleep(0.2)
        if not st.rejection_queue:
            continue
        rows, st.rejection_queue = st.rejection_queue, []
        try:
            async with app.state.db.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.executemany(
                        "INSERT INTO rejections (at, batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s, %s)",
                        rows)
        except Exception:  # noqa: BLE001 - base momentanément absente : on garde les lignes
            st.rejection_queue = rows + st.rejection_queue


# --- partie 3 : nettoyer, chiffrer, préparer l'archive --------------------------------------

async def subject_data_keys(app: FastAPI, pseudos: set[str]) -> dict[str, bytes | None]:
    """Clé de données de chaque sujet (créée au besoin) ; None si le sujet a été effacé."""
    st = S(app)
    missing = [p for p in pseudos if p not in st.subject_keys]
    if missing:
        async with st.keys_lock:
            missing = [p for p in missing if p not in st.subject_keys]
            if missing:
                async with app.state.db.connection() as conn:
                    cur = await conn.execute(
                        "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)", (missing,))
                    found = {row[0]: row[1] for row in await cur.fetchall()}
                    fresh = [(p, st.wrapper.wrap(p, new_data_key())) for p in missing if p not in found]
                    if fresh:
                        async with conn.cursor() as cur2:
                            await cur2.executemany(
                                "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s)"
                                " ON CONFLICT (subject_pseudo) DO NOTHING", fresh)
                        cur = await conn.execute(
                            "SELECT subject_pseudo, wrapped_key FROM subject_keys WHERE subject_pseudo = ANY(%s)",
                            ([p for p, _ in fresh],))
                        found.update({row[0]: row[1] for row in await cur.fetchall()})
                for p in missing:
                    wrapped = found.get(p)
                    st.subject_keys[p] = st.wrapper.unwrap(p, bytes(wrapped)) if wrapped is not None else None
    return {p: st.subject_keys.get(p) for p in pseudos}


_COPY_ESCAPES = str.maketrans({"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"})


def _rows(st: State, batch: dict, logs: list, leaves: list[bytes]) -> dict[str, Any]:
    """Avant l'écriture durable : minimiser, pseudonymiser, masquer. Produit le flux COPY de la base Hot."""
    pseudo = st.pseudo
    redactions: dict[str, int] = {}
    lines, cleaned = [], []
    batch_id = batch["batch_id"]
    for index, (event, leaf) in enumerate(zip(logs, leaves)):
        text, c1 = redact(event["free_text"], pseudo)
        action, c2 = redact(event["action"], pseudo)
        node, c3 = redact(event["source_node"], pseudo)
        for counts in (c1, c2, c3):
            for kind, n in counts.items():
                redactions[kind] = redactions.get(kind, 0) + n
        ev = {"log_id": event["log_id"], "leaf_index": index, "leaf_hash": leaf.hex(), "timestamp": event["timestamp"],
              "source_type": event["source_type"], "source_node": node, "action": action, "status": event["status"],
              "event_type": event["event_type"], "content_masked": text, "subject_pseudo": pseudo(event["subject_id"]),
              "src_ip_pseudo": pseudo(event["src_ip"]), "dst_ip_pseudo": pseudo(event["dst_ip"]),
              "actor_pseudo": pseudo(event["actor"])}
        cleaned.append(ev)
        lines.append("\t".join((
            ev["log_id"], batch_id, parse_datetime(event["timestamp"]).isoformat(), ev["source_type"],
            node.translate(_COPY_ESCAPES), ev["src_ip_pseudo"], ev["dst_ip_pseudo"], ev["subject_pseudo"],
            ev["actor_pseudo"], action.translate(_COPY_ESCAPES), str(ev["status"]), ev["event_type"],
            text.translate(_COPY_ESCAPES), str(index), ev["leaf_hash"])))
    return {"copy": ("\n".join(lines) + "\n").encode("utf-8"), "count": len(lines), "cleaned": cleaned,
            "redactions": redactions}


def _archive(batch: dict, logs: list, cleaned: list[dict], leaves: list[bytes], keys: dict[str, bytes | None],
             merkle_root: str, fingerprint: str) -> dict[str, Any]:
    """Après l'écriture durable : chiffrement par sujet, objet archivé et manifeste (octets exacts)."""
    aeads = {subject: AESGCM(k) for subject, k in keys.items() if k is not None}
    archived = []
    for event, ev in zip(logs, cleaned) if logs is not None else ((None, ev) for ev in cleaned):
        aead = aeads.get(ev["subject_pseudo"])
        personal = None
        if aead is not None and event is not None:
            personal = encrypt_personal(aead, event["log_id"], {
                "src_ip": event["src_ip"], "dst_ip": event["dst_ip"],
                "subject_id": event["subject_id"], "actor": event["actor"]})
        archived.append({**ev, "personal": personal, "personal_state": "encrypted" if personal else
                         ("erased" if event is not None else "unavailable")})
    batch_id = batch["batch_id"]
    document = {
        "format": "hk2026-archive/1", "batch_id": batch_id, "created_at": batch["created_at"],
        "source_module": batch["source_module"], "key_fingerprint": fingerprint,
        "payload_hash": batch["payload_hash"], "merkle_root": merkle_root, "signature": batch.get("signature"),
        "pow": {"challenge": batch.get("pow_challenge"), "nonce": batch["pow_nonce"], "difficulty": batch["pow_difficulty"]},
        "events": archived}
    data = hklib.canonical_json(document)
    sha = hashlib.sha256(data).hexdigest()
    key = f"batches/{batch_id}.json"
    manifest = hklib.canonical_json({
        "format": "hk2026-manifest/1", "batch_id": batch_id, "object_key": key, "object_sha256": sha,
        "object_size": len(data), "payload_hash": batch["payload_hash"], "merkle_root": merkle_root,
        "leaves": [leaf.hex() for leaf in leaves], "created_at": batch["created_at"],
        "source_module": batch["source_module"]})
    return {"data": data, "sha": sha, "md5": hashlib.md5(data).hexdigest(), "key": key,  # noqa: S324 - ETag MinIO
            "manifest": manifest, "manifest_key": f"manifests/{batch_id}.json"}


async def archive_and_replicate(app: FastAPI, batch: dict, logs: list | None, cleaned: list[dict], leaves: list[bytes],
                                merkle_root: str, fingerprint: str) -> None:
    """Tâche de fond : construit l'objet archivé, inscrit son SHA-256 dans custody, puis le copie sur N1/N2/N3."""
    st = S(app)
    try:
        keys = await subject_data_keys(app, {ev["subject_pseudo"] for ev in cleaned}) if logs is not None else {}
        prepared = await in_cpu(app, _archive, batch, logs, cleaned, leaves, keys, merkle_root, fingerprint)
        info = {"key": prepared["key"], "sha256": prepared["sha"], "md5": prepared["md5"],
                "size": len(prepared["data"]), "manifest_key": prepared["manifest_key"]}
        for _ in range(30):
            try:
                async with app.state.db.connection() as conn:
                    await conn.execute(
                        "UPDATE custody SET storage = storage || jsonb_build_object('object', %s::jsonb) WHERE batch_id = %s",
                        (json.dumps(info), batch["batch_id"]))
                break
            except Exception:  # noqa: BLE001 - base momentanément absente
                await asyncio.sleep(1)
        enqueue_replication(st, batch["batch_id"], prepared)
    finally:
        st.archiving.discard(batch["batch_id"])


async def ingest(app: FastAPI, request: Request) -> JSONResponse:
    st = S(app)
    ip = request.client.host if request.client else "unknown"
    body = await request.body()
    started = time.perf_counter()
    batch: Any = None
    try:
        if len(body) > MAX_BODY_BYTES:
            raise Rejected("structure", 422, "lot trop volumineux")
        batch, logs = await in_cpu(app, _parse_and_structure, body)
        metrics.stage_seconds.labels(stage="1_parse_structure").observe(time.perf_counter() - started)
        metrics.logs_received.inc(len(logs))
        # 2. preuve de travail sur le payload_hash ANNONCÉ, difficulté décidée par le serveur
        required = _required_bits(st, len(logs))
        if not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], required):
            metrics.pow_validations.labels(result="rejected").inc()
            raise Rejected("pow", 429, f"preuve de travail insuffisante ({required} bits exigés)")
        metrics.pow_validations.labels(result="accepted").inc()
    except Rejected as exc:
        return await record_rejection(app, batch if batch is not None else getattr(exc, "batch", None), ip, exc)
    # Au plus INGEST_CONCURRENCY lots dans les contrôles coûteux et l'écriture : les autres attendent leur tour
    # (premier arrivé, premier servi) au lieu de tous ralentir ensemble. Un PoW invalide est refusé avant.
    waiting = time.perf_counter()
    async with st.ingest_slots:
        metrics.stage_seconds.labels(stage="2_queue").observe(time.perf_counter() - waiting)
        return await _admit_and_write(app, st, batch, logs, ip, started)


async def _admit_and_write(app: FastAPI, st: State, batch: dict, logs: list, ip: str, started: float) -> JSONResponse:
    try:
        # 3 à 6
        t = time.perf_counter()
        leaves, fingerprint = await in_cpu(app, _checks_3_to_6, st, batch, logs)
        metrics.stage_seconds.labels(stage="3_hash_key_signature_clock").observe(time.perf_counter() - t)
        t = time.perf_counter()
        # 7. rejeu
        await st.ready.wait()
        async with app.state.db.connection() as conn:
            cur = await conn.execute("SELECT 1 FROM custody WHERE batch_id = %s", (batch["batch_id"],))
            if await cur.fetchone():
                raise Rejected("replay", 409, "batch_id déjà accepté")
        metrics.stage_seconds.labels(stage="4_replay_check").observe(time.perf_counter() - t)
    except Rejected as exc:
        return await record_rejection(app, batch, ip, exc)

    # --- accepté : nettoyer, écrire durablement (Hot + custody), puis archiver en tâche de fond ---
    merkle_root = hklib.merkle_root(leaves)
    t = time.perf_counter()
    prepared = await in_cpu(app, _rows, st, batch, logs, leaves)
    metrics.stage_seconds.labels(stage="5_clean").observe(time.perf_counter() - t)
    t = time.perf_counter()
    try:
        seq, current = await write_hot(app, batch, prepared, merkle_root, fingerprint)
        metrics.stage_seconds.labels(stage="6_db_write_commit").observe(time.perf_counter() - t)
    except pg_errors.UniqueViolation:
        return await record_rejection(app, batch, ip, Rejected("replay", 409, "batch_id déjà accepté"))
    metrics.ingestion_seconds.observe(time.perf_counter() - started)
    metrics.logs_accepted.inc(len(logs))
    metrics.batches.labels(result="accepted").inc()
    for kind, n in prepared["redactions"].items():
        metrics.secret_redactions.labels(kind=kind).inc(n)
    st.archiving.add(batch["batch_id"])
    task = asyncio.create_task(archive_and_replicate(app, batch, logs, prepared["cleaned"], leaves, merkle_root,
                                                     fingerprint))
    st.background.add(task)
    task.add_done_callback(st.background.discard)
    return JSONResponse({"status": "accepted", "batch_id": batch["batch_id"], "events": len(logs),
                         "merkle_root": merkle_root, "custody_hash": current, "custody_seq": seq}, status_code=202)


async def write_hot(app: FastAPI, batch: dict, prepared: dict, merkle_root: str, fingerprint: str) -> tuple[int, str]:
    """Une transaction : lignes `events` + maillon `custody`. La tête de chaîne est prise sous verrou."""
    st = S(app)
    async with app.state.db.connection() as conn:
        try:
            async with conn.cursor() as cur:
                async with cur.copy(
                        "COPY events (log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo,"
                        " subject_pseudo, actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash)"
                        " FROM STDIN") as copy:
                    await copy.write(prepared["copy"])
            for attempt in range(2):
                async with st.chain_lock:
                    previous = st.chain_head
                    current = hklib.custody_hash(previous, batch["batch_id"], batch["payload_hash"], merkle_root,
                                                 batch["created_at"], batch["source_module"], batch["pow_nonce"],
                                                 batch["pow_difficulty"])
                    try:
                        await conn.execute("SAVEPOINT link")
                        cur = await conn.execute(
                            "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at, event_count,"
                            " payload_hash, merkle_root, previous_hash, current_hash, signature_valid, pow_nonce,"
                            " pow_difficulty, storage) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, %s)"
                            " RETURNING seq",
                            (batch["batch_id"], batch["source_module"], fingerprint, batch["created_at"],
                             prepared["count"], batch["payload_hash"], merkle_root, previous, current,
                             batch["pow_nonce"], batch["pow_difficulty"], "{}"))
                        seq = (await cur.fetchone())[0]
                        await conn.commit()
                        st.chain_head = current
                        return seq, current
                    except pg_errors.UniqueViolation as exc:
                        await conn.execute("ROLLBACK TO SAVEPOINT link")
                        if "previous_hash" in str(exc) and attempt == 0:
                            # tête de chaîne obsolète (autre processus) : on relit la vraie tête et on recommence
                            cur = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
                            row = await cur.fetchone()
                            st.chain_head = row[0] if row else hklib.GENESIS_HASH
                            continue
                        raise
            raise RuntimeError("chaîne de garde : tête introuvable")
        except BaseException:
            await conn.rollback()
            raise


# --- partie 3 : réplication N1 / N2 / N3 ------------------------------------------------------

def enqueue_replication(st: State, batch_id: str, prepared: dict) -> None:
    now = time.time()
    for node in NODES:
        parts = [(prepared["key"], prepared["data"])]
        if node != "n1":
            parts.append((prepared["manifest_key"], prepared["manifest"]))
        st.pending[node][batch_id] = {"batch_id": batch_id, "parts": parts, "sha": prepared["sha"],
                                      "md5": prepared["md5"], "since": now, "recovered": False}
        st.pending_bytes += len(prepared["data"])
    st.expected_n1[prepared["key"]] = (batch_id, prepared["sha"], prepared["md5"])
    _trim_pending(st)


def _trim_pending(st: State) -> None:
    """Mémoire bornée : au-delà de PENDING_BYTES_MAX, les plus anciennes copies seront relues ailleurs."""
    if st.pending_bytes <= PENDING_BYTES_MAX:
        return
    for node in NODES:
        for task in st.pending[node].values():
            if st.pending_bytes <= PENDING_BYTES_MAX * 0.8:
                return
            key, data = task["parts"][0]
            if data is not None:
                task["parts"][0] = (key, None)
                st.pending_bytes -= len(data)


def _put(client: Minio, key: str, data: bytes) -> tuple[str, str | None]:
    result = client.put_object(BUCKET, key, io.BytesIO(data), len(data), content_type="application/json")
    return (result.etag or "").strip('"'), result.version_id


def _get(client: Minio, key: str) -> bytes:
    response = client.get_object(BUCKET, key)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def _stat_etag(client: Minio, key: str) -> str | None:
    try:
        return (client.stat_object(BUCKET, key).etag or "").strip('"')
    except Exception:  # noqa: BLE001
        return None


async def fetch_verified(app: FastAPI, key: str, sha: str, exclude: str) -> tuple[bytes, str] | None:
    """Relit l'objet sur un autre nœud et ne le rend que si son SHA-256 est celui attendu (custody)."""
    for node in ("n2", "n3", "n1"):
        if node == exclude:
            continue
        try:
            data = await in_io(app, _get, app.state.minio[node], key)
        except Exception:  # noqa: BLE001
            continue
        if hashlib.sha256(data).hexdigest() == sha:
            return data, node
    return None


async def replicate_one(app: FastAPI, node: str, task: dict) -> bool:
    st = S(app)
    client = app.state.minio[node]
    key, data = task["parts"][0]
    try:
        if task["recovered"] or data is None:
            if await in_io(app, _stat_etag, client, key) == task["md5"]:
                info = {"key": key, "etag": task["md5"], "version_id": None, "at": iso(utc_now())}
                for extra_key, extra in task["parts"][1:]:
                    if extra is not None:
                        await in_io(app, _put, client, extra_key, extra)
                st.storage_updates.append((task["batch_id"], node, info))
                return True
        if data is None:
            found = await fetch_verified(app, key, task["sha"], exclude=node)
            if found is None:
                return False
            data = found[0]
        etag, version = await in_io(app, _put, client, key, data)
        for extra_key, extra in task["parts"][1:]:
            if extra is None:
                continue
            await in_io(app, _put, client, extra_key, extra)
        metrics.replication_writes.labels(node=node, result="ok").inc()
        st.storage_updates.append((task["batch_id"], node, {"key": key, "etag": etag, "version_id": version,
                                                             "at": iso(utc_now())}))
        st.last_sync[node] = time.time()
        return True
    except Exception:  # noqa: BLE001
        metrics.replication_writes.labels(node=node, result="failed").inc()
        return False


async def replicator(app: FastAPI, node: str) -> None:
    st = S(app)
    while True:
        queue = st.pending[node]
        if not queue:
            metrics.replication_pending.labels(node=node).set(0)
            metrics.replication_lag.labels(node=node).set(0)
            await asyncio.sleep(0.05)
            continue
        batch = list(queue.values())[:4]
        results = await asyncio.gather(*(replicate_one(app, node, task) for task in batch))
        for task, ok in zip(batch, results):
            if ok:
                queue.pop(task["batch_id"], None)
                data = task["parts"][0][1]
                if data is not None:
                    st.pending_bytes -= len(data)
        metrics.replication_pending.labels(node=node).set(len(queue))
        oldest = next(iter(queue.values()))["since"] if queue else None
        metrics.replication_lag.labels(node=node).set(round(time.time() - oldest, 3) if oldest else 0)
        if not all(results):
            await asyncio.sleep(1.0)   # nœud indisponible : on réessaie sans saturer


async def storage_flusher(app: FastAPI) -> None:
    """Enregistre dans custody.storage les copies réussies (par paquets, une fois par seconde)."""
    st = S(app)
    while True:
        await asyncio.sleep(1.0)
        if not st.storage_updates:
            continue
        updates, st.storage_updates = st.storage_updates, []
        try:
            async with app.state.db.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.executemany(
                        "UPDATE custody SET storage = storage || jsonb_build_object(%s::text, %s::jsonb) WHERE batch_id = %s",
                        [(node, json.dumps(info), batch_id) for batch_id, node, info in updates])
        except Exception:  # noqa: BLE001
            st.storage_updates = updates + st.storage_updates


async def recover_pending(app: FastAPI) -> None:
    """Au démarrage : tout maillon dont une copie manque est remis en attente (rattrapage)."""
    st = S(app)
    async with app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT batch_id::text, storage, extract(epoch FROM received_at) FROM custody"
            " WHERE NOT (storage ? 'n1' AND storage ? 'n2' AND storage ? 'n3') ORDER BY seq")
        rows = await cur.fetchall()
        cur = await conn.execute(
            "SELECT batch_id::text, storage->'object'->>'key', storage->'object'->>'sha256', storage->'object'->>'md5'"
            " FROM custody WHERE storage ? 'object'")
        for batch_id, key, sha, md5 in await cur.fetchall():
            st.expected_n1[key] = (batch_id, sha, md5)
    for batch_id, storage, received in rows:
        obj = storage.get("object")
        if obj is None:
            # arrêt brutal entre l'écriture Hot et l'archivage : on reconstruit l'objet depuis la base Hot
            # (les données personnelles chiffrées, jamais stockées en clair, sont alors marquées « unavailable »)
            await rebuild_archive(app, batch_id)
            continue
        for node in NODES:
            if node in storage or batch_id in st.pending[node]:
                continue
            parts = [(obj.get("key"), None)]
            if node != "n1":
                parts.append((obj.get("manifest_key"), None))
            st.pending[node][batch_id] = {"batch_id": batch_id, "parts": parts, "sha": obj.get("sha256"),
                                          "md5": obj.get("md5"), "since": float(received), "recovered": True}


async def rebuild_archive(app: FastAPI, batch_id: str) -> None:
    async with app.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT created_at, source_module, payload_hash, merkle_root, key_fingerprint, pow_nonce, pow_difficulty"
            " FROM custody WHERE batch_id = %s", (batch_id,))
        c = await cur.fetchone()
        cur = await conn.execute(
            "SELECT log_id::text, leaf_index, leaf_hash, event_ts, source_type, source_node, action, status, event_type,"
            " content_masked, subject_pseudo, src_ip_pseudo, dst_ip_pseudo, actor_pseudo FROM events"
            " WHERE batch_id = %s ORDER BY leaf_index", (batch_id,))
        rows = await cur.fetchall()
    if c is None or not rows:
        return
    names = ("log_id", "leaf_index", "leaf_hash", "timestamp", "source_type", "source_node", "action", "status",
             "event_type", "content_masked", "subject_pseudo", "src_ip_pseudo", "dst_ip_pseudo", "actor_pseudo")
    cleaned = [dict(zip(names, (*r[:3], iso(r[3]), *r[4:]))) for r in rows]
    batch = {"batch_id": batch_id, "created_at": c[0], "source_module": c[1], "payload_hash": c[2],
             "pow_nonce": c[5], "pow_difficulty": c[6]}
    S(app).archiving.add(batch_id)
    await archive_and_replicate(app, batch, None, cleaned, [bytes.fromhex(x["leaf_hash"]) for x in cleaned], c[3], c[4])


# --- partie 4 : vérifier, détecter, réparer ----------------------------------------------------

def _list_n1(client: Minio) -> dict[str, tuple[str, int]]:
    return {o.object_name: ((o.etag or "").strip('"'), o.size or 0)
            for o in client.list_objects(BUCKET, prefix="batches/", recursive=True)}


def _list_stats(client: Minio) -> tuple[int, int]:
    count = size = 0
    for obj in client.list_objects(BUCKET, recursive=True):
        count += 1
        size += obj.size or 0
    return count, size


def _count_versions(client: Minio) -> int:
    return sum(1 for _ in client.list_objects(BUCKET, recursive=True, include_version=True))


async def verify_pass(app: FastAPI) -> dict[str, Any]:
    st = S(app)
    async with st.verify_lock:
        started = time.perf_counter()
        suspects: dict[str, str | None] = {}   # batch_id -> raison
        n1 = app.state.minio["n1"]
        listed: dict[str, tuple[str, int]] | None = None
        try:
            listed = await in_io(app, _list_n1, n1)
            st.stats["n1"]["object_count"] = len(listed)
            st.stats["n1"]["size_bytes"] = sum(size for _, size in listed.values())
        except Exception:  # noqa: BLE001 - N1 injoignable : rien à relire ce tour-ci
            listed = None
        written_n1 = set()
        async with app.state.db.connection() as conn:
            if listed is not None:
                cur = await conn.execute(
                    "SELECT batch_id::text, storage->'object'->>'key' FROM custody WHERE storage ? 'n1'")
                for batch_id, key in await cur.fetchall():
                    written_n1.add(key)
                    expected = st.expected_n1.get(key)
                    found = listed.get(key)
                    if found is None:
                        suspects[batch_id] = "absent"
                    elif expected and found[0] and found[0] != expected[2]:
                        suspects[batch_id] = "etag"
            cur = await conn.execute(
                "SELECT batch_id::text, storage->'object'->>'key', storage->'object'->>'sha256', integrity_status"
                " FROM custody WHERE storage ? 'n1' AND (last_verified_at IS NULL"
                " OR last_verified_at < now() - make_interval(secs => %s))"
                " ORDER BY last_verified_at ASC NULLS FIRST, seq DESC LIMIT %s",
                (VERIFY_REVISIT_S, VERIFY_MAX_OBJECTS))
            candidates = await cur.fetchall()
            if suspects:
                cur = await conn.execute(
                    "SELECT batch_id::text, storage->'object'->>'key', storage->'object'->>'sha256', integrity_status"
                    " FROM custody WHERE batch_id = ANY(%s::uuid[])", (list(suspects),))
                suspect_rows = await cur.fetchall()
            else:
                suspect_rows = []
        verified_ok: list[str] = []
        corrupt: list[tuple[str, str, str, str | None]] = []
        checked = 0
        deadline = time.perf_counter() + VERIFY_TIME_BUDGET_S

        async def check(row) -> None:
            nonlocal checked
            batch_id, key, sha, _status = row
            if batch_id in st.repairing:
                return
            found = None
            for attempt in range(2):
                try:
                    data = await in_io(app, _get, n1, key)
                    found = hashlib.sha256(data).hexdigest()
                    break
                except Exception as exc:  # noqa: BLE001
                    if listed is None or not st.node_up.get("n1", True):
                        return   # N1 en panne : ce n'est pas une altération
                    code = getattr(exc, "code", "")
                    if code in ("NoSuchKey", "NoSuchVersion"):
                        found = None
                        break
                    found = f"illisible:{type(exc).__name__}"
                    await asyncio.sleep(0.3)
            checked += 1
            if found == sha:
                verified_ok.append(batch_id)
            else:
                corrupt.append((batch_id, key, sha, found))

        await asyncio.gather(*(check(row) for row in suspect_rows))
        seen = {row[0] for row in suspect_rows}
        remaining = [row for row in candidates if row[0] not in seen]
        for i in range(0, len(remaining), 4):
            if time.perf_counter() > deadline or listed is None:
                break
            await asyncio.gather(*(check(row) for row in remaining[i:i + 4]))

        metrics.integrity_objects_verified.inc(checked)
        if verified_ok:
            async with app.state.db.connection() as conn:
                await conn.execute(
                    "UPDATE custody SET last_verified_at = now(),"
                    " integrity_status = CASE WHEN integrity_status IN ('pending', 'corrupt') THEN 'valid'"
                    " ELSE integrity_status END WHERE batch_id = ANY(%s::uuid[])", (verified_ok,))
        repaired = 0
        for batch_id, key, sha, found in corrupt:
            if await handle_corruption(app, batch_id, key, sha, found):
                repaired += 1
        await verify_chains(app)
        now = time.time()
        st.last_verification = now
        metrics.integrity_last_verification.set(now)
        duration = time.perf_counter() - started
        metrics.integrity_verification_seconds.observe(duration)
        st.last_pass = {"at": iso(utc_now()), "objects_checked": checked, "corrupt": len(corrupt),
                        "repaired": repaired, "duration_seconds": round(duration, 3),
                        "listed_n1": None if listed is None else len(listed)}
        return st.last_pass


async def handle_corruption(app: FastAPI, batch_id: str, key: str, sha: str, found: str | None) -> bool:
    st = S(app)
    st.repairing.add(batch_id)
    try:
        new_incident = False
        async with app.state.db.connection() as conn:
            cur = await conn.execute(
                "SELECT id FROM integrity_incidents WHERE batch_id = %s AND status = 'open' ORDER BY id LIMIT 1", (batch_id,))
            row = await cur.fetchone()
            if row:
                incident_id = row[0]
            else:
                cur = await conn.execute(
                    "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256)"
                    " VALUES (%s, 'n1', %s, %s, %s) RETURNING id", (batch_id, key, sha, found))
                incident_id = (await cur.fetchone())[0]
                await conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s", (batch_id,))
                new_incident = True
        if new_incident:
            metrics.integrity_incidents.inc()
            await audit(app, "integrity_incident", "detected", role="system",
                        details={"incident_id": incident_id, "batch_id": batch_id, "node": "n1",
                                 "expected_sha256": sha, "found_sha256": found})
        healthy = await fetch_verified(app, key, sha, exclude="n1")
        if healthy is None:
            await audit(app, "restore", "failed", role="system", details={"incident_id": incident_id, "batch_id": batch_id})
            return False
        data, source = healthy
        etag, version = await in_io(app, _put, app.state.minio["n1"], key, data)
        check = await in_io(app, _get, app.state.minio["n1"], key)
        if hashlib.sha256(check).hexdigest() != sha:
            await audit(app, "restore", "failed", role="system", details={"incident_id": incident_id, "batch_id": batch_id})
            return False
        async with app.state.db.connection() as conn:
            await conn.execute("UPDATE integrity_incidents SET status = 'restored', resolved_at = now() WHERE id = %s",
                               (incident_id,))
            await conn.execute(
                "UPDATE custody SET integrity_status = 'restored', last_verified_at = now(),"
                " storage = storage || jsonb_build_object('n1', %s::jsonb) WHERE batch_id = %s",
                (json.dumps({"key": key, "etag": etag, "version_id": version, "at": iso(utc_now()),
                             "restored_from": source}), batch_id))
        metrics.restorations.labels(source=source, target="n1").inc()
        await audit(app, "restore", "success", role="system",
                    details={"incident_id": incident_id, "batch_id": batch_id, "source": source, "target": "n1",
                             "sha256": sha, "new_version_id": version})
        await audit(app, "incident_closed", "success", role="system", details={"incident_id": incident_id})
        return True
    finally:
        st.repairing.discard(batch_id)


async def verify_chains(app: FastAPI, full: bool = False) -> None:
    """Recalcule la chaîne de garde et le journal d'audit (incrémental ; complet si `full`)."""
    st = S(app)
    async with app.state.db.connection() as conn:
        seq, head = (0, hklib.GENESIS_HASH) if full else st.custody_checked
        ok = st.chain_ok["custody"] if not full else True
        while True:
            cur = await conn.execute(
                "SELECT seq, batch_id::text, payload_hash, merkle_root, created_at, source_module, pow_nonce,"
                " pow_difficulty, previous_hash, current_hash FROM custody WHERE seq > %s ORDER BY seq LIMIT 20000",
                (seq,))
            rows = await cur.fetchall()
            if not rows:
                break
            for (s, batch_id, payload, root, created, source, nonce, difficulty, previous, current) in rows:
                if previous != head or hklib.custody_hash(previous, batch_id, payload, root, created, source, nonce,
                                                          difficulty) != current:
                    ok = False
                head, seq = current, s
        st.custody_checked = (seq, head) if ok else st.custody_checked
        st.chain_ok["custody"] = ok
        metrics.chain_valid.labels(chain="custody").set(1 if ok else 0)

        seq, head = (0, hklib.GENESIS_HASH) if full else st.audit_checked
        ok = st.chain_ok["audit"] if not full else True
        while True:
            cur = await conn.execute(
                "SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash"
                " FROM audit_log WHERE seq > %s ORDER BY seq LIMIT 20000", (seq,))
            rows = await cur.fetchall()
            if not rows:
                break
            for (s, at, action, role, case_id, reason, result, details, previous, current) in rows:
                if previous != head or audit_hash(previous, at, action, role, case_id, reason, result, details) != current:
                    ok = False
                head, seq = current, s
        st.audit_checked = (seq, head) if ok else st.audit_checked
        st.chain_ok["audit"] = ok
        metrics.chain_valid.labels(chain="audit").set(1 if ok else 0)


async def verifier(app: FastAPI) -> None:
    st = S(app)
    period = max(2.0, min(float(st.settings.integrity_interval_s), 10.0) / 2)
    passes = 0
    while True:
        try:
            await verify_pass(app)
            passes += 1
            if passes % 12 == 0:
                await verify_chains(app, full=True)
        except Exception:  # noqa: BLE001 - on ne tue jamais le vérificateur
            pass
        await asyncio.sleep(period)


async def stats_watch(app: FastAPI) -> None:
    """Nombre d'objets et taille de N2, N3 (N1 : compté par le vérificateur) ; versions de N1."""
    st = S(app)
    rounds = 0
    while True:
        for node in ("n2", "n3"):
            try:
                count, size = await in_io(app, _list_stats, app.state.minio[node])
                st.stats[node].update(object_count=count, size_bytes=size)
            except Exception:  # noqa: BLE001
                pass
        if rounds % 6 == 0:
            try:
                st.stats["n1"]["version_count"] = await in_io(app, _count_versions, app.state.minio["n1"])
            except Exception:  # noqa: BLE001
                pass
            for node in ("n2", "n3"):
                try:
                    config = await in_io(app, app.state.minio[node].get_object_lock_config, BUCKET)
                    st.lock_mode[node] = config.mode
                except Exception:  # noqa: BLE001
                    pass
        rounds += 1
        await asyncio.sleep(10)


# --- démarrage --------------------------------------------------------------------------------

async def seed_counters(app: FastAPI) -> None:
    """Après un redémarrage, les compteurs repartent de ce que la base contient (déclaré = constaté)."""
    async with app.state.db.connection() as conn:
        cur = await conn.execute("SELECT cause, count(*) FROM rejections GROUP BY cause")
        rejected = 0
        for cause, n in await cur.fetchall():
            metrics.rejections.labels(cause=cause).inc(n)
            rejected += n
        metrics.batches.labels(result="rejected").inc(rejected)
        cur = await conn.execute("SELECT count(*), coalesce(sum(event_count), 0) FROM custody")
        batches, events = await cur.fetchone()
        metrics.batches.labels(result="accepted").inc(batches)
        metrics.logs_accepted.inc(events)
        metrics.logs_received.inc(events)
        cur = await conn.execute("SELECT action, result, count(*) FROM audit_log GROUP BY action, result")
        for action, result, n in await cur.fetchall():
            metrics.audit_entries.labels(action=action, result=result).inc(n)
        cur = await conn.execute("SELECT count(*) FROM integrity_incidents")
        metrics.integrity_incidents.inc((await cur.fetchone())[0])
        cur = await conn.execute("SELECT count(*) FROM erasure_proofs")
        metrics.privacy_erasure.labels(result="success").inc((await cur.fetchone())[0])


async def initialise(app: FastAPI) -> None:
    st = S(app)
    while True:
        try:
            async with app.state.db.connection(timeout=5) as conn:
                cur = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
                row = await cur.fetchone()
                st.chain_head = row[0] if row else hklib.GENESIS_HASH
                cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                row = await cur.fetchone()
                st.audit_head = row[0] if row else hklib.GENESIS_HASH
            await seed_counters(app)
            await recover_pending(app)
            await verify_chains(app, full=True)
            break
        except Exception:  # noqa: BLE001 - base pas encore prête
            await asyncio.sleep(1)
    st.ready.set()
    for task in (verifier(app), stats_watch(app), *(replicator(app, n) for n in NODES)):
        app.state.tasks.append(asyncio.create_task(task))


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.hk = State(settings)
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=4, max_size=20, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {node: minio_client(MINIO_HOSTS[node], settings) for node in NODES}
    _init_label_sets()
    app.state.tasks = [asyncio.create_task(t) for t in (
        storage_watch(app), db_watch(app), pow_ticker(app), rejection_flusher(app), storage_flusher(app))]
    app.state.tasks.append(asyncio.create_task(initialise(app)))
    yield
    for task in app.state.tasks:
        task.cancel()
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance - syna-pticx", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    return await ingest(request.app, request)


# --- routes de lecture : stockage et intégrité ------------------------------------------------

@app.get("/storage/status")
async def storage_status(request: Request):
    st = S(request.app)
    nodes = {}
    for node in NODES:
        lag = metrics.replication_lag.labels(node=node)._value.get()  # noqa: SLF001 - valeur exposée sur /metrics
        last = st.last_sync[node]
        worm = node in ("n2", "n3")
        nodes[node] = {
            "healthy": st.node_up[node],
            "object_count": int(st.stats[node]["object_count"]),
            "size_bytes": int(st.stats[node]["size_bytes"]),
            "replication_lag_seconds": float(lag),
            "pending_objects": len(st.pending[node]),
            "last_sync_at": iso(datetime.fromtimestamp(last, timezone.utc)) if last else None,
            "object_lock_mode": (st.lock_mode[node] or "COMPLIANCE") if worm else None,
            "retention_until": iso(utc_now() + timedelta(days=st.settings.worm_retention_days)) if worm else None,
        }
        if node == "n1" and st.stats["n1"]["version_count"] is not None:
            nodes[node]["version_count"] = int(st.stats["n1"]["version_count"])
    return {"timestamp": iso(utc_now()), "nodes": nodes}


@app.get("/integrity/status")
async def integrity_status(request: Request):
    st = S(request.app)
    async with request.app.state.db.connection() as conn:
        cur = await conn.execute("SELECT status, count(*) FROM integrity_incidents GROUP BY status")
        by_status = {status: n for status, n in await cur.fetchall()}
        cur = await conn.execute(
            "SELECT id, detected_at, batch_id::text, node, object_key, expected_sha256, found_sha256, status, resolved_at"
            " FROM integrity_incidents ORDER BY id DESC LIMIT 10")
        recent = [{"id": r[0], "detected_at": iso(r[1]), "batch_id": r[2], "node": r[3], "object_key": r[4],
                   "expected_sha256": r[5], "found_sha256": r[6], "status": r[7], "resolved_at": iso(r[8])}
                  for r in await cur.fetchall()]
        cur = await conn.execute("SELECT integrity_status, count(*) FROM custody GROUP BY integrity_status")
        links = {status: n for status, n in await cur.fetchall()}
    last = st.last_verification
    return {
        "timestamp": iso(utc_now()),
        "last_verification_at": iso(datetime.fromtimestamp(last, timezone.utc)) if last else None,
        "last_verification_age_seconds": round(time.time() - last, 2) if last else None,
        "interval_seconds": max(2.0, min(float(st.settings.integrity_interval_s), 10.0) / 2),
        "last_pass": st.last_pass,
        "reference": "custody.storage.object.sha256 (jamais N1)",
        "incidents": {"open": by_status.get("open", 0), "restored": by_status.get("restored", 0),
                      "failed": by_status.get("failed", 0), "total": sum(by_status.values())},
        "restorations_total": by_status.get("restored", 0),
        "custody_links_by_status": links,
        "chain_valid": dict(st.chain_ok),
        "recent_incidents": recent,
    }


def _bearer_ok(request: Request) -> bool:
    expected = S(request.app).settings.jury_token
    header = request.headers.get("authorization", "")
    return bool(expected) and header.startswith("Bearer ") and hmac.compare_digest(header[7:].strip(), expected)


def _approvals_ok(request: Request) -> bool:
    settings = S(request.app).settings
    a = request.headers.get("x-hk-approval-a", "")
    b = request.headers.get("x-hk-approval-b", "")
    return (bool(settings.approval_a) and bool(settings.approval_b) and hmac.compare_digest(a, settings.approval_a)
            and hmac.compare_digest(b, settings.approval_b))


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    if not _bearer_ok(request):
        await audit(request.app, "integrity_verify", "denied", details={"why": "bearer"})
        return JSONResponse({"detail": "jeton Bearer du jury requis"}, status_code=403)
    result = await verify_pass(request.app)
    await audit(request.app, "integrity_verify", "allowed", role="jury",
                details={"objects_checked": result.get("objects_checked"), "corrupt": result.get("corrupt")})
    return {"status": "done", **result, "chain_valid": dict(S(request.app).chain_ok)}


# --- partie 5 : recherche forensique ----------------------------------------------------------

async def _deny(app: FastAPI, reason: str, code: int, role, case_id, why_text, detail: str) -> JSONResponse:
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    action = "export" if reason == "export" else "forensic_denied"
    await audit(app, action, "denied", role=role or None, case_id=case_id or None,
                reason=(why_text or None), details={"denial": reason})
    return JSONResponse({"detail": detail, "denial": reason}, status_code=code)


def _masked_content(row: dict) -> str:
    return json.dumps({
        "timestamp": row["event_ts"], "source_type": row["source_type"], "source_node": row["source_node"],
        "action": row["action"], "status": row["status"], "event_type": row["event_type"],
        "src_ip": f"pseudo:{row['src']}", "dst_ip": f"pseudo:{row['dst']}", "subject": f"pseudo:{row['subject']}",
        "actor": f"pseudo:{row['actor']}", "free_text": row["content"]}, ensure_ascii=False, sort_keys=True)


async def _archived_object(app: FastAPI, key: str, sha: str) -> dict | None:
    for node in ("n1", "n2", "n3"):
        try:
            data = await in_io(app, _get, app.state.minio[node], key)
        except Exception:  # noqa: BLE001
            continue
        if hashlib.sha256(data).hexdigest() == sha:
            return json.loads(data)
    return None


@app.get("/forensics/search")
async def forensics_search(request: Request):
    app_ = request.app
    st = S(app_)
    role = request.headers.get("x-hk-role", "").strip()
    case_id = request.headers.get("x-hk-case-id", "").strip()
    reason = request.headers.get("x-hk-reason", "").strip()
    if role != "investigator":
        return await _deny(app_, "role", 403, role, case_id, reason, "rôle investigator requis (X-HK-Role)")
    if not case_id or len(case_id) > 128:
        return await _deny(app_, "case", 403, role, case_id, reason, "numéro de dossier requis (X-HK-Case-ID)")
    if not 20 <= len(reason) <= 300:
        return await _deny(app_, "reason", 403, role, case_id, reason, "justification de 20 à 300 caractères (X-HK-Reason)")
    q = (request.query_params.get("q") or "").strip()
    try:
        limit = int(request.query_params.get("limit", "20"))
        page = int(request.query_params.get("page", "1"))
    except ValueError:
        return JSONResponse({"detail": "limit et page sont des entiers"}, status_code=422)
    if limit > FORENSIC_PAGE_MAX or page * limit > FORENSIC_DEEP_MAX or q in ("*", "%", "all"):
        return await _deny(app_, "export", 403, role, case_id, reason,
                           f"export massif refusé : {FORENSIC_PAGE_MAX} résultats par page, {FORENSIC_DEEP_MAX} au total")
    if not q or len(q) > 128 or limit < 1 or page < 1:
        return JSONResponse({"detail": "paramètre q requis (log_id, batch_id, IP pseudonymisée ou hash)"}, status_code=422)
    usage = st.case_usage[case_id]
    now = time.monotonic()
    while usage and now - usage[0][0] > 60:
        usage.popleft()
    if len(usage) >= FORENSIC_RATE_REQUESTS or sum(n for _, n in usage) >= FORENSIC_RATE_RESULTS:
        return await _deny(app_, "export", 429, role, case_id, reason,
                           f"trop d'accès pour ce dossier : {FORENSIC_RATE_REQUESTS} requêtes ou "
                           f"{FORENSIC_RATE_RESULTS} résultats par minute")

    # type de requête (la valeur brute n'est jamais écrite dans l'audit)
    if is_uuid(q):
        kind, where, args = "uuid", "(e.log_id = %s::uuid OR e.batch_id = %s::uuid)", (q, q)
    elif len(q) == 64 and all(c in "0123456789abcdef" for c in q.lower()):
        kind = "hash"
        where = ("(e.leaf_hash = %s OR e.batch_id IN (SELECT batch_id FROM custody WHERE payload_hash = %s"
                 " OR merkle_root = %s OR current_hash = %s))")
        args = (q.lower(),) * 4
    else:
        pseudo = q.lower() if len(q) == 16 and all(c in "0123456789abcdef" for c in q.lower()) else st.pseudo(q)
        kind = "pseudonym"
        where = "(e.src_ip_pseudo = %s OR e.dst_ip_pseudo = %s OR e.subject_pseudo = %s OR e.actor_pseudo = %s)"
        args = (pseudo,) * 4
    decrypt_asked = bool(request.headers.get("x-hk-approval-a") or request.headers.get("x-hk-approval-b"))
    decrypt = decrypt_asked and _approvals_ok(request)

    async with app_.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT e.log_id::text, e.batch_id::text, e.event_ts, e.source_type, e.source_node, e.src_ip_pseudo,"
            " e.dst_ip_pseudo, e.subject_pseudo, e.actor_pseudo, e.action, e.status, e.event_type, e.content_masked,"
            " e.leaf_index, e.leaf_hash FROM events e WHERE " + where +
            " ORDER BY e.received_at DESC, e.leaf_index LIMIT %s OFFSET %s", (*args, limit + 1, (page - 1) * limit))
        rows = await cur.fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        batches: dict[str, dict] = {}
        for batch_id in {r[1] for r in rows}:
            cur = await conn.execute(
                "SELECT c.seq, c.source_module, c.received_at, c.payload_hash, c.merkle_root, c.created_at, c.pow_nonce,"
                " c.pow_difficulty, c.previous_hash, c.current_hash, c.signature_valid, c.integrity_status, c.storage,"
                " (SELECT p.current_hash FROM custody p WHERE p.seq < c.seq ORDER BY p.seq DESC LIMIT 1)"
                " FROM custody c WHERE c.batch_id = %s", (batch_id,))
            c = await cur.fetchone()
            cur = await conn.execute("SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index", (batch_id,))
            leaves = [bytes.fromhex(x[0]) for x in await cur.fetchall()]
            batches[batch_id] = {"custody": c, "leaves": leaves}
        subjects = {r[7] for r in rows}
        cur = await conn.execute(
            "SELECT subject_pseudo FROM subject_keys WHERE subject_pseudo = ANY(%s) AND destroyed_at IS NOT NULL",
            (list(subjects),))
        erased = {x[0] for x in await cur.fetchall()}

    results = []
    objects: dict[str, dict | None] = {}
    for r in rows:
        log_id, batch_id = r[0], r[1]
        info = batches[batch_id]
        c = info["custody"]
        if c is None:
            continue
        (_seq, source_module, received_at, payload, root, created, nonce, difficulty, previous, current,
         signature_valid, integrity, storage, prev_current) = c
        link_ok = (hklib.custody_hash(previous, batch_id, payload, root, created, source_module, nonce, difficulty)
                   == current and previous == (prev_current or hklib.GENESIS_HASH))
        leaves = info["leaves"]
        siblings = hklib.merkle_proof(leaves, r[13]) if len(leaves) > r[13] else []
        row = {"event_ts": iso(r[2]), "source_type": r[3], "source_node": r[4], "src": r[5], "dst": r[6],
               "subject": r[7], "actor": r[8], "action": r[9], "status": r[10], "event_type": r[11], "content": r[12]}
        content = _masked_content(row)
        state = "masked"
        if decrypt:
            if r[7] in erased:
                state = "erased"
            else:
                obj = storage.get("object", {})
                if batch_id not in objects:
                    objects[batch_id] = await _archived_object(app_, obj.get("key"), obj.get("sha256"))
                document = objects[batch_id]
                event = next((e for e in (document or {}).get("events", []) if e["log_id"] == log_id), None)
                key = st.subject_keys.get(r[7])
                if key is None and r[7] not in st.subject_keys:
                    key = (await subject_data_keys(app_, {r[7]})).get(r[7])
                if event and event.get("personal") and key:
                    try:
                        clear = decrypt_personal(key, log_id, event["personal"])
                        content = json.dumps({**json.loads(content), **clear}, ensure_ascii=False, sort_keys=True)
                        state = "decrypted"
                    except Exception:  # noqa: BLE001 - clé détruite entre-temps
                        state = "erased"
                else:
                    state = "erased"
        results.append({
            "query": q,
            "log": {"log_id": log_id, "content": content, "content_state": state},
            "merkle_proof": {"leaf_hash": r[14], "siblings": siblings, "root": root,
                             "valid": hklib.verify_merkle_proof(r[14], siblings, root)},
            "custody": {"batch_id": batch_id, "source_module": source_module, "received_at": iso(received_at),
                        "storage_nodes": [n for n in NODES if n in storage], "chain_valid": link_ok and st.chain_ok["custody"],
                        "signature_valid": bool(signature_valid),
                        "integrity_status": integrity,
                        "created_at": created, "payload_hash": payload, "current_hash": current, "previous_hash": previous}})
    usage.append((now, len(results)))
    metrics.forensic_access.labels(result="allowed").inc()
    await audit(app_, "forensic_search", "allowed", role=role, case_id=case_id, reason=reason,
                details={"query_type": kind, "query_ref": st.pseudo("q|" + q), "results": len(results), "page": page})
    if decrypt_asked:
        if decrypt:
            await audit(app_, "forensic_decrypt", "allowed", role=role, case_id=case_id, reason=reason,
                        details={"results": sum(1 for x in results if x["log"]["content_state"] == "decrypted")})
        else:
            metrics.forensic_denials.labels(reason="approval").inc()
            await audit(app_, "forensic_decrypt", "denied", role=role, case_id=case_id, reason=reason,
                        details={"denial": "approval"})
    body: dict[str, Any] = {"query": q, "page": page, "limit": limit, "has_more": has_more, "count": len(results),
                            "decrypted": decrypt, "results": results}
    if results:
        body.update(log=results[0]["log"], merkle_proof=results[0]["merkle_proof"], custody=results[0]["custody"])
        return body
    return JSONResponse({**body, "detail": "aucun résultat (la base Hot garde 24 h)"}, status_code=404)


# --- partie 5 : crypto-effacement -----------------------------------------------------------------

@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    app_ = request.app
    st = S(app_)
    subject = st.pseudo(subject_id)
    if not _bearer_ok(request) or not _approvals_ok(request):
        metrics.privacy_erasure.labels(result="failed").inc()
        await audit(app_, "erase", "denied", role=request.headers.get("x-hk-role") or None,
                    details={"subject_pseudo": subject, "denial": "bearer" if not _bearer_ok(request) else "approval"})
        return JSONResponse({"detail": "jeton Bearer du jury et deux approbations requis"}, status_code=403)
    async with st.keys_lock:
        async with app_.state.db.connection() as conn:
            cur = await conn.execute("SELECT erased_at, key_ref FROM erasure_proofs WHERE subject_pseudo = %s", (subject,))
            already = await cur.fetchone()
            if already:
                st.subject_keys[subject] = None
                return {"subject_pseudo": subject, "erased": True, "already_erased": True,
                        "erased_at": iso(already[0]), "key_ref": already[1]}
            cur = await conn.execute("SELECT wrapped_key FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE", (subject,))
            row = await cur.fetchone()
            key_ref = hashlib.sha256(bytes(row[0])).hexdigest()[:16] if row and row[0] is not None else "aucune-cle"
            await conn.execute(
                "INSERT INTO subject_keys (subject_pseudo, wrapped_key, destroyed_at) VALUES (%s, NULL, now())"
                " ON CONFLICT (subject_pseudo) DO UPDATE SET wrapped_key = NULL, destroyed_at = now()", (subject,))
            cur = await conn.execute(
                "INSERT INTO erasure_proofs (subject_pseudo, key_ref) VALUES (%s, %s) RETURNING id, erased_at",
                (subject, key_ref))
            proof_id, erased_at = await cur.fetchone()
            await conn.commit()
        st.subject_keys[subject] = None
    audit_ref = await audit(app_, "erase", "success", role="jury",
                            details={"subject_pseudo": subject, "key_ref": key_ref, "proof_id": proof_id})
    async with app_.state.db.connection() as conn:
        await conn.execute("UPDATE erasure_proofs SET audit_hash = %s WHERE id = %s", (audit_ref, proof_id))
    metrics.privacy_erasure.labels(result="success").inc()
    return {"subject_pseudo": subject, "erased": True, "already_erased": False, "erased_at": iso(erased_at),
            "key_ref": key_ref, "proof_id": proof_id, "audit_hash": audit_ref,
            "untouched": "objets WORM, empreintes et chaîne de garde inchangés"}


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    subject = S(request.app).pseudo(subject_id)
    async with request.app.state.db.connection() as conn:
        cur = await conn.execute("SELECT erased_at, key_ref, audit_hash FROM erasure_proofs WHERE subject_pseudo = %s",
                                 (subject,))
        row = await cur.fetchone()
    if row:
        return {"subject_pseudo": subject, "erased": True, "erased_at": iso(row[0]), "key_ref": row[1],
                "audit_hash": row[2]}
    return {"subject_pseudo": subject, "erased": False, "erased_at": None}


@app.get("/audit/access")
async def audit_access(request: Request):
    app_ = request.app
    role = request.headers.get("x-hk-role", "").strip()
    if role != "investigator":
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="role").inc()
        await audit(app_, "audit_read", "denied", role=role or None, details={"denial": "role"})
        return JSONResponse({"detail": "rôle investigator requis (X-HK-Role)"}, status_code=403)
    params = request.query_params
    try:
        limit = min(int(params.get("limit", "50")), 100)
        page = max(int(params.get("page", "1")), 1)
    except ValueError:
        return JSONResponse({"detail": "limit et page sont des entiers"}, status_code=422)
    clauses, args = [], []
    for name in ("action", "result", "case_id"):
        if params.get(name):
            clauses.append(f"{name} = %s")
            args.append(params[name])
    for name, op in (("since", ">="), ("until", "<=")):
        if params.get(name):
            when = parse_datetime(params[name])
            if when is None:
                return JSONResponse({"detail": f"{name} : date ISO-8601 avec fuseau"}, status_code=422)
            clauses.append(f"at {op} %s")
            args.append(when)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    async with app_.state.db.connection() as conn:
        cur = await conn.execute(
            "SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash FROM audit_log"
            + where + " ORDER BY seq DESC LIMIT %s OFFSET %s", (*args, limit + 1, (page - 1) * limit))
        rows = await cur.fetchall()
    entries = [{"seq": r[0], "at": iso(r[1]), "action": r[2], "role": r[3], "case_id": r[4], "reason": r[5],
                "result": r[6], "details": r[7], "previous_hash": r[8], "current_hash": r[9]} for r in rows[:limit]]
    await audit(app_, "audit_read", "allowed", role=role, case_id=request.headers.get("x-hk-case-id") or None,
                details={"returned": len(entries), "page": page})
    return {"page": page, "limit": limit, "has_more": len(rows) > limit, "chain_valid": S(app_).chain_ok["audit"],
            "entries": entries}
