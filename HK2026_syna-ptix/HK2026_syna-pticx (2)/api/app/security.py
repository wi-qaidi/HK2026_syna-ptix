"""Équipe syna-pticx : contrôles d'admission, nettoyage et chiffrement par sujet.

Fonctions pures (aucun accès réseau ni base) : elles sont testées dans api/tests/test_team.py.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- 1. structure (batch.schema.json et event.schema.json, sans bibliothèque externe) ---------

BATCH_FIELDS = ("batch_id", "created_at", "source_module", "public_key", "payload_hash", "signature",
                "pow_challenge", "pow_nonce", "pow_difficulty", "logs")
EVENT_FIELDS = ("log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip", "subject_id",
                "actor", "action", "status", "free_text", "event_type")
SOURCE_TYPES = frozenset(("http", "ssh", "db"))
EVENT_TYPES = frozenset(("normal", "ddos", "brute_force", "sqli", "secret_leak"))
_B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")


class Rejected(Exception):
    """Refus d'un lot : cause (étiquette de métrique) et code HTTP."""

    def __init__(self, cause: str, code: int, detail: str):
        super().__init__(detail)
        self.cause, self.code, self.detail = cause, code, detail


def parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _DATETIME.match(value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _text(value: Any, low: int, high: int) -> bool:
    return isinstance(value, str) and low <= len(value) <= high


def _event_error(event: Any) -> str | None:
    if not isinstance(event, dict):
        return "événement non objet"
    if len(event) != len(EVENT_FIELDS) or any(name not in event for name in EVENT_FIELDS):
        return "champs d'événement manquants ou en trop"
    if not isinstance(event["log_id"], str) or not _UUID.match(event["log_id"]):
        return "log_id"
    if parse_datetime(event["timestamp"]) is None:
        return "timestamp"
    if event["source_type"] not in SOURCE_TYPES:
        return "source_type"
    if not _text(event["source_node"], 1, 64):
        return "source_node"
    if not _text(event["src_ip"], 2, 45) or not _text(event["dst_ip"], 2, 45):
        return "ip"
    if not _text(event["subject_id"], 1, 128) or not _text(event["actor"], 1, 128):
        return "subject_id/actor"
    if not _text(event["action"], 1, 512):
        return "action"
    if not _is_int(event["status"]) or not 0 <= event["status"] <= 599:
        return "status"
    if not _text(event["free_text"], 0, 4096):
        return "free_text"
    if event["event_type"] not in EVENT_TYPES:
        return "event_type"
    return None


def check_structure(batch: Any) -> list[dict[str, Any]]:
    """Contrôle 1 : schéma exact de l'enveloppe et des événements, 1 à 500 événements."""
    if not isinstance(batch, dict):
        raise Rejected("structure", 422, "le lot doit être un objet JSON")
    if len(batch) != len(BATCH_FIELDS) or any(name not in batch for name in BATCH_FIELDS):
        raise Rejected("structure", 422, "champs d'enveloppe manquants ou en trop")
    if not isinstance(batch["batch_id"], str) or not _UUID.match(batch["batch_id"]):
        raise Rejected("structure", 422, "batch_id")
    if parse_datetime(batch["created_at"]) is None:
        raise Rejected("structure", 422, "created_at")
    if not _text(batch["source_module"], 1, 64):
        raise Rejected("structure", 422, "source_module")
    if not _text(batch["public_key"], 80, 1024) or not _B64.match(batch["public_key"]):
        raise Rejected("structure", 422, "public_key")
    if not isinstance(batch["payload_hash"], str) or not _HEX64.match(batch["payload_hash"]):
        raise Rejected("structure", 422, "payload_hash")
    if not _text(batch["signature"], 80, 256) or not _B64.match(batch["signature"]):
        raise Rejected("structure", 422, "signature")
    if not _text(batch["pow_challenge"], 8, 128):
        raise Rejected("structure", 422, "pow_challenge")
    if not _is_int(batch["pow_nonce"]) or batch["pow_nonce"] < 0:
        raise Rejected("structure", 422, "pow_nonce")
    if batch["pow_difficulty"] not in (6, 8) or not _is_int(batch["pow_difficulty"]):
        raise Rejected("structure", 422, "pow_difficulty")
    logs = batch["logs"]
    if not isinstance(logs, list) or not 1 <= len(logs) <= 500:
        raise Rejected("structure", 422, "logs : 1 à 500 événements")
    for index, event in enumerate(logs):
        error = _event_error(event)
        if error:
            raise Rejected("structure", 422, f"événement {index} : {error}")
    return logs


def canonical_parts(logs: list[dict[str, Any]]) -> tuple[list[bytes], bytes]:
    """Octets canoniques de chaque événement et du tableau entier (identiques à hklib.canonical_json)."""
    parts = [json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
             for e in logs]
    return parts, b"[" + b",".join(parts) + b"]"


# --- 2. masquage des secrets ----------------------------------------------------------------

# Chaque règle : (type pour hk_secret_redactions_total, motif, groupe à remplacer ou None = tout).
_V = r"[^\s;,&\"'<>\]\[)]+"   # une valeur de secret : jusqu'au prochain séparateur
_RULES: list[tuple[str, re.Pattern[str], int | None]] = [
    # clés privées PEM / OpenSSH (avec ou sans ligne de fin)
    ("key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)",
                       re.S | re.I), None),
    # cookies (en-têtes complets)
    ("cookie", re.compile(r"(?i)\b((?:set-)?cookie\s*[:=]\s*)([^\r\n]+)"), 2),
    # Authorization: Bearer|Basic|Token|Digest xxx, et « bearer xxx » isolé
    ("token", re.compile(r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token|digest|apikey)?\s*)(" + _V + r")"), 2),
    ("token", re.compile(r"(?i)\b((?:bearer|token)\s+)([A-Za-z0-9._~+/=-]{8,})"), 2),
    # jetons à forme reconnaissable
    ("token", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]+){0,2}"), None),
    ("token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,})"), None),
    ("key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}"), None),
    ("key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"), None),
    # identifiants dans une URL : scheme://user:motdepasse@hôte
    ("password", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)(@)"), 2),
    # clé = valeur (formes JSON, en-têtes, paramètres d'URL)
    ("key", re.compile(r"(?i)(\b(?:x-)?(?:api[_-]?key|apikey|access[_-]?key(?:[_-]?id)?|secret[_-]?access[_-]?key|"
                       r"secret[_-]?key|client[_-]?secret|private[_-]?key|signing[_-]?key|encryption[_-]?key|"
                       r"aws[_-]?secret[_-]?access[_-]?key)[\"']?\s*[:=]\s*[\"']?)(" + _V + r")"), 2),
    ("cookie", re.compile(r"(?i)(\b(?:session[_-]?id|sessionid|session|sid|phpsessid|jsessionid|connect\.sid|"
                          r"csrf[_-]?token|xsrf[_-]?token)[\"']?\s*[:=]\s*[\"']?)(" + _V + r")"), 2),
    ("token", re.compile(r"(?i)(\b(?:access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|api[_-]?token|"
                         r"bearer[_-]?token|token|jwt|otp|auth)[\"']?\s*[:=]\s*[\"']?)(" + _V + r")"), 2),
    ("password", re.compile(r"(?i)(\b(?:password|passwd|passwort|pass|pwd|passphrase|mot[ _-]?de[ _-]?passe|mdp|"
                            r"secret|credentials?)[\"']?\s*[:=]\s*[\"']?)(" + _V + r")"), 2),
    ("password", re.compile(r"(?i)(\b(?:password|passwd|pwd|mot de passe)\s+(?:is|was|est|était)\s+[\"']?)(" + _V + r")"), 2),
]
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6 = re.compile(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b")
_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")


# Pré-filtre : la plupart des textes ne contiennent aucun indice de secret ni de donnée directe.
_TRIGGER = re.compile(r"(?i)begin|cookie|author|bearer|token|eyj|gh[pousr]_|xox|glpat|akia|asia|[spr]k_|aiza|://|key|"
                      r"sess|sid|csrf|xsrf|jwt|otp|pass|pwd|mdp|mot de|secret|credential|auth")
_PERSONAL_TRIGGER = re.compile(r"@|\d\.\d|:[0-9a-fA-F]")
_CACHE: dict[tuple[str, int], tuple[str, dict[str, int]]] = {}
_CACHE_MAX = 50_000


def _redact(text: str, pseudo) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    if _TRIGGER.search(text):
        for kind, pattern, group in _RULES:
            def repl(match: re.Match[str], kind: str = kind, group: int | None = group) -> str:
                value = match.group(group) if group else match.group(0)
                if value.startswith("[REDACTED:"):
                    return match.group(0)
                counts[kind] = counts.get(kind, 0) + 1
                if group is None:
                    return f"[REDACTED:{kind}]"
                start, end = match.span(group)
                base = match.start(0)
                whole = match.group(0)
                return whole[:start - base] + f"[REDACTED:{kind}]" + whole[end - base:]
            text = pattern.sub(repl, text)
    if _PERSONAL_TRIGGER.search(text):
        text = _EMAIL.sub(lambda m: f"[EMAIL:{pseudo(m.group(0).lower())}]", text)
        text = _IPV4.sub(lambda m: f"[IP:{pseudo(m.group(0))}]", text)
        text = _IPV6.sub(lambda m: f"[IP:{pseudo(m.group(0).lower())}]", text)
    return text, counts


def redact(text: str, pseudo) -> tuple[str, dict[str, int]]:
    """Remplace secrets puis données personnelles directes. Retourne (texte masqué, compte par type).

    Résultat mis en cache par texte (les journaux se répètent beaucoup) ; le compte est rejoué à chaque occurrence.
    """
    if not text:
        return text, {}
    key = (text, id(pseudo))
    found = _CACHE.get(key)
    if found is None:
        found = _redact(text, pseudo)
        if len(_CACHE) >= _CACHE_MAX:
            _CACHE.clear()
        _CACHE[key] = found
    return found


# --- 3. pseudonymes et chiffrement par sujet ------------------------------------------------

class Pseudonymizer:
    """HMAC-SHA256(HK_HMAC_KEY, valeur) tronqué à 16 caractères, avec cache borné."""

    def __init__(self, key: str, size: int = 200_000):
        self._key = key.encode("utf-8")
        self._cache: dict[str, str] = {}
        self._size = size

    def __call__(self, value: str) -> str:
        found = self._cache.get(value)
        if found is None:
            found = hmac.new(self._key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
            if len(self._cache) >= self._size:
                self._cache.clear()
            self._cache[value] = found
        return found


class KeyWrapper:
    """Clé maîtresse (KEK) dérivée de HK_MASTER_KEY ; enveloppe les clés de données des sujets."""

    def __init__(self, master_key: str):
        kek = hashlib.sha256(b"hk2026-kek|" + master_key.encode("utf-8")).digest()
        self._aead = AESGCM(kek)

    def wrap(self, subject_pseudo: str, data_key: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, data_key, subject_pseudo.encode("ascii"))

    def unwrap(self, subject_pseudo: str, wrapped: bytes) -> bytes:
        return self._aead.decrypt(wrapped[:12], wrapped[12:], subject_pseudo.encode("ascii"))


def encrypt_personal(data_key: bytes | AESGCM, log_id: str, personal: dict[str, Any]) -> dict[str, str]:
    nonce = os.urandom(12)
    plaintext = json.dumps(personal, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    aead = data_key if isinstance(data_key, AESGCM) else AESGCM(data_key)
    ciphertext = aead.encrypt(nonce, plaintext, log_id.encode("ascii"))
    return {"alg": "AES-256-GCM", "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ciphertext).decode()}


def decrypt_personal(data_key: bytes, log_id: str, sealed: dict[str, str]) -> dict[str, Any]:
    plaintext = AESGCM(data_key).decrypt(base64.b64decode(sealed["nonce"]), base64.b64decode(sealed["ct"]),
                                         log_id.encode("ascii"))
    return json.loads(plaintext)


def new_data_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except (ValueError, AttributeError, TypeError):
        return False
