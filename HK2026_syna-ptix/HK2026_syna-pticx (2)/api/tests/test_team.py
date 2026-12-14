"""Tests de l'équipe syna-pticx : contrôle de structure, masquage des secrets, chiffrement par sujet.

    python -m pytest api/tests -q
"""

import copy
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib  # noqa: E402
from app.security import (KeyWrapper, Pseudonymizer, Rejected, canonical_parts, check_structure,  # noqa: E402
                          decrypt_personal, encrypt_personal, new_data_key, redact)

PSEUDO = Pseudonymizer("cle-de-test")
# Détecteur du jury (monitoring/exporters/postgres-queries.yaml, hk_db_secret_scan) : doit rester muet.
JURY_SCAN = re.compile(r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*[^\s\[]"
                       r"|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.I)

SECRETS = [
    ("debug: Authorization: Bearer HKDEV-token-1-eyJhbGciOiJIUzI1NiJ9", "token"),
    ("login failed for admin password=HKDEV-pass-1!", "password"),
    ("upstream error, Cookie: session_id=HKDEV-cookie-1; Path=/; HttpOnly", "cookie"),
    ("config dump api_key=HKDEV-apikey-1-sk_test_51Hx", "key"),
    ("stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-1 -----END PRIVATE KEY-----", "key"),
    ('{"password": "HKDEV-json-pass"}', "password"),
    ("PASSWD : HKDEV-upper", "password"),
    ("x-api-key: HKDEV-header-key", "key"),
    ("aws AKIAABCDEFGHIJKLMNOP secret", "key"),
    ("url postgres://admin:HKDEV-url-pass@db:5432/x", "password"),
    ("token=HKDEV-tok-param&x=1", "token"),
    ("sessionid=HKDEV-sess; other", "cookie"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.HKDEVsig", "token"),
    ("-----BEGIN RSA PRIVATE KEY-----\nHKDEV-multi\nline\n-----END RSA PRIVATE KEY-----", "key"),
    ("mot de passe = HKDEV-fr", "password"),
    ("client_secret: HKDEV-client", "key"),
]


@pytest.mark.parametrize("text,kind", SECRETS)
def test_secret_masked(text, kind):
    masked, counts = redact(text, PSEUDO)
    assert "HKDEV" not in masked, masked
    assert not JURY_SCAN.search(masked), masked
    assert counts.get(kind, 0) >= 1, (counts, masked)


def test_plain_text_unchanged():
    for text in ("Opération locale terminée", "Motif SQL suspect détecté: UNION SELECT", "Rafale de requêtes anormale"):
        assert redact(text, PSEUDO) == (text, {})


def test_ip_and_email_in_free_text_are_pseudonymised():
    masked, _ = redact("connexion de 198.51.100.7 pour alice@example.org", PSEUDO)
    assert "198.51.100.7" not in masked and "alice@example.org" not in masked
    assert "[IP:" in masked and "[EMAIL:" in masked


def _event(**over):
    event = {"log_id": "6f1d1b1e-1111-4222-8333-444455556666", "timestamp": "2026-01-01T12:00:00Z",
             "source_type": "http", "source_node": "node-01", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.2",
             "subject_id": "subject-001", "actor": "user-001", "action": "read", "status": 200,
             "free_text": "ok", "event_type": "normal"}
    event.update(over)
    return event


def _batch(**over):
    logs = [_event()]
    batch = {"batch_id": "6f1d1b1e-1111-4222-8333-444455556667", "created_at": "2026-01-01T12:00:00Z",
             "source_module": "gen", "public_key": "A" * 120, "payload_hash": hklib.payload_hash(logs),
             "signature": "B" * 96, "pow_challenge": "challenge-1", "pow_nonce": 1, "pow_difficulty": 6, "logs": logs}
    batch.update(over)
    return batch


def test_structure_ok():
    assert len(check_structure(_batch())) == 1


@pytest.mark.parametrize("change", [
    {"extra": 1}, {"batch_id": "pas-un-uuid"}, {"created_at": "hier"}, {"pow_difficulty": 7},
    {"pow_nonce": -1}, {"pow_nonce": True}, {"logs": []}, {"logs": [_event()] * 501},
    {"logs": [_event(status="200")]}, {"logs": [_event(source_type="ftp")]}, {"logs": [{**_event(), "x": 1}]},
    {"payload_hash": "ABC"}, {"public_key": "ééé" * 40},
])
def test_structure_rejected(change):
    with pytest.raises(Rejected) as err:
        check_structure(_batch(**change))
    assert (err.value.cause, err.value.code) == ("structure", 422)


def test_canonical_parts_match_hklib():
    logs = [_event(free_text="accents éà"), _event(status=500)]
    _, whole = canonical_parts(logs)
    assert whole == hklib.canonical_json(logs)


def test_subject_encryption_and_erasure():
    wrapper = KeyWrapper("maitre")
    key = new_data_key()
    wrapped = wrapper.wrap("abcd", key)
    assert wrapper.unwrap("abcd", wrapped) == key
    sealed = encrypt_personal(key, "log-1", {"src_ip": "198.51.100.1"})
    assert "198.51.100.1" not in str(sealed)
    assert decrypt_personal(key, "log-1", sealed) == {"src_ip": "198.51.100.1"}
    with pytest.raises(Exception):
        decrypt_personal(new_data_key(), "log-1", sealed)   # clé détruite : plus personne ne lit
    with pytest.raises(Exception):
        KeyWrapper("autre").unwrap("abcd", wrapped)


def test_pseudonym_is_hmac_not_sha256():
    assert PSEUDO("198.51.100.1") == hklib.pseudonym("cle-de-test", "198.51.100.1")
    assert PSEUDO("198.51.100.1") != hklib.sha256_hex(b"198.51.100.1")[:16]


def test_tampered_copy_is_rejected_by_hash_order():
    logs = [_event()]
    batch = _batch(logs=copy.deepcopy(logs))
    batch["logs"][0]["status"] = 500
    _, whole = canonical_parts(batch["logs"])
    assert hklib.sha256_hex(whole) != batch["payload_hash"]
