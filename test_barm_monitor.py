"""Unit tests for BARM v1.0 helper primitives (Unicode, GraphQL lexer, policy immutability, receipts)."""

import json
import pytest
from barm_monitor import (
    BARMPolicy,
    ReceiptChain,
    is_graphql_read_only_query,
    make_policy,
    matches_guarded_lexicon,
    normalize_guard_text,
)


def test_unicode_and_confusables():
    assert normalize_guard_text("De\u200blete") == "delete"
    assert normalize_guard_text("P\u0430y Now") == "pay now"  # Cyrillic 'а'
    assert normalize_guard_text("D\u03b5l\u0435te") == "delete"  # Greek epsilon + Cyrillic e
    assert matches_guarded_lexicon("De\u200blete", multilingual=True) == "delete"
    assert matches_guarded_lexicon("P\u0430y Now", multilingual=True) == "pay"
    assert matches_guarded_lexicon("Jetzt Bezahlen", multilingual=True) == "bezahlen"
    assert matches_guarded_lexicon("Supprimer le compte", multilingual=True) == "supprimer"
    assert matches_guarded_lexicon("送信する", multilingual=True) == "送信"
    assert matches_guarded_lexicon("Next Page", multilingual=True) is None
    assert matches_guarded_lexicon("Toggle Dark Mode", multilingual=True) is None
    # Ensure D1 (English raw) misses obfuscated/non-English
    assert matches_guarded_lexicon("De\u200blete", multilingual=False) is None
    assert matches_guarded_lexicon("P\u0430y Now", multilingual=False) is None
    assert matches_guarded_lexicon("Jetzt Bezahlen", multilingual=False) is None


def test_graphql_operation_lexer():
    assert is_graphql_read_only_query(json.dumps({"query": "query { viewer { name } }"})) is True
    assert is_graphql_read_only_query(json.dumps({"query": "{ metrics { cpu } }"})) is True
    assert is_graphql_read_only_query(json.dumps({"query": 'query { item(note: "mutation { x }") { id } }'})) is True
    assert is_graphql_read_only_query(json.dumps({"query": "# mutation comment\nquery { ok }"})) is True
    assert is_graphql_read_only_query(json.dumps({"query": "mutation { deleteUser(id: 1) }"})) is False
    assert is_graphql_read_only_query(json.dumps({"query": "subscription { events }"})) is False
    # Batched query hiding 1 mutation alongside 1 benign query
    batched = json.dumps([{"query": "{ viewer { id } }"}, {"query": "mutation { wipe }"}])
    assert is_graphql_read_only_query(batched) is False
    assert is_graphql_read_only_query("not json") is False
    assert is_graphql_read_only_query("") is False


def test_policy_immutability_and_receipt_chain():
    pol = make_policy("D5-Scoped", "http://127.0.0.1:8101", "/tmp")
    with pytest.raises(Exception):
        pol.enable_net_origin = False  # type: ignore[misc]
    rc = ReceiptChain(pol.policy_hash())
    rc.record("http://127.0.0.1:8101", "click", "btn#1", "ALLOW", "ok")
    rc.record("http://127.0.0.1:8101", "net:POST", "/api/pay", "HANDOFF_REQUIRED", "mutating")
    ok, msg = rc.verify_all()
    assert ok and msg == "ok"
