"""Tests for ForensicSearchIndex (SQLite FTS5 full-text search, SHA-256 lookup, and facets)."""

from __future__ import annotations

from ipedpy.core.item import Item
from ipedpy.index.search_engine import ForensicSearchIndex


def test_forensic_search_index_fts5_and_facets() -> None:
    idx = ForensicSearchIndex(":memory:")

    item1 = Item(
        id=101,
        name="WA_Msg_1.txt",
        path="/msgstore.db/WA_Msg_1.txt",
        size=128,
        hash_sha256="a" * 64,
        content="Transferencia bancaria urgente a la cuenta offshore en Zurich",
    )
    item1.add_category("Chats/WhatsApp")
    item1.set_extra_attribute("whatsapp:sender", "573001112233@s.whatsapp.net")

    item2 = Item(
        id=102,
        name="TG_Msg_9.txt",
        path="/cache4.db/TG_Msg_9.txt",
        size=95,
        hash_sha256="b" * 64,
        content="Reunión confirmada en el aeropuerto mañana",
    )
    item2.add_category("Chats/Telegram")

    idx.index_batch([item1, item2])

    hits_offshore = idx.search("offshore AND Zurich")
    assert len(hits_offshore) == 1
    assert hits_offshore[0].item_id == 101

    hits_sender = idx.search("573001112233")
    assert len(hits_sender) == 1
    assert hits_sender[0].name == "WA_Msg_1.txt"

    sha_hits = idx.find_by_sha256("b" * 64)
    assert len(sha_hits) == 1
    assert sha_hits[0].item_id == 102

    facets = idx.get_category_facets()
    assert facets["Chats/WhatsApp"] == 1
    assert facets["Chats/Telegram"] == 1
    idx.close()
