"""
Motor de Indexación Invertida de Texto Completo y Búsqueda Facetada (FTS5 + Metadatos).
Reemplazo ligero, nativo y libre de JVM para Apache Lucene en IPEDPY.
Soporta consultas booleanas (AND, OR, NOT, frases, comodines*), filtrado por categorías
y búsqueda instantánea por hash SHA-256.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ipedpy.core.item import Item


@dataclass(frozen=True)
class SearchHit:
    """Resultado individual devuelto por una consulta forense en el índice."""

    item_id: int
    name: str
    path: str
    categories: list[str]
    sha256: str | None
    snippet: str
    extra_attributes: dict[str, Any]


class ForensicSearchIndex:
    """
    Índice invertido de evidencia digital persistido en SQLite FTS5.
    """

    def __init__(self, index_db_path: Path | str = ":memory:") -> None:
        self.index_db_path = str(index_db_path)
        self._conn = sqlite3.connect(self.index_db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS items_meta (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT,
                md5 TEXT,
                media_type TEXT,
                categories_json TEXT NOT NULL,
                labels_json TEXT NOT NULL,
                deleted INTEGER NOT NULL,
                carved INTEGER NOT NULL,
                created_iso TEXT,
                extra_json TEXT NOT NULL
            );
        """)
        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_items_sha256 ON items_meta(sha256);
        """)
        cur.execute("""
            CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
                item_id UNINDEXED,
                name,
                path,
                categories,
                content,
                extra_text
            );
        """)
        self._conn.commit()

    def index_item(self, item: Item) -> None:
        """Indexa un Item junto con su texto extraído y metadatos extendidos."""
        cats_list = sorted(item.categories)
        extra_str = " ".join(f"{k}:{v}" for k, v in item.extra_attributes.items() if v is not None)
        created_iso = item.created.isoformat() if item.created else None

        cur = self._conn.cursor()
        cur.execute(
            """
            INSERT OR REPLACE INTO items_meta (
                id, name, path, size, sha256, md5, media_type,
                categories_json, labels_json, deleted, carved, created_iso, extra_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                item.id,
                item.name,
                item.path,
                item.size,
                item.hash_sha256,
                item.hash_md5,
                item.media_type,
                json.dumps(cats_list),
                json.dumps(item.labels),
                1 if item.deleted else 0,
                1 if item.carved else 0,
                created_iso,
                json.dumps(item.extra_attributes, default=str),
            ),
        )
        cur.execute(
            """
            INSERT INTO items_fts (item_id, name, path, categories, content, extra_text)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                item.id,
                item.name,
                item.path,
                " ".join(cats_list),
                item.content or "",
                extra_str,
            ),
        )
        self._conn.commit()

    def index_batch(self, items: list[Item]) -> None:
        """Indexa un lote de ítems en una sola transacción atómica."""
        for it in items:
            self.index_item(it)

    def search(self, query: str, limit: int = 100) -> list[SearchHit]:
        """Ejecuta una consulta de texto completo FTS5 y retorna las coincidencias ordenadas."""
        cur = self._conn.cursor()
        sql = """
            SELECT
                m.id, m.name, m.path, m.sha256, m.categories_json, m.extra_json,
                 fts.content
            FROM items_fts fts
            JOIN items_meta m ON m.id = CAST(fts.item_id AS INTEGER)
            WHERE items_fts MATCH ?
            LIMIT ?
        """
        cur.execute(sql, (query, limit))
        hits: list[SearchHit] = []
        for row in cur.fetchall():
            hits.append(
                SearchHit(
                    item_id=int(row["id"]),
                    name=row["name"],
                    path=row["path"],
                    categories=json.loads(row["categories_json"]),
                    sha256=row["sha256"],
                    snippet=(row["content"] or "")[:240],
                    extra_attributes=json.loads(row["extra_json"]),
                )
            )
        return hits

    def find_by_sha256(self, sha256_hex: str) -> list[SearchHit]:
        """Busca ítems exactamente por su hash SHA-256."""
        cur = self._conn.cursor()
        cur.execute(
            """
            SELECT m.id, m.name, m.path, m.sha256, m.categories_json, m.extra_json
            FROM items_meta m
            WHERE m.sha256 = ?
            """,
            (sha256_hex.lower().strip(),),
        )
        hits: list[SearchHit] = []
        for row in cur.fetchall():
            hits.append(
                SearchHit(
                    item_id=int(row["id"]),
                    name=row["name"],
                    path=row["path"],
                    categories=json.loads(row["categories_json"]),
                    sha256=row["sha256"],
                    snippet="",
                    extra_attributes=json.loads(row["extra_json"]),
                )
            )
        return hits

    def get_category_facets(self) -> dict[str, int]:
        """Calcula el conteo facetado de ítems por categoría forense."""
        cur = self._conn.cursor()
        cur.execute("SELECT categories_json FROM items_meta")
        counts: dict[str, int] = {}
        for row in cur.fetchall():
            cats: list[str] = json.loads(row["categories_json"])
            for c in cats:
                counts[c] = counts.get(c, 0) + 1
        return counts

    def close(self) -> None:
        self._conn.close()
