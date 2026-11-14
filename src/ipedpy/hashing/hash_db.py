"""
Base de Datos Forense de Hashes Conocidos (NIST NSRL RDS, Project VIC, Malware/CSAM Lists).
Estandarizado en SHA-256 primario con soporte secundario MD5.
Permite descartar archivos del sistema conocidos (NSRL) o disparar alertas críticas inmediatas.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from ipedpy.core.item import Item


class HashClassification(StrEnum):
    KNOWN_BENIGN_NSRL = "known_benign_nsrl"
    KNOWN_ALERT_ILLICIT = "known_alert_illicit"
    KNOWN_MALWARE = "known_malware"


@dataclass(frozen=True)
class HashLookupHit:
    """Resultado de coincidencia en la base de datos de hashes conocidos."""

    sha256: str
    classification: HashClassification
    set_name: str
    product_or_note: str | None = None


class KnownHashDatabase:
    """
    Motor de consulta rápida en SQLite para cotejo de hashes SHA-256.
    """

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS known_hashes (
                sha256 TEXT PRIMARY KEY,
                classification TEXT NOT NULL,
                set_name TEXT NOT NULL,
                note TEXT
            );
        """)
        self._conn.commit()

    def add_hash(
        self,
        sha256: str,
        classification: HashClassification,
        set_name: str,
        note: str | None = None,
    ) -> None:
        cur = self._conn.cursor()
        cur.execute(
            "INSERT OR REPLACE INTO known_hashes (sha256, classification, set_name, note) VALUES (?, ?, ?, ?)",
            (sha256.lower().strip(), classification.value, set_name, note),
        )
        self._conn.commit()

    def lookup(self, sha256: str) -> HashLookupHit | None:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT sha256, classification, set_name, note FROM known_hashes WHERE sha256 = ?",
            (sha256.lower().strip(),),
        )
        row = cur.fetchone()
        if not row:
            return None
        return HashLookupHit(
            sha256=row["sha256"],
            classification=HashClassification(row["classification"]),
            set_name=row["set_name"],
            product_or_note=row["note"],
        )

    def check_and_annotate_item(self, item: Item) -> HashLookupHit | None:
        if not item.hash_sha256:
            return None
        hit = self.lookup(item.hash_sha256)
        if not hit:
            return None

        item.set_extra_attribute("hashdb:status", hit.classification.value)
        item.set_extra_attribute("hashdb:set", hit.set_name)
        if hit.product_or_note:
            item.set_extra_attribute("hashdb:note", hit.product_or_note)

        if hit.classification == HashClassification.KNOWN_BENIGN_NSRL:
            item.add_label("NSRL_KNOWN")
        elif hit.classification in (
            HashClassification.KNOWN_ALERT_ILLICIT,
            HashClassification.KNOWN_MALWARE,
        ):
            item.add_label("HASH_ALERT_HIT")
            item.add_category("Alertas/HashConhecido")

        return hit

    def close(self) -> None:
        self._conn.close()
