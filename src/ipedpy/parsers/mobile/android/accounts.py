"""
Extractor Forense de Cuentas de Usuario en Android (Android 4.0 a Android 16+).
Soporta tanto el esquema legado 'accounts.db' (Android 4-6) como los esquemas
separados por File-Based Encryption 'accounts_ce.db' y 'accounts_de.db' (Android 7-16+).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass(frozen=True)
class AndroidAccountRecord:
    """Cuenta de usuario registrada en el sistema operativo Android."""

    account_id: int
    name: str
    account_type: str
    last_password_entry_time: datetime | None = None
    previous_name: str | None = None
    source_db: str = "accounts"


class AndroidAccountsExtractor:
    """
    Extrae cuentas de Google, WhatsApp, Telegram, Samsung, bancos y redes sociales
    almacenadas en accounts.db, accounts_ce.db o accounts_de.db.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[AndroidAccountRecord]:
        records: list[AndroidAccountRecord] = []
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            # Consultar columnas disponibles para soportar Android 4.x hasta Android 16
            cursor.execute("PRAGMA table_info(accounts)")
            columns = {row["name"] for row in cursor.fetchall()}
            if not columns:
                return records

            has_last_pw = "last_password_entry_time_millis_epoch" in columns
            has_prev_name = "previous_name" in columns

            select_cols = ["_id", "name", "type"]
            if has_last_pw:
                select_cols.append("last_password_entry_time_millis_epoch")
            if has_prev_name:
                select_cols.append("previous_name")

            query = f"SELECT {', '.join(select_cols)} FROM accounts ORDER BY _id ASC"
            cursor.execute(query)

            for row in cursor.fetchall():
                dt: datetime | None = None
                if has_last_pw:
                    ts_ms = row["last_password_entry_time_millis_epoch"] or 0
                    if ts_ms > 0:
                        dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC)

                prev_name = row["previous_name"] if has_prev_name else None

                records.append(
                    AndroidAccountRecord(
                        account_id=int(row["_id"]),
                        name=str(row["name"] or ""),
                        account_type=str(row["type"] or ""),
                        last_password_entry_time=dt,
                        previous_name=prev_name,
                        source_db=self.db_path.name,
                    )
                )
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()

        return records
