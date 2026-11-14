"""
Parser forense para el historial de llamadas de iOS (CallHistory.storedata).
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from ipedpy.parsers.mobile.models import CallRecord, CallType

COCOA_EPOCH_OFFSET = 978307200


class IOSCallHistoryExtractor:
    """Extrae el historial de llamadas desde CallHistory.storedata de iOS."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[CallRecord]:
        records: list[CallRecord] = []
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            query = """
                SELECT Z_PK, ZADDRESS, ZDATE, ZDURATION, ZORIGINATED, ZANSWERED
                FROM ZCALLRECORD
                ORDER BY ZDATE ASC
            """
            cursor.execute(query)
            for row in cursor.fetchall():
                raw_date = row["ZDATE"]
                dt: datetime | None = None
                if raw_date is not None and raw_date > 0:
                    unix_sec = float(raw_date) + COCOA_EPOCH_OFFSET
                    dt = datetime.fromtimestamp(unix_sec, tz=UTC)

                originated = bool(row["ZORIGINATED"] == 1)
                answered = bool(row["ZANSWERED"] == 1)

                if originated:
                    call_type = CallType.OUTGOING
                elif answered:
                    call_type = CallType.INCOMING
                else:
                    call_type = CallType.MISSED

                records.append(
                    CallRecord(
                        id=str(row["Z_PK"]),
                        service="cellular_ios",
                        call_type=call_type,
                        phone_number=row["ZADDRESS"] or "Desconocido",
                        timestamp=dt,
                        duration_seconds=int(row["ZDURATION"] or 0),
                    )
                )
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()
        return records
