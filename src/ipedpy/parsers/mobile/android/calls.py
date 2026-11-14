"""
Parser forense para el registro de llamadas de Android (calllog.db / contacts2.db calls table).
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from ipedpy.parsers.mobile.models import CallRecord, CallType


class AndroidCallLogExtractor:
    """Extrae registros de llamadas de bases de datos Android."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[CallRecord]:
        records: list[CallRecord] = []
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            query = """
                SELECT _id, number, date, duration, type, name
                FROM calls
                ORDER BY date ASC
            """
            cursor.execute(query)
            for row in cursor.fetchall():
                ts_ms = row["date"] or 0
                dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC) if ts_ms > 0 else None
                call_type = self._map_call_type(row["type"])

                records.append(
                    CallRecord(
                        id=str(row["_id"]),
                        service="cellular_android",
                        call_type=call_type,
                        phone_number=row["number"] or "Desconocido",
                        contact_name=row["name"],
                        timestamp=dt,
                        duration_seconds=row["duration"] or 0,
                    )
                )
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()
        return records

    def _map_call_type(self, raw_type: int) -> CallType:
        # Android: 1=INCOMING, 2=OUTGOING, 3=MISSED, 4=VOICEMAIL, 5=REJECTED, 6=BLOCKED
        mapping = {
            1: CallType.INCOMING,
            2: CallType.OUTGOING,
            3: CallType.MISSED,
            4: CallType.VOICEMAIL,
            5: CallType.REJECTED,
            6: CallType.BLOCKED,
        }
        return mapping.get(raw_type, CallType.UNKNOWN)
