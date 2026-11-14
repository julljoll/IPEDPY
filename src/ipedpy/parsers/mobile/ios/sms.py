"""
Parser forense para la base de datos de mensajes SMS e iMessage de iOS (sms.db).
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from ipedpy.parsers.mobile.models import (
    ChatMessage,
    MessageType,
)

COCOA_EPOCH_OFFSET = 978307200


class IOSSmsExtractor:
    """Extrae SMS e iMessage de la base de datos sms.db de iOS."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[ChatMessage]:
        messages: list[ChatMessage] = []
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            # Mapear handles (destinatarios/remitentes)
            handles: dict[int, str] = {}
            try:
                cursor.execute("SELECT ROWID, id FROM handle")
                for row in cursor.fetchall():
                    handles[row["ROWID"]] = row["id"]
            except sqlite3.OperationalError:
                pass

            query = """
                SELECT
                    ROWID, text, handle_id, service, date, is_from_me,
                    is_read, item_type
                FROM message
                ORDER BY date ASC
            """
            cursor.execute(query)
            for row in cursor.fetchall():
                is_from_me = bool(row["is_from_me"])
                handle_val = handles.get(row["handle_id"], "unknown")
                service_name = row["service"] or "iMessage"

                # En iOS 11+, date es en nanosegundos desde Cocoa epoch (10^9).
                # En versiones anteriores, era en segundos.
                raw_date = row["date"] or 0
                dt: datetime | None = None
                if raw_date > 0:
                    if raw_date > 10**14:  # Nanosegundos
                        cocoa_sec = raw_date / 1_000_000_000.0
                    else:
                        cocoa_sec = float(raw_date)
                    unix_sec = cocoa_sec + COCOA_EPOCH_OFFSET
                    dt = datetime.fromtimestamp(unix_sec, tz=UTC)

                messages.append(
                    ChatMessage(
                        id=str(row["ROWID"]),
                        chat_id=handle_val,
                        service=f"ios_{service_name.lower()}",
                        sender="me" if is_from_me else handle_val,
                        recipient=handle_val if is_from_me else "me",
                        text=row["text"],
                        timestamp=dt,
                        message_type=MessageType.TEXT,
                        is_from_me=is_from_me,
                        is_deleted=False,
                        is_read=bool(row["is_read"] == 1),
                    )
                )
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()
        return messages
