"""
Parser forense para mensajes SMS/MMS de Android (mmssms.db / telephony.db).
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from ipedpy.parsers.mobile.models import (
    ChatMessage,
    MessageType,
)


class AndroidSmsExtractor:
    """Extrae SMS y MMS de bases de datos Android."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[ChatMessage]:
        messages: list[ChatMessage] = []
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            query = """
                SELECT _id, thread_id, address, date, date_sent, read, type, body
                FROM sms
                ORDER BY date ASC
            """
            cursor.execute(query)
            for row in cursor.fetchall():
                ts_ms = row["date"] or 0
                dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC) if ts_ms > 0 else None
                # Android SMS type: 1 = INCOMING (received), 2 = OUTGOING (sent)
                is_from_me = bool(row["type"] == 2)
                address = row["address"] or "unknown"

                messages.append(
                    ChatMessage(
                        id=str(row["_id"]),
                        chat_id=str(row["thread_id"]),
                        service="sms_android",
                        sender="me" if is_from_me else address,
                        recipient=address if is_from_me else "me",
                        text=row["body"],
                        timestamp=dt,
                        message_type=MessageType.TEXT,
                        is_from_me=is_from_me,
                        is_deleted=False,
                        is_read=bool(row["read"] == 1),
                    )
                )
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()
        return messages
