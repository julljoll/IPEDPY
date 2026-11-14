"""
Extractor forense para bases de datos de Telegram en Android (cache4.db).
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from ipedpy.parsers.mobile.models import (
    ChatConversation,
    ChatMessage,
    MessageType,
)


class TelegramAndroidExtractor:
    """Extractor para la base de datos cache4.db de Telegram en Android."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[ChatConversation]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            return self._extract(cursor)
        finally:
            conn.close()

    def _extract(self, cursor: sqlite3.Cursor) -> list[ChatConversation]:
        chats_map: dict[int, ChatConversation] = {}

        # Mapear chats/grupos
        try:
            cursor.execute("SELECT uid, name FROM chats")
            for row in cursor.fetchall():
                uid = row["uid"]
                name = row["name"] or f"Chat_{uid}"
                chats_map[uid] = ChatConversation(
                    id=str(uid),
                    service="telegram_android",
                    title=name,
                    is_group=True,
                    messages=[],
                )
        except sqlite3.OperationalError:
            pass

        # Mapear usuarios como conversaciones directas
        users_map: dict[int, str] = {}
        try:
            cursor.execute("SELECT uid, name FROM users")
            for row in cursor.fetchall():
                uid = row["uid"]
                name = row["name"] or f"User_{uid}"
                users_map[uid] = name
                if uid not in chats_map:
                    chats_map[uid] = ChatConversation(
                        id=str(uid),
                        service="telegram_android",
                        title=name,
                        is_group=False,
                        messages=[],
                    )
        except sqlite3.OperationalError:
            pass

        # Extraer mensajes
        try:
            query = "SELECT mid, uid, date, data, send_state, read_state FROM messages ORDER BY date ASC"
            cursor.execute(query)
            for row in cursor.fetchall():
                dialog_id = row["uid"]
                if dialog_id not in chats_map:
                    chats_map[dialog_id] = ChatConversation(
                        id=str(dialog_id),
                        service="telegram_android",
                        title=f"Dialog_{dialog_id}",
                        is_group=False,
                        messages=[],
                    )

                chat = chats_map[dialog_id]
                ts = row["date"]
                dt = datetime.fromtimestamp(ts, tz=UTC) if ts and ts > 0 else None
                from_me = bool(row["send_state"] == 0)

                # El texto puede venir como string directo o blob
                raw_data = row["data"]
                text_content: str | None = None
                if isinstance(raw_data, str):
                    text_content = raw_data
                elif isinstance(raw_data, bytes):
                    # Decodificar texto plano o filtrar strings legibles
                    try:
                        text_content = raw_data.decode("utf-8", errors="ignore")
                    except Exception:
                        text_content = None

                msg = ChatMessage(
                    id=str(row["mid"]),
                    chat_id=chat.id,
                    service="telegram_android",
                    sender="me" if from_me else users_map.get(dialog_id, str(dialog_id)),
                    recipient=chat.id if not from_me else None,
                    text=text_content,
                    timestamp=dt,
                    message_type=MessageType.TEXT,
                    is_from_me=from_me,
                    is_deleted=False,
                )
                chat.messages.append(msg)
        except sqlite3.OperationalError:
            pass

        return list(chats_map.values())
