"""
Extractor forense para bases de datos de WhatsApp en Android (msgstore.db).
Soporta tanto esquemas modernos (tabla 'message') como legados (tabla 'messages').
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from ipedpy.parsers.mobile.models import (
    Attachment,
    ChatConversation,
    ChatMessage,
    MessageType,
)


class WhatsAppAndroidExtractor:
    """Extractor para archivos msgstore.db de WhatsApp en Android."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[ChatConversation]:
        """Extrae todas las conversaciones y mensajes de la base de datos."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            if self._is_modern_schema(cursor):
                return self._extract_modern(cursor)
            elif self._is_legacy_schema(cursor):
                return self._extract_legacy(cursor)
            return []
        finally:
            conn.close()

    def _is_modern_schema(self, cursor: sqlite3.Cursor) -> bool:
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='message'")
        return cursor.fetchone() is not None

    def _is_legacy_schema(self, cursor: sqlite3.Cursor) -> bool:
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='messages'")
        return cursor.fetchone() is not None

    def _extract_modern(self, cursor: sqlite3.Cursor) -> list[ChatConversation]:
        """Extrae conversaciones del esquema moderno con tablas 'message', 'chat', 'jid'."""
        # Mapear JIDs
        jids: dict[int, str] = {}
        try:
            cursor.execute("SELECT _id, raw_string FROM jid")
            for row in cursor.fetchall():
                jids[row["_id"]] = row["raw_string"]
        except sqlite3.OperationalError:
            pass

        # Mapear Chats
        chats_map: dict[int, ChatConversation] = {}
        try:
            cursor.execute("SELECT _id, jid_row_id, subject FROM chat")
            for row in cursor.fetchall():
                chat_id_num = row["_id"]
                raw_jid = jids.get(row["jid_row_id"], f"chat_{chat_id_num}")
                is_group = "@g.us" in raw_jid
                chats_map[chat_id_num] = ChatConversation(
                    id=raw_jid,
                    service="whatsapp_android",
                    title=row["subject"] or raw_jid,
                    is_group=is_group,
                    participants=[],
                    messages=[],
                )
        except sqlite3.OperationalError:
            pass

        # Extraer mensajes (soportando bases con o sin tablas auxiliares message_media / message_location)
        cursor.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('message_media', 'message_location')"
        )
        aux_tables = {r["name"] for r in cursor.fetchall()}
        if "message_media" in aux_tables and "message_location" in aux_tables:
            query = """
                SELECT
                    m._id, m.chat_row_id, m.from_me, m.key_id, m.sender_jid_row_id,
                    m.timestamp, m.message_type, m.text_data,
                    mm.file_path, mm.file_size, mm.mime_type, mm.file_hash,
                    ml.latitude, ml.longitude
                FROM message m
                LEFT JOIN message_media mm ON m._id = mm.message_row_id
                LEFT JOIN message_location ml ON m._id = ml.message_row_id
                ORDER BY m.timestamp ASC
            """
        else:
            query = """
                SELECT
                    m._id, m.chat_row_id, m.from_me, m.key_id, m.sender_jid_row_id,
                    m.timestamp, m.message_type, m.text_data,
                    NULL AS file_path, NULL AS file_size, NULL AS mime_type, NULL AS file_hash,
                    NULL AS latitude, NULL AS longitude
                FROM message m
                ORDER BY m.timestamp ASC
            """
        try:
            cursor.execute(query)
            for row in cursor.fetchall():
                chat_row_id = row["chat_row_id"]
                if chat_row_id not in chats_map:
                    # Crear chat huérfano si no existe
                    chats_map[chat_row_id] = ChatConversation(
                        id=f"chat_{chat_row_id}",
                        service="whatsapp_android",
                        title=f"Chat {chat_row_id}",
                        is_group=False,
                        messages=[],
                    )

                chat = chats_map[chat_row_id]
                from_me = bool(row["from_me"])
                sender_jid = "me" if from_me else jids.get(row["sender_jid_row_id"], chat.id)
                ts_ms = row["timestamp"] or 0
                dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC) if ts_ms > 0 else None

                # Mapear tipo de mensaje
                raw_type = row["message_type"]
                msg_type = self._map_message_type(raw_type)

                attachments: list[Attachment] = []
                if row["file_path"] or row["file_size"]:
                    attachments.append(
                        Attachment(
                            id=f"att_{row['_id']}",
                            filename=row["file_path"],
                            mime_type=row["mime_type"],
                            size=row["file_size"] or 0,
                            hash_sha256=row["file_hash"],
                            local_path=row["file_path"],
                        )
                    )

                msg = ChatMessage(
                    id=str(row["_id"]),
                    chat_id=chat.id,
                    service="whatsapp_android",
                    sender=sender_jid,
                    recipient=chat.id if not from_me else None,
                    text=row["text_data"],
                    timestamp=dt,
                    message_type=msg_type,
                    is_from_me=from_me,
                    is_deleted=False,
                    attachments=attachments,
                    latitude=row["latitude"],
                    longitude=row["longitude"],
                    raw_metadata={"key_id": row["key_id"], "raw_type": raw_type},
                )
                chat.messages.append(msg)
        except sqlite3.OperationalError:
            pass

        return list(chats_map.values())

    def _extract_legacy(self, cursor: sqlite3.Cursor) -> list[ChatConversation]:
        """Extrae conversaciones de esquemas legados con tabla 'messages'."""
        chats_map: dict[str, ChatConversation] = {}
        query = """
            SELECT
                _id, key_remote_jid, key_from_me, key_id, status, data,
                timestamp, media_url, media_mime_type, media_size, media_name,
                latitude, longitude, remote_resource
            FROM messages
            ORDER BY timestamp ASC
        """
        cursor.execute(query)
        for row in cursor.fetchall():
            remote_jid = row["key_remote_jid"] or "unknown"
            if remote_jid not in chats_map:
                is_group = "@g.us" in remote_jid
                chats_map[remote_jid] = ChatConversation(
                    id=remote_jid,
                    service="whatsapp_android_legacy",
                    title=remote_jid,
                    is_group=is_group,
                    messages=[],
                )

            chat = chats_map[remote_jid]
            from_me = bool(row["key_from_me"])
            sender = "me" if from_me else (row["remote_resource"] or remote_jid)
            ts_ms = row["timestamp"] or 0
            dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC) if ts_ms > 0 else None

            attachments: list[Attachment] = []
            if row["media_name"] or row["media_size"]:
                attachments.append(
                    Attachment(
                        id=f"att_{row['_id']}",
                        filename=row["media_name"],
                        mime_type=row["media_mime_type"],
                        size=row["media_size"] or 0,
                        local_path=row["media_name"],
                    )
                )

            msg = ChatMessage(
                id=str(row["_id"]),
                chat_id=chat.id,
                service="whatsapp_android_legacy",
                sender=sender,
                recipient=chat.id if not from_me else None,
                text=row["data"],
                timestamp=dt,
                message_type=MessageType.TEXT if not attachments else MessageType.IMAGE,
                is_from_me=from_me,
                is_deleted=False,
                attachments=attachments,
                latitude=row["latitude"],
                longitude=row["longitude"],
                raw_metadata={"key_id": row["key_id"]},
            )
            chat.messages.append(msg)

        return list(chats_map.values())

    def _map_message_type(self, raw_type: int | None) -> MessageType:
        """Mapea el código numérico de mensaje de WhatsApp a MessageType."""
        if raw_type is None:
            return MessageType.TEXT
        mapping = {
            0: MessageType.TEXT,
            1: MessageType.IMAGE,
            2: MessageType.AUDIO,
            3: MessageType.VIDEO,
            4: MessageType.CONTACT,
            5: MessageType.LOCATION,
            7: MessageType.SYSTEM,
            8: MessageType.CALL,
            9: MessageType.DOCUMENT,
            15: MessageType.STICKER,
            20: MessageType.STICKER,
            42: MessageType.VIEW_ONCE,
            43: MessageType.VIEW_ONCE,
            64: MessageType.POLL,
        }
        return mapping.get(raw_type, MessageType.UNKNOWN)
