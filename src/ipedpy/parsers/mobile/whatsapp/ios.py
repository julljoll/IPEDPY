"""
Extractor forense para bases de datos de WhatsApp en iOS (ChatStorage.sqlite).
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

# Epoch de Apple Cocoa: 2001-01-01 00:00:00 UTC (978307200 segundos respecto a Unix Epoch)
COCOA_EPOCH_OFFSET = 978307200


class WhatsAppIOSExtractor:
    """Extractor para archivos ChatStorage.sqlite de WhatsApp en iOS."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[ChatConversation]:
        """Extrae todas las conversaciones y mensajes de ChatStorage.sqlite."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            return self._extract(cursor)
        finally:
            conn.close()

    def _extract(self, cursor: sqlite3.Cursor) -> list[ChatConversation]:
        chats_map: dict[int, ChatConversation] = {}

        # Mapear sesiones de chat (ZWACHATSESSION)
        try:
            cursor.execute("""
                SELECT Z_PK, ZCONTACTJID, ZPARTNERNAME, ZSESSIONTYPE, ZMESSAGECOUNTER
                FROM ZWACHATSESSION
            """)
            for row in cursor.fetchall():
                pk = row["Z_PK"]
                jid = row["ZCONTACTJID"] or f"session_{pk}"
                partner_name = row["ZPARTNERNAME"] or jid
                is_group = bool(row["ZSESSIONTYPE"] == 1 or "@g.us" in jid)
                chats_map[pk] = ChatConversation(
                    id=jid,
                    service="whatsapp_ios",
                    title=partner_name,
                    is_group=is_group,
                    messages=[],
                )
        except sqlite3.OperationalError:
            pass

        # Extraer mensajes (ZWAMESSAGE) y adjuntos (ZWAMEDIAITEM)
        query = """
            SELECT
                m.Z_PK, m.ZCHATSESSION, m.ZFROMJID, m.ZTOJID, m.ZISFROMME,
                m.ZMESSAGEDATE, m.ZMESSAGETYPE, m.ZTEXT,
                mi.ZMEDIALOCALPATH, mi.ZFILESIZE, mi.ZLATITUDE, mi.ZLONGITUDE
            FROM ZWAMESSAGE m
            LEFT JOIN ZWAMEDIAITEM mi ON m.ZMEDIAITEM = mi.Z_PK
            ORDER BY m.ZMESSAGEDATE ASC
        """
        try:
            cursor.execute(query)
            for row in cursor.fetchall():
                session_pk = row["ZCHATSESSION"]
                if session_pk not in chats_map:
                    chats_map[session_pk] = ChatConversation(
                        id=f"session_{session_pk}",
                        service="whatsapp_ios",
                        title=f"Chat {session_pk}",
                        is_group=False,
                        messages=[],
                    )

                chat = chats_map[session_pk]
                from_me = bool(row["ZISFROMME"])
                sender = "me" if from_me else (row["ZFROMJID"] or chat.id)

                # Convertir timestamp Cocoa a datetime UTC
                cocoa_ts = row["ZMESSAGEDATE"]
                dt: datetime | None = None
                if cocoa_ts is not None and cocoa_ts > 0:
                    unix_ts = cocoa_ts + COCOA_EPOCH_OFFSET
                    dt = datetime.fromtimestamp(unix_ts, tz=UTC)

                msg_type = self._map_ios_message_type(row["ZMESSAGETYPE"])

                attachments: list[Attachment] = []
                if row["ZMEDIALOCALPATH"] or row["ZFILESIZE"]:
                    attachments.append(
                        Attachment(
                            id=f"att_ios_{row['Z_PK']}",
                            filename=row["ZMEDIALOCALPATH"],
                            size=row["ZFILESIZE"] or 0,
                            local_path=row["ZMEDIALOCALPATH"],
                        )
                    )

                msg = ChatMessage(
                    id=str(row["Z_PK"]),
                    chat_id=chat.id,
                    service="whatsapp_ios",
                    sender=sender,
                    recipient=chat.id if not from_me else None,
                    text=row["ZTEXT"],
                    timestamp=dt,
                    message_type=msg_type,
                    is_from_me=from_me,
                    is_deleted=False,
                    attachments=attachments,
                    latitude=row["ZLATITUDE"],
                    longitude=row["ZLONGITUDE"],
                )
                chat.messages.append(msg)
        except sqlite3.OperationalError:
            pass

        return list(chats_map.values())

    def _map_ios_message_type(self, raw_type: int | None) -> MessageType:
        if raw_type is None:
            return MessageType.TEXT
        mapping = {
            0: MessageType.TEXT,
            1: MessageType.IMAGE,
            2: MessageType.VIDEO,
            3: MessageType.AUDIO,
            4: MessageType.CONTACT,
            5: MessageType.LOCATION,
            8: MessageType.DOCUMENT,
            15: MessageType.STICKER,
        }
        return mapping.get(raw_type, MessageType.UNKNOWN)
