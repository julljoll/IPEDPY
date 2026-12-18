"""
Parser unificado de WhatsApp para el motor forense IPEDPY.
"""

import tempfile
from pathlib import Path
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.core.properties import ExtraProperties
from ipedpy.parsers.base import BaseParser
from ipedpy.parsers.mobile.whatsapp.android import WhatsAppAndroidExtractor
from ipedpy.parsers.mobile.whatsapp.ios import WhatsAppIOSExtractor


class WhatsAppParser(BaseParser):
    """Parser forense que interpreta bases de datos SQLite de WhatsApp en Android e iOS."""

    def __init__(self, *, android_only: bool = False) -> None:
        self.android_only = android_only

    @property
    def name(self) -> str:
        return "WhatsAppParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        lower_name = item.name.lower()
        if "msgstore" in lower_name and lower_name.endswith(
            (".db", ".db.crypt12", ".db.crypt14", ".db.crypt15")
        ):
            return True
        if lower_name == "chatstorage.sqlite":
            return not self.android_only
        if lower_name == "wa.db":
            return True
        return False

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        """
        Interpreta la base de datos de WhatsApp y emite subítems representando
        las conversaciones y los mensajes con sus propiedades forenses estandarizadas.
        """
        # Guardar stream en archivo temporal para permitir consultas SQLite concurrentes
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            stream.seek(0)
            while chunk := stream.read(65536):
                tmp.write(chunk)

        try:
            lower_name = item.name.lower()
            if "chatstorage.sqlite" in lower_name:
                conversations = WhatsAppIOSExtractor(tmp_path).extract()
            else:
                conversations = WhatsAppAndroidExtractor(tmp_path).extract()
            result_items: list[Item] = []
            subitem_counter = 1

            for conv in conversations:
                # Crear Item para la conversación
                conv_id = (item.id * 100000) + subitem_counter
                subitem_counter += 1

                conv_item = Item(
                    id=conv_id,
                    parent_ids=[item.id],
                    name=f"Chat: {conv.title or conv.id}",
                    path=f"{item.path}/{conv.id}",
                    is_dir=True,
                    has_children=len(conv.messages) > 0,
                    subitem=True,
                    media_type="application/x-iped-chat-conversation",
                )
                conv_item.add_category("Comunicação/Chat")
                conv_item.set_extra_attribute(ExtraProperties.CONVERSATION_ID, conv.id)
                conv_item.set_extra_attribute(ExtraProperties.CONVERSATION_NAME, conv.title)
                conv_item.set_extra_attribute(
                    ExtraProperties.CONVERSATION_TYPE, "Group" if conv.is_group else "Single"
                )
                conv_item.set_extra_attribute(
                    ExtraProperties.CONVERSATION_MESSAGES_COUNT, len(conv.messages)
                )
                result_items.append(conv_item)

                for msg in conv.messages:
                    msg_id = (item.id * 100000) + subitem_counter
                    subitem_counter += 1

                    msg_item = Item(
                        id=msg_id,
                        parent_ids=[conv_id, item.id],
                        name=f"Msg_{msg.id}",
                        path=f"{conv_item.path}/Msg_{msg.id}",
                        created=msg.timestamp,
                        deleted=msg.is_deleted,
                        subitem=True,
                        media_type="application/x-iped-chat-message",
                        content=msg.text or "",
                    )
                    msg_item.add_category("Comunicação/Mensagem")
                    msg_item.set_extra_attribute(ExtraProperties.MESSAGE_BODY, msg.text or "")
                    msg_item.set_extra_attribute(ExtraProperties.COMMUNICATION_FROM, msg.sender)
                    if msg.recipient:
                        msg_item.set_extra_attribute(
                            ExtraProperties.COMMUNICATION_TO, msg.recipient
                        )
                    if msg.timestamp:
                        msg_item.set_extra_attribute(
                            ExtraProperties.COMMUNICATION_DATE, msg.timestamp
                        )
                    msg_item.set_extra_attribute(
                        ExtraProperties.COMMUNICATION_DIRECTION,
                        "Outgoing" if msg.is_from_me else "Incoming",
                    )
                    if msg.latitude is not None and msg.longitude is not None:
                        msg_item.set_extra_attribute(ExtraProperties.GEO_LATITUDE, msg.latitude)
                        msg_item.set_extra_attribute(ExtraProperties.GEO_LONGITUDE, msg.longitude)

                    result_items.append(msg_item)

            return result_items
        finally:
            if tmp_path.exists():
                tmp_path.unlink()
