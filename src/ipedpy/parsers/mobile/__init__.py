"""
Paquete de extractores y parsers forenses de artefactos móviles para IPEDPY.
Prioridad: WhatsApp, Telegram, Cellebrite UFED/UFDR, Android y iOS (Llamadas, SMS, Contactos).
"""

from ipedpy.parsers.mobile.models import (
    Attachment,
    CallRecord,
    CallType,
    ChatConversation,
    ChatMessage,
    ChatParticipant,
    ContactRecord,
    MessageType,
)
from ipedpy.parsers.mobile.telegram.parser import TelegramParser
from ipedpy.parsers.mobile.ufed.parser import UfedParser
from ipedpy.parsers.mobile.whatsapp.parser import WhatsAppParser

__all__ = [
    "Attachment",
    "CallRecord",
    "CallType",
    "ChatConversation",
    "ChatMessage",
    "ChatParticipant",
    "ContactRecord",
    "MessageType",
    "TelegramParser",
    "UfedParser",
    "WhatsAppParser",
]
