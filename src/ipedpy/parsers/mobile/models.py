"""
Modelos de datos forenses unificados para artefactos móviles (Chats, Llamadas, Contactos).
"""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class MessageType(StrEnum):
    """Tipos de mensajes en aplicaciones de mensajería móvil."""

    TEXT = "text"
    IMAGE = "image"
    VIDEO = "video"
    AUDIO = "audio"
    LOCATION = "location"
    CONTACT = "contact"
    CALL = "call"
    SYSTEM = "system"
    POLL = "poll"
    DOCUMENT = "document"
    VIEW_ONCE = "view_once"
    STICKER = "sticker"
    UNKNOWN = "unknown"


class CallType(StrEnum):
    """Tipo o dirección de una llamada telefónica o VoIP."""

    INCOMING = "incoming"
    OUTGOING = "outgoing"
    MISSED = "missed"
    REJECTED = "rejected"
    BLOCKED = "blocked"
    VOICEMAIL = "voicemail"
    UNKNOWN = "unknown"


class ChatParticipant(BaseModel):
    """Participante o contacto en una conversación."""

    id: str
    name: str | None = None
    phone_number: str | None = None
    is_admin: bool = False


class Attachment(BaseModel):
    """Archivo adjunto a un mensaje forense."""

    id: str
    filename: str | None = None
    mime_type: str | None = None
    size: int = 0
    hash_sha256: str | None = None
    local_path: str | None = None
    payload: bytes | None = None


class ChatMessage(BaseModel):
    """Mensaje individual extraído de una conversación móvil."""

    id: str
    chat_id: str
    service: str = "generic"
    sender: str
    sender_name: str | None = None
    recipient: str | None = None
    text: str | None = None
    timestamp: datetime | None = None
    message_type: MessageType = MessageType.TEXT
    is_from_me: bool = False
    is_deleted: bool = False
    is_read: bool = True
    quoted_message_id: str | None = None
    attachments: list[Attachment] = Field(default_factory=list)
    latitude: float | None = None
    longitude: float | None = None
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class ChatConversation(BaseModel):
    """Conversación o hilo de mensajería (individual o grupal)."""

    id: str
    service: str
    title: str | None = None
    is_group: bool = False
    account: str | None = None
    participants: list[ChatParticipant] = Field(default_factory=list)
    creation_date: datetime | None = None
    messages: list[ChatMessage] = Field(default_factory=list)


class CallRecord(BaseModel):
    """Registro forense de una llamada móvil o de aplicación de voz."""

    id: str
    service: str = "cellular"
    call_type: CallType = CallType.UNKNOWN
    phone_number: str
    contact_name: str | None = None
    timestamp: datetime | None = None
    duration_seconds: int = 0
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class ContactRecord(BaseModel):
    """Entrada de la libreta de contactos forense."""

    id: str
    service: str = "cellular"
    name: str
    phone_numbers: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    organization: str | None = None
    notes: str | None = None
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
