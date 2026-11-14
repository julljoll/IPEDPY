"""
Extractor Forense de Consultas a Content Providers de Android ('adb shell content query').
Permite recuperar SMS, Historial de Llamadas y Contactos en vivo sin necesidad de acceso root,
sin downgrade de APKs y sin instalar agentes externos en la partición '/data' del teléfono.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from ipedpy.parsers.mobile.models import (
    CallRecord,
    CallType,
    ChatMessage,
    ContactRecord,
    MessageType,
)


class AndroidContentProviderParser:
    """
    Decodifica la salida textual de 'adb shell content query --uri content://...'
    en estructuras periciales normalizadas (ChatMessage, CallRecord, ContactRecord).
    """

    _ROW_PREFIX_RE = re.compile(r"^Row:\s*\d+\s+(.*)$")
    _KV_SPLIT_RE = re.compile(r",\s*(?=[a-zA-Z0-9_]+=)")

    @classmethod
    def parse_rows(cls, raw_text: str) -> list[dict[str, str]]:
        """
        Extrae cada fila 'Row: N key1=val1, key2=val2...' preservando comas dentro de textos (ej. body).
        """
        rows: list[dict[str, str]] = []
        for line in raw_text.splitlines():
            line_str = line.strip()
            match = cls._ROW_PREFIX_RE.match(line_str)
            if not match:
                continue
            payload = match.group(1)
            parts = cls._KV_SPLIT_RE.split(payload)
            row_dict: dict[str, str] = {}
            for part in parts:
                if "=" in part:
                    k, v = part.split("=", 1)
                    val = v.strip()
                    if val != "NULL":
                        row_dict[k.strip()] = val
            if row_dict:
                rows.append(row_dict)
        return rows

    @staticmethod
    def _parse_epoch_ms(val: str | None) -> datetime | None:
        if not val:
            return None
        try:
            ms = int(val)
            if ms > 10_000_000_000:
                return datetime.fromtimestamp(ms / 1000.0, tz=UTC)
            if ms > 0:
                return datetime.fromtimestamp(float(ms), tz=UTC)
        except (ValueError, OSError):
            pass
        return None

    @classmethod
    def parse_sms_query(cls, raw_text: str) -> list[ChatMessage]:
        """
        Interpreta la salida de 'adb shell content query --uri content://sms/'.
        Tipos Android SMS: 1 = Recibido (Inbox), 2 = Enviado (Sent).
        """
        rows = cls.parse_rows(raw_text)
        messages: list[ChatMessage] = []
        for idx, row in enumerate(rows, start=1):
            msg_id = row.get("_id", str(idx))
            address = row.get("address", "Unknown")
            body = row.get("body", "")
            sms_type = row.get("type", "1")
            is_from_me = sms_type == "2"
            ts = cls._parse_epoch_ms(row.get("date"))

            meta: dict[str, Any] = dict(row)
            messages.append(
                ChatMessage(
                    id=msg_id,
                    chat_id=f"sms_{address}",
                    service="Android ContentProvider SMS",
                    sender="Local_User" if is_from_me else address,
                    recipient=address if is_from_me else "Local_User",
                    text=body,
                    timestamp=ts,
                    message_type=MessageType.TEXT,
                    is_from_me=is_from_me,
                    is_read=row.get("read", "1") == "1",
                    raw_metadata=meta,
                )
            )
        return messages

    @classmethod
    def parse_call_log_query(cls, raw_text: str) -> list[CallRecord]:
        """
        Interpreta la salida de 'adb shell content query --uri content://call_log/calls'.
        Tipos Android CallLog: 1 = Incoming, 2 = Outgoing, 3 = Missed, 5 = Rejected, 6 = Blocked.
        """
        rows = cls.parse_rows(raw_text)
        calls: list[CallRecord] = []
        type_map = {
            "1": CallType.INCOMING,
            "2": CallType.OUTGOING,
            "3": CallType.MISSED,
            "4": CallType.VOICEMAIL,
            "5": CallType.REJECTED,
            "6": CallType.BLOCKED,
        }
        for idx, row in enumerate(rows, start=1):
            call_id = row.get("_id", str(idx))
            number = row.get("number") or row.get("normalized_number") or "Unknown"
            name = row.get("name") or row.get("cached_name")
            c_type = type_map.get(row.get("type", ""), CallType.UNKNOWN)
            ts = cls._parse_epoch_ms(row.get("date"))
            try:
                duration = int(row.get("duration", "0"))
            except ValueError:
                duration = 0

            calls.append(
                CallRecord(
                    id=call_id,
                    service="Android ContentProvider CallLog",
                    call_type=c_type,
                    phone_number=number,
                    contact_name=name,
                    timestamp=ts,
                    duration_seconds=duration,
                    raw_metadata=dict(row),
                )
            )
        return calls

    @classmethod
    def parse_contacts_query(cls, raw_text: str) -> list[ContactRecord]:
        """
        Interpreta la salida de 'adb shell content query --uri content://com.android.contacts/data/phones/'
        o 'content://contacts/phones'.
        """
        rows = cls.parse_rows(raw_text)
        contacts: list[ContactRecord] = []
        for idx, row in enumerate(rows, start=1):
            cid = row.get("_id") or row.get("contact_id") or str(idx)
            name = row.get("display_name") or row.get("name") or "Unknown"
            phone = row.get("data1") or row.get("number") or ""
            phones = [phone] if phone else []
            account_name = row.get("account_name")
            notes = f"Cuenta asociada: {account_name}" if account_name else None

            contacts.append(
                ContactRecord(
                    id=cid,
                    service="Android ContentProvider Contacts",
                    name=name,
                    phone_numbers=phones,
                    notes=notes,
                    raw_metadata=dict(row),
                )
            )
        return contacts
