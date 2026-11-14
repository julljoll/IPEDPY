"""
Parser Unificado de Artefactos del Sistema Operativo Android (Android 4.0 a Android 16+).
Conecta automáticamente los extractores de Cuentas, Llamadas, SMS, Contactos, Wi-Fi,
UsageStats y Notificaciones al pipeline de ítems de IPEDPY.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.core.properties import ExtraProperties
from ipedpy.parsers.base import BaseParser
from ipedpy.parsers.mobile.android.accounts import AndroidAccountsExtractor
from ipedpy.parsers.mobile.android.calls import AndroidCallLogExtractor
from ipedpy.parsers.mobile.android.contacts import AndroidContactsExtractor
from ipedpy.parsers.mobile.android.content_provider_parser import (
    AndroidContentProviderParser,
)
from ipedpy.parsers.mobile.android.notifications import AndroidNotificationExtractor
from ipedpy.parsers.mobile.android.sms import AndroidSmsExtractor
from ipedpy.parsers.mobile.android.usagestats import AndroidUsageStatsParser
from ipedpy.parsers.mobile.android.wifi_bluetooth import AndroidWifiExtractor


class AndroidSystemParser(BaseParser):
    """
    Parser forense integral para todos los artefactos nativos de Android (API 14 a 36+).
    """

    SUPPORTED_SQLITE = (
        "accounts.db",
        "accounts_ce.db",
        "accounts_de.db",
        "calllog.db",
        "mmssms.db",
        "telephony.db",
        "contacts2.db",
    )

    @property
    def name(self) -> str:
        return "AndroidSystemParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        lower = item.name.lower()
        if lower in self.SUPPORTED_SQLITE:
            return True
        if lower in ("wpa_supplicant.conf", "wificonfigstore.xml"):
            return True
        if "usagestats" in lower or "dumpsys_notification" in lower:
            return True
        if lower in ("content_sms.txt", "content_call_log.txt", "content_contacts.txt"):
            return True
        return False

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        lower = item.name.lower()
        stream.seek(0)

        if lower in ("wpa_supplicant.conf", "wificonfigstore.xml"):
            return self._parse_wifi(item, stream.read().decode("utf-8", errors="ignore"))

        if "usagestats" in lower:
            return self._parse_usagestats(item, stream.read().decode("utf-8", errors="ignore"))

        if "dumpsys_notification" in lower:
            return self._parse_notifications(item, stream.read().decode("utf-8", errors="ignore"))

        if lower == "content_sms.txt":
            return self._parse_content_sms(item, stream.read().decode("utf-8", errors="ignore"))

        if lower == "content_call_log.txt":
            return self._parse_content_calls(item, stream.read().decode("utf-8", errors="ignore"))

        if lower == "content_contacts.txt":
            return self._parse_content_contacts(
                item, stream.read().decode("utf-8", errors="ignore")
            )

        # Artefactos basados en SQLite
        with tempfile.NamedTemporaryFile(suffix=f"_{item.name}", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            while chunk := stream.read(65536):
                tmp.write(chunk)

        try:
            if "accounts" in lower:
                return self._parse_accounts_db(item, tmp_path)
            if "calllog" in lower:
                return self._parse_calls_db(item, tmp_path)
            if lower in ("mmssms.db", "telephony.db"):
                return self._parse_sms_db(item, tmp_path)
            if "contacts2" in lower:
                return self._parse_contacts_db(item, tmp_path)
            return []
        finally:
            if tmp_path.exists():
                tmp_path.unlink()

    def _parse_accounts_db(self, parent: Item, db_path: Path) -> list[Item]:
        records = AndroidAccountsExtractor(db_path).extract()
        items: list[Item] = []
        for idx, rec in enumerate(records, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"Account_{rec.account_type}_{rec.name}",
                path=f"{parent.path}/{rec.account_type}/{rec.name}",
                created=rec.last_password_entry_time,
                subitem=True,
                media_type="application/x-iped-android-account",
                content=f"Cuenta Android: {rec.name} ({rec.account_type})",
            )
            sub.add_category("Contas de Usuário")
            sub.set_extra_attribute("account:name", rec.name)
            sub.set_extra_attribute("account:type", rec.account_type)
            if rec.previous_name:
                sub.set_extra_attribute("account:previous_name", rec.previous_name)
            items.append(sub)
        return items

    def _parse_calls_db(self, parent: Item, db_path: Path) -> list[Item]:
        calls = AndroidCallLogExtractor(db_path).extract()
        items: list[Item] = []
        for idx, call in enumerate(calls, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"Call_{call.id}_{call.phone_number}",
                path=f"{parent.path}/Call_{call.id}",
                created=call.timestamp,
                subitem=True,
                media_type="application/x-iped-call-record",
                content=f"Llamada {call.call_type.value} con {call.phone_number} ({call.contact_name or 'Sin nombre'}) - {call.duration_seconds}s",
            )
            sub.add_category("Comunicação/Chamadas")
            sub.set_extra_attribute("call:number", call.phone_number)
            sub.set_extra_attribute("call:type", call.call_type.value)
            sub.set_extra_attribute("call:duration", call.duration_seconds)
            items.append(sub)
        return items

    def _parse_sms_db(self, parent: Item, db_path: Path) -> list[Item]:
        msgs = AndroidSmsExtractor(db_path).extract()
        items: list[Item] = []
        for idx, msg in enumerate(msgs, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"SMS_{msg.id}",
                path=f"{parent.path}/SMS_{msg.id}",
                created=msg.timestamp,
                subitem=True,
                media_type="application/x-iped-chat-message",
                content=msg.text or "",
            )
            sub.add_category("Comunicação/SMS")
            sub.set_extra_attribute(ExtraProperties.MESSAGE_BODY, msg.text or "")
            sub.set_extra_attribute(ExtraProperties.COMMUNICATION_FROM, msg.sender)
            if msg.recipient:
                sub.set_extra_attribute(ExtraProperties.COMMUNICATION_TO, msg.recipient)
            items.append(sub)
        return items

    def _parse_contacts_db(self, parent: Item, db_path: Path) -> list[Item]:
        contacts = AndroidContactsExtractor(db_path).extract()
        items: list[Item] = []
        for idx, c in enumerate(contacts, start=1):
            sub_id = (parent.id * 100000) + idx
            phones = ", ".join(c.phone_numbers)
            emails = ", ".join(c.emails)
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"Contact_{c.name}",
                path=f"{parent.path}/Contact_{c.id}",
                subitem=True,
                media_type="application/x-iped-contact",
                content=f"Contacto: {c.name} | Tel: {phones} | Email: {emails}",
            )
            sub.add_category("Contatos")
            sub.set_extra_attribute("contact:name", c.name)
            sub.set_extra_attribute("contact:phones", c.phone_numbers)
            items.append(sub)
        return items

    def _parse_wifi(self, parent: Item, text: str) -> list[Item]:
        if parent.name.lower().endswith(".xml"):
            nets = AndroidWifiExtractor.parse_wifi_config_store_xml(text)
        else:
            nets = AndroidWifiExtractor.parse_wpa_supplicant(text)

        items: list[Item] = []
        for idx, net in enumerate(nets, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"WiFi_{net.ssid}",
                path=f"{parent.path}/WiFi_{net.ssid}",
                subitem=True,
                media_type="application/x-iped-wifi-network",
                content=f"Red Wi-Fi: SSID={net.ssid} BSSID={net.bssid or 'N/A'} Seguridad={net.key_mgmt}",
            )
            sub.add_category("Redes Wi-Fi")
            sub.set_extra_attribute("wifi:ssid", net.ssid)
            if net.bssid:
                sub.set_extra_attribute("wifi:bssid", net.bssid)
            items.append(sub)
        return items

    def _parse_usagestats(self, parent: Item, text: str) -> list[Item]:
        if text.lstrip().startswith("<"):
            events = AndroidUsageStatsParser.parse_xml(text)
        else:
            events = AndroidUsageStatsParser.parse_dumpsys(text)

        items: list[Item] = []
        for idx, ev in enumerate(events, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"Usage_{ev.package_name}_{idx}",
                path=f"{parent.path}/Usage_{idx}",
                created=ev.last_time_active,
                subitem=True,
                media_type="application/x-iped-app-usage",
                content=f"Actividad App: {ev.package_name} ({ev.event_type}) Tiempo={ev.total_time_ms}ms",
            )
            sub.add_category("Atividade de Aplicativos")
            sub.set_extra_attribute("usage:package", ev.package_name)
            sub.set_extra_attribute("usage:total_ms", ev.total_time_ms)
            items.append(sub)
        return items

    def _parse_notifications(self, parent: Item, text: str) -> list[Item]:
        records = AndroidNotificationExtractor.parse_dumpsys(text)
        items: list[Item] = []
        for idx, rec in enumerate(records, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"Notif_{rec.package_name}_{idx}",
                path=f"{parent.path}/Notif_{idx}",
                created=rec.post_time,
                subitem=True,
                media_type="application/x-iped-notification",
                content=f"[{rec.package_name}] {rec.title or ''}: {rec.text or ''}",
            )
            sub.add_category("Notificações Recuperadas")
            sub.set_extra_attribute("notification:package", rec.package_name)
            sub.set_extra_attribute("notification:title", rec.title)
            sub.set_extra_attribute("notification:text", rec.text)
            items.append(sub)
        return items

    def _parse_content_sms(self, parent: Item, text: str) -> list[Item]:
        msgs = AndroidContentProviderParser.parse_sms_query(text)
        items: list[Item] = []
        for idx, msg in enumerate(msgs, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"SMS_CP_{msg.id}",
                path=f"{parent.path}/SMS_CP_{msg.id}",
                created=msg.timestamp,
                subitem=True,
                media_type="application/x-iped-chat-message",
                content=msg.text or "",
            )
            sub.add_category("Comunicação/SMS")
            sub.set_extra_attribute(ExtraProperties.MESSAGE_BODY, msg.text or "")
            sub.set_extra_attribute(ExtraProperties.COMMUNICATION_FROM, msg.sender)
            if msg.recipient:
                sub.set_extra_attribute(ExtraProperties.COMMUNICATION_TO, msg.recipient)
            items.append(sub)
        return items

    def _parse_content_calls(self, parent: Item, text: str) -> list[Item]:
        calls = AndroidContentProviderParser.parse_call_log_query(text)
        items: list[Item] = []
        for idx, call in enumerate(calls, start=1):
            sub_id = (parent.id * 100000) + idx
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"Call_CP_{call.id}_{call.phone_number}",
                path=f"{parent.path}/Call_CP_{call.id}",
                created=call.timestamp,
                subitem=True,
                media_type="application/x-iped-call-record",
                content=(
                    f"Llamada {call.call_type.value} con {call.phone_number} "
                    f"({call.contact_name or 'Sin nombre'}) - {call.duration_seconds}s"
                ),
            )
            sub.add_category("Comunicação/Chamadas")
            sub.set_extra_attribute("call:number", call.phone_number)
            sub.set_extra_attribute("call:type", call.call_type.value)
            sub.set_extra_attribute("call:duration", call.duration_seconds)
            items.append(sub)
        return items

    def _parse_content_contacts(self, parent: Item, text: str) -> list[Item]:
        contacts = AndroidContentProviderParser.parse_contacts_query(text)
        items: list[Item] = []
        for idx, c in enumerate(contacts, start=1):
            sub_id = (parent.id * 100000) + idx
            phones = ", ".join(c.phone_numbers)
            sub = Item(
                id=sub_id,
                parent_ids=[parent.id],
                name=f"Contact_CP_{c.name}",
                path=f"{parent.path}/Contact_CP_{c.id}",
                subitem=True,
                media_type="application/x-iped-contact",
                content=f"Contacto: {c.name} | Tel: {phones}",
            )
            sub.add_category("Contatos")
            sub.set_extra_attribute("contact:name", c.name)
            sub.set_extra_attribute("contact:phones", c.phone_numbers)
            items.append(sub)
        return items
