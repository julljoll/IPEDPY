"""
Parser forense para extracciones móviles de Cellebrite UFED y contenedores UFDR.
Interpreta estructuras report.xml y extrae chats, llamadas, contactos y localizaciones GPS.
"""

import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime
from typing import IO, BinaryIO

from dateutil import parser as date_parser

from ipedpy.core.item import Item
from ipedpy.core.properties import ExtraProperties
from ipedpy.parsers.base import BaseParser


class UfedParser(BaseParser):
    """Parser forense para reportes XML y contenedores UFDR de Cellebrite UFED."""

    @property
    def name(self) -> str:
        return "UfedParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        lower_name = item.name.lower()
        if lower_name.endswith(".ufdr"):
            return True
        if lower_name == "report.xml" or lower_name.endswith("_report.xml"):
            return True
        return False

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        lower_name = item.name.lower()
        if lower_name.endswith(".ufdr"):
            return self._parse_ufdr_archive(item, stream)
        else:
            return self._parse_xml_stream(item, stream)

    def _parse_ufdr_archive(self, item: Item, stream: BinaryIO) -> list[Item]:
        """Abre el archivo UFDR (ZIP) y localiza report.xml para su análisis."""
        results: list[Item] = []
        try:
            with zipfile.ZipFile(stream) as zf:
                report_files = [n for n in zf.namelist() if n.lower().endswith("report.xml")]
                if not report_files:
                    return results

                for rep_file in report_files:
                    with zf.open(rep_file) as rep_stream:
                        results.extend(self._parse_xml_stream(item, rep_stream))
        except zipfile.BadZipFile:
            pass
        return results

    def _parse_xml_stream(self, item: Item, stream: IO[bytes]) -> list[Item]:
        """Interpreta el XML de Cellebrite UFED."""
        results: list[Item] = []
        subitem_counter = 1

        try:
            # Parsear incremental o con ElementTree
            tree = ET.parse(stream)
            root = tree.getroot()

            # Buscar modelos de tipo ChatActivity, Call, Contact, Location
            for model in root.findall(".//model"):
                model_type = model.get("type", "")

                if model_type in ("ChatActivity", "InstantMessage"):
                    msg_item = self._parse_chat_model(item, model, subitem_counter)
                    if msg_item:
                        results.append(msg_item)
                        subitem_counter += 1

                elif model_type in ("Call", "PhoneCall"):
                    call_item = self._parse_call_model(item, model, subitem_counter)
                    if call_item:
                        results.append(call_item)
                        subitem_counter += 1

                elif model_type in ("Contact",):
                    contact_item = self._parse_contact_model(item, model, subitem_counter)
                    if contact_item:
                        results.append(contact_item)
                        subitem_counter += 1

                elif model_type in ("Location", "Coordinate"):
                    loc_item = self._parse_location_model(item, model, subitem_counter)
                    if loc_item:
                        results.append(loc_item)
                        subitem_counter += 1

        except ET.ParseError:
            pass

        return results

    def _get_property_val(self, model: ET.Element, prop_name: str) -> str | None:
        for prop in model.findall("./property"):
            if prop.get("name") == prop_name:
                val = prop.find("./value")
                if val is not None and val.text:
                    return val.text.strip()
                if prop.text and prop.text.strip():
                    return prop.text.strip()
        return None

    def _parse_chat_model(self, parent: Item, model: ET.Element, counter: int) -> Item | None:
        body = self._get_property_val(model, "Body") or self._get_property_val(model, "Text") or ""
        service = self._get_property_val(model, "ServiceName") or "UFED_Chat"
        timestamp_str = self._get_property_val(model, "TimeStamp")
        direction = self._get_property_val(model, "Direction") or "Unknown"
        from_user = (
            self._get_property_val(model, "From") or self._get_property_val(model, "Source") or ""
        )
        to_user = self._get_property_val(model, "To") or ""

        dt: datetime | None = None
        if timestamp_str:
            try:
                dt = date_parser.parse(timestamp_str)
            except Exception:
                pass

        sub_id = (parent.id * 100000) + counter
        item = Item(
            id=sub_id,
            parent_ids=[parent.id],
            name=f"UFED_Chat_{counter}",
            path=f"{parent.path}/Chats/Msg_{counter}",
            created=dt,
            subitem=True,
            media_type="application/x-iped-chat-message",
            content=body,
        )
        item.add_category("Comunicação/Mensagem")
        item.set_extra_attribute(ExtraProperties.MESSAGE_BODY, body)
        item.set_extra_attribute(ExtraProperties.COMMUNICATION_FROM, from_user)
        if to_user:
            item.set_extra_attribute(ExtraProperties.COMMUNICATION_TO, to_user)
        if dt:
            item.set_extra_attribute(ExtraProperties.COMMUNICATION_DATE, dt)
        item.set_extra_attribute(ExtraProperties.COMMUNICATION_DIRECTION, direction)
        item.set_extra_attribute("ufed:service", service)
        return item

    def _parse_call_model(self, parent: Item, model: ET.Element, counter: int) -> Item | None:
        party = (
            self._get_property_val(model, "Parties")
            or self._get_property_val(model, "Number")
            or "Desconocido"
        )
        call_type = (
            self._get_property_val(model, "CallType")
            or self._get_property_val(model, "Type")
            or "Call"
        )
        timestamp_str = self._get_property_val(model, "TimeStamp")
        duration = self._get_property_val(model, "Duration")

        dt: datetime | None = None
        if timestamp_str:
            try:
                dt = date_parser.parse(timestamp_str)
            except Exception:
                pass

        sub_id = (parent.id * 100000) + counter
        item = Item(
            id=sub_id,
            parent_ids=[parent.id],
            name=f"UFED_Call_{counter}",
            path=f"{parent.path}/Calls/Call_{counter}",
            created=dt,
            subitem=True,
            media_type="application/x-iped-call-record",
            content=f"Llamada {call_type} con {party}. Duración: {duration or 'N/A'}",
        )
        item.add_category("Comunicação/Chamadas")
        item.set_extra_attribute("call:party", party)
        item.set_extra_attribute("call:type", call_type)
        if duration:
            item.set_extra_attribute("call:duration", duration)
        if dt:
            item.set_extra_attribute(ExtraProperties.COMMUNICATION_DATE, dt)
        return item

    def _parse_contact_model(self, parent: Item, model: ET.Element, counter: int) -> Item | None:
        name = self._get_property_val(model, "Name") or "Contacto sin nombre"
        entries = self._get_property_val(model, "Entries") or ""

        sub_id = (parent.id * 100000) + counter
        item = Item(
            id=sub_id,
            parent_ids=[parent.id],
            name=f"UFED_Contact_{counter}_{name}",
            path=f"{parent.path}/Contacts/{name}",
            subitem=True,
            media_type="application/x-iped-contact",
            content=f"Contacto: {name}. Datos: {entries}",
        )
        item.add_category("Contatos")
        item.set_extra_attribute("contact:name", name)
        item.set_extra_attribute("contact:entries", entries)
        return item

    def _parse_location_model(self, parent: Item, model: ET.Element, counter: int) -> Item | None:
        lat = self._get_property_val(model, "Latitude")
        lon = self._get_property_val(model, "Longitude")
        timestamp_str = self._get_property_val(model, "TimeStamp")

        if not lat or not lon:
            return None

        try:
            f_lat = float(lat)
            f_lon = float(lon)
        except ValueError:
            return None

        dt: datetime | None = None
        if timestamp_str:
            try:
                dt = date_parser.parse(timestamp_str)
            except Exception:
                pass

        sub_id = (parent.id * 100000) + counter
        item = Item(
            id=sub_id,
            parent_ids=[parent.id],
            name=f"UFED_GPS_{counter}",
            path=f"{parent.path}/Locations/Point_{counter}",
            created=dt,
            subitem=True,
            media_type="application/x-iped-location",
            content=f"Coordenadas GPS: {f_lat}, {f_lon}",
        )
        item.add_category("Geolocalização")
        item.set_extra_attribute(ExtraProperties.GEO_LATITUDE, f_lat)
        item.set_extra_attribute(ExtraProperties.GEO_LONGITUDE, f_lon)
        if dt:
            item.set_extra_attribute(ExtraProperties.GEO_TIMESTAMP, dt)
        return item
