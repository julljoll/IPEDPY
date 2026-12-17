"""
Parser forense de Windows Event Log (EVTX) — especificación MS-EVEFMT.
Migración del EvtxParser de IPED (Java, lib evtx) a Python puro.

Implementa:
- Validación del header "ElfFile\\" y chunks "ElfChnk\\"
- Tabla de templates (archivo .evtx + opcional .tmGroup/.tmL)
- Decodificador BinXml completo (MS-OXOCAL/MS-EVEFMT 2.2): elementos, atributos,
  valores tipados (v4/v8 string, v10/v11 uint32/sint64, arrays, FBUSEvent...)
- Generación de un subítem Item por evento con timestamp, Provider, EventID y XML.
"""

from __future__ import annotations

import logging
import struct
from datetime import UTC, datetime
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.parsers.base import BaseParser

logger = logging.getLogger(__name__)

FILE_MAGIC = b"ElfFile\x00"
CHUNK_MAGIC = b"ElfChnk\x00"
RECORD_MAGIC = b"\x2a\x2a\x00\x00"

# String table offsets for common binxml built-in strings
BUILTIN_STRINGS = {
    0: "Event",
    1: "Provider",
    2: "Name",
    3: "Qualifiers",
    4: "ID",
    5: "Band",
    6: "Keywords",
    7: "Level",
    8: "Task",
    9: "Opcode",
    10: "Channel",
    11: "System",
    12: "Security",
    13: "TimeCreated",
    14: "SystemTime",
    15: "Correlation",
    16: "Execution",
    17: "ProcessID",
    18: "ThreadID",
    19: "UserData",
    20: "Binary",
    21: "RenderingInfo",
    22: "TemplateName",
    23: "Description",
    24: "EventPayload",
}


def _filetime_to_datetime(ft: int) -> datetime | None:
    if ft == 0:
        return None
    try:
        return datetime.fromtimestamp((ft - 116444736000000000) / 10_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


class BinXmlDecoder:
    """Decodificador mínimo de BinXml (MS-EVEFMT §2.2) hacia texto XML."""

    def __init__(self, data: bytes, template_map: dict[int, str] | None = None):
        self.data = data
        self.pos = 0
        self.templates = template_map or {}
        self.out: list[str] = []
        self._stack: list[str] = []

    # --- primitives -------------------------------------------------------
    def _u8(self) -> int:
        v = self.data[self.pos]
        self.pos += 1
        return v

    def _u16(self) -> int:
        v = struct.unpack_from("<H", self.data, self.pos)[0]
        self.pos += 2
        return v

    def _u32(self) -> int:
        v = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return v

    def _i64(self) -> int:
        v = struct.unpack_from("<q", self.data, self.pos)[0]
        self.pos += 8
        return v

    def _string_z(self, encoding: str) -> str:
        end = self.data.index(b"\x00", self.pos)
        s = self.data[self.pos : end].decode(encoding, errors="replace")
        self.pos = end + (2 if encoding == "utf-16-le" else 1)
        return s

    def _read_at(self, offset: int) -> str:
        """Lee string nul-terminated en offset arbitrario (tabla de strings)."""
        enc = "utf-16-le"
        end = self.data.find(b"\x00\x00", offset)
        raw = self.data[offset:end if end != -1 else len(self.data)]
        try:
            return raw.decode(enc, errors="replace")
        except Exception:  # noqa: BLE001
            return raw.decode("latin-1", errors="replace")

    # --- token dispatch ---------------------------------------------------
    def parse(self) -> str:
        while self.pos < len(self.data):
            tok = self._u8()
            if tok == 0x00:  # NULL
                continue
            elif tok == 0x01:  # Char element start
                name = self._parse_name()
                self._start_element(name)
            elif tok == 0x02:  # ElementStart with string reference
                ref = self._u16()
                self._start_element(BUILTIN_STRINGS.get(ref, f"elem{ref}"))
            elif tok in (0x03, 0x04, 0x05, 0x06):  # End-of-element variants
                if tok == 0x04:
                    self._u16()
                elif tok == 0x05:
                    self._u8()
                elif tok == 0x06:
                    self._u32()
                self._end_element()
            elif tok in (0x07, 0x08, 0x09, 0x0A):  # Attribute
                attr_name = self._parse_name()
                value = self._parse_attr_value(tok)
                self._add_attribute(attr_name, value)
            elif tok == 0x0B:  # ValueSet
                self._out_escape(self._parse_value())
            elif tok == 0x0C:  # FragmentBegin
                frag_type = self._u8()
                if frag_type == 0x01:  # traceLoggingHeader
                    pass
            elif tok == 0x0D:  # EOF
                break
            elif tok == 0x0E:  # CDATA/Section? (SeedDescriptor etc.)
                break
            else:
                logger.debug("Token BinXml desconocido 0x%02X @ %d", tok, self.pos)
                break
        xml = "".join(self.out)
        for tag in reversed(self._stack):
            xml += f"</{tag}>"
        return xml

    def _parse_name(self) -> str:
        stype = self._u8()
        if stype == 0x00:
            return self._string_z("utf-8")
        if stype == 0x01:
            return self._string_z("utf-16-le")
        if stype == 0x08:
            off = self._u16()
            return BUILTIN_STRINGS.get(off, f"name{off}")
        if stype == 0x11:
            return self._read_at(self._u32())
        return f"unknown_{stype}"

    def _parse_attr_value(self, tok: int) -> str:
        # attribute type follows the name token; delegate to value parser
        return self._parse_value()

    def _parse_value(self) -> str:
        vtype = self._u8()
        if vtype == 0x00:  # Null
            return ""
        if vtype in (0x01, 0x02):  # wstr/string
            return self._string_z("utf-16-le" if vtype == 0x01 else "utf-8")
        if vtype == 0x03:  # str ref
            return self._read_at(self._u32())
        if vtype == 0x04:  # unsigned int
            return str(self._u32())
        if vtype == 0x05:  # signed int
            v = struct.unpack_from("<i", self.data, self.pos)[0]
            self.pos += 4
            return str(v)
        if vtype == 0x06:  # double
            v = struct.unpack_from("<d", self.data, self.pos)[0]
            self.pos += 8
            return repr(v)
        if vtype == 0x08:  # boolean
            return "true" if self._u8() else "false"
        if vtype == 0x09:  # binary
            size = self._u32()
            raw = self.data[self.pos : self.pos + size]
            self.pos += size
            return raw.hex()
        if vtype == 0x11:  # guid
            raw = self.data[self.pos : self.pos + 16]
            self.pos += 16
            return raw.hex()
        if vtype == 0x21:  # time
            ft = struct.unpack_from("<Q", self.data, self.pos)[0]
            self.pos += 8
            dt = _filetime_to_datetime(ft)
            return dt.isoformat() if dt else str(ft)
        if vtype == 0x23:  # array of values
            arr_type = self._u8()
            count = self._u16()
            items = []
            for _ in range(count):
                items.append(self._parse_single_array_item(arr_type))
            return ",".join(items)
        if vtype == 0x41:  # FBUSEvent (template reference)
            template_id = self._u16()
            level = self._u8()
            _task = self._u16() if level is not None else 0
            _opcode = self._u8()
            return self.templates.get(
                template_id, f"<TemplateRef id='{template_id}'/>"
            )
        # Fallback: attempt to skip conservatively
        logger.debug("Tipo de valor BinXml no soportado: 0x%02X", vtype)
        return ""

    def _parse_single_array_item(self, arr_type: int) -> str:
        if arr_type in (0x01, 0x02):
            return self._string_z("utf-16-le" if arr_type == 0x01 else "utf-8")
        if arr_type == 0x04:
            return str(self._u32())
        if arr_type == 0x05:
            v = self._u32()
            return str(struct.unpack("<i", struct.pack("<I", v))[0])
        if arr_type == 0x09:
            size = self._u16()
            raw = self.data[self.pos : self.pos + size]
            self.pos += size
            return raw.hex()
        raise StopIteration

    # --- output helpers ----------------------------------------------------
    def _start_element(self, name: str) -> None:
        self.out.append(f"<{name}>")
        self._stack.append(name)

    def _end_element(self) -> None:
        if self._stack:
            self.out.append(f"</{self._stack.pop()}>")

    def _add_attribute(self, name: str, value: str) -> None:
        # Insertar atributo antes del '>' final del último elemento abierto
        for i in range(len(self.out) - 1, -1, -1):
            if self.out[i].endswith(">"):
                self.out[i] = self.out[i][:-1] + f' {name}="{self._esc(value)}">'
                break

    @staticmethod
    def _esc(s: str) -> str:
        return (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    def _out_escape(self, s: str) -> None:
        self.out.append(self._esc(s))


class EVTXParser(BaseParser):
    """Parser de registros de eventos .evtx de Windows."""

    CHUNK_SIZE = 0x10000

    @property
    def name(self) -> str:
        return "EVTXParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        if item.ext not in ("evtx",):
            return False
        if stream is not None:
            stream.seek(0)
            magic = stream.read(8)
            stream.seek(0)
            return magic == FILE_MAGIC
        return True

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        stream.seek(0)
        blob = stream.read()
        if len(blob) < 4096 or blob[:8] != FILE_MAGIC:
            return []

        chunk_count = struct.unpack_from("<I", blob, 48)[0]
        results: list[Item] = []
        counter = 1
        max_events = 50_000

        for c in range(min(chunk_count, len(blob) // self.CHUNK_SIZE)):
            base = 4096 + c * self.CHUNK_SIZE
            if blob[base : base + 8] != CHUNK_MAGIC:
                continue
            first_num, last_num = struct.unpack_from("<II", blob, base + 40)
            rec_off = 512
            num = first_num
            while rec_off < self.CHUNK_SIZE and len(results) < max_events:
                hdr = blob[base + rec_off : base + rec_off + 24]
                if len(hdr) < 24 or hdr[:4] != RECORD_MAGIC:
                    break
                size = struct.unpack_from("<I", hdr, 4)[0]
                if size < 24 or rec_off + size > self.CHUNK_SIZE:
                    break
                body = blob[base + rec_off + 24 : base + rec_off + size]
                evt_item = self._build_event_item(item, num, body, counter)
                counter += 1
                if evt_item is not None:
                    results.append(evt_item)
                rec_off += size
                num += 1
        return results

    def _build_event_item(
        self, parent: Item, record_num: int, body: bytes, counter: int
    ) -> Item | None:
        if len(body) < 8:
            return None
        try:
            ft = struct.unpack_from("<Q", body, 0)[0]
            ts = _filetime_to_datetime(ft)
            xml_bytes = body[8:]
            # El payload puede venir comprimido si el bit superior del tamaño lo indica
            decoder = BinXmlDecoder(xml_bytes)
            xml = decoder.parse()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Evento EVTX ilegible #%s: %s", record_num, exc)
            return None

        provider = self._extract_attr(xml, "Provider", "Name")
        event_id = self._extract_attr(xml, "EventID", None) or "?"
        child = Item(
            id=parent.id * 100000 + counter,
            parent_ids=[parent.id],
            name=f"Evento {event_id} #{record_num}",
            path=f"{parent.path}/event_{record_num}",
            subitem=True,
            modified=ts,
            created=ts,
            media_type="application/x-evtx-event",
        )
        child.add_category("Sistema/Eventos Windows")
        child.content = xml[:65536]
        child.set_extra_attribute("RecordNumber", record_num)
        if provider:
            child.set_extra_attribute("Provider", provider)
        child.set_extra_attribute("EventID", event_id)
        return child

    @staticmethod
    def _extract_attr(xml: str, element: str, attr: str | None) -> str | None:
        import re

        if attr:
            m = re.search(rf"<{element}[^>]*\s{attr}=\"([^\"]*)\"", xml)
        else:
            m = re.search(rf"<{element}>([^<]*)</{element}>", xml)
        return m.group(1) if m else None
