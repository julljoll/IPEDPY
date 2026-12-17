"""
Parser forense de Resumen de Propiedades OLE (MS-OLEPS) para documentos
.doc/.xls/.ppt/.msg y contenedores Compound File Binary.
Migración del OleParser/DocumentSummaryInformation de IPED a Python, usando
olefile como única dependencia (opcional: si falta, se degrada a escaneo de
propiedades dentro del binario).

Extrae Title, Author, LastSavedBy, Create/Revision/LastSaved times,
Application, Security, y cadenas del UserDefinedProperties.
"""

from __future__ import annotations

import logging
import struct
from datetime import UTC, datetime
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.parsers.base import BaseParser

logger = logging.getLogger(__name__)

FMTID_SUMMARY = "{F29F85E0-4FF9-1068-AB91-08002B27B3D9}"
FMTID_DOCSUMMARY = "{D5CDD502-2E9C-101B-9397-08002B2CF9AE}"

PIDSI_MAP = {
    0x02: "Title",
    0x03: "Subject",
    0x04: "Author",
    0x05: "Keywords",
    0x06: "Comments",
    0x07: "Template",
    0x08: "LastSavedBy",
    0x09: "RevNumber",
    0x13: "CreateTime",
    0x14: "SaveTime",
    0x15: "LastPrintTime",
    0x0E: "TotalEditTime",
    0x0F: "Pages",
    0x10: "Words",
    0x11: "CharCount",
    0x12: "AppName",
    0x16: "Security",
}

VT_LPSTR = 30
VT_FILETIME = 64
VT_I4 = 3
VT_BOOL = 11


def _safe_vt_filetime(raw: bytes) -> datetime | None:
    ft = struct.unpack("<Q", raw)[0]
    if ft == 0:
        return None
    try:
        return datetime.fromtimestamp((ft - 116444736000000000) / 10_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


class OLEParser(BaseParser):
    """Lee property sets OLE (SummaryInformation / DocumentSummaryInformation)."""

    @property
    def name(self) -> str:
        return "OLEParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        if item.ext not in ("doc", "xls", "ppt", "msg", "msi", "pub"):
            return False
        if stream is not None:
            stream.seek(0)
            magic = stream.read(8)
            stream.seek(0)
            return magic == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        return True

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        stream.seek(0)
        props = self._read_properties(stream)
        if not props:
            return []

        child = Item(
            id=item.id * 1000 + 1,
            parent_ids=[item.id],
            name=f"{item.name} [Propriedades OLE]",
            path=f"{item.path}/ole_summary",
            subitem=True,
            media_type="application/vnd.ms-office.properties",
        )
        child.add_category("Documento/Metadados")
        for k, v in props.items():
            child.set_extra_attribute(k, v)
        child.created = props.get("CreateTime")
        child.modified = props.get("SaveTime")
        child.content = "\n".join(f"{k}: {v}" for k, v in props.items())
        return [child]

    def _read_properties(self, stream: BinaryIO) -> dict:
        try:
            import olefile  # noqa: PLC0415 - dependencia opcional con fallback
        except ImportError:
            return self._fallback_scan(stream)

        results: dict = {}
        try:
            ole = olefile.OleFileIO(stream)
        except Exception as exc:  # noqa: BLE001
            logger.debug("CFB ilegible %s: %s", getattr(stream, "name", "?"), exc)
            return results

        try:
            meta = ole.get_metadata()
            for attr, key in (
                ("title", "Title"),
                ("subject", "Subject"),
                ("author", "Author"),
                ("keywords", "Keywords"),
                ("comments", "Comments"),
                ("last_saved_by", "LastSavedBy"),
                ("creating_application", "AppName"),
                ("revnumber", "RevNumber"),
                ("num_pages", "Pages"),
                ("num_words", "Words"),
                ("num_chars", "CharCount"),
                ("total_edit_time", "TotalEditTime"),
                ("security", "Security"),
            ):
                val = getattr(meta, attr, None)
                if val not in (None, "", 0):
                    if isinstance(val, bytes):
                        val = val.decode("utf-8", errors="replace")
                    results[key] = val
            for attr, key in (
                ("create_time", "CreateTime"),
                ("last_saved_time", "SaveTime"),
                ("last_printed", "LastPrintTime"),
            ):
                val = getattr(meta, attr, None)
                if val:
                    results[key] = val
        finally:
            ole.close()
        return results

    @staticmethod
    def _fallback_scan(stream: BinaryIO) -> dict:
        """Escaneo heurístico de caderas imprimibles en el CFB sin olefile."""
        stream.seek(0)
        blob = stream.read(2 * 1024 * 1024)
        out: dict = {}
        # Buscar cadenas UTF-16 legibles largas (autores/títulos frecuentes)
        text = blob.decode("utf-16-le", errors="ignore")
        import re

        for m in re.finditer(r"[A-Za-z0-9 ._-]{6,64}", text):
            s = m.group(0).strip()
            if s and "@" in s:
                out.setdefault("PossibleAuthorEmail", s)
        return out
