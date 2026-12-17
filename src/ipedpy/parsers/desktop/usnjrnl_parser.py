"""
Parser forense del NTFS USN Change Journal ($UsnJrnl:$J) — MS-JRNL.
Migración del UsnJrnlParser de IPED (Java) a Python puro.

Soporta el formato "sparse file" exportado por herramientas como MFTECmd/
analyzeusn (datos sin cabecera $J, registros alineados) y también el stream
completo con cabecera. Extrae: timestamp, Reason flags, filenames (UTF-16),
reference numbers y attribute/lista de operaciones.
"""

from __future__ import annotations

import logging
import struct
from datetime import UTC, datetime
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.parsers.base import BaseParser

logger = logging.getLogger(__name__)

USN_REASON = {
    0x00000001: "DataExtend",
    0x00000002: "DataOverwrite",
    0x00000004: "FileCreate",
    0x00000008: "FileDelete",
    0x00000010: "FileAttrExtend",
    0x00000020: "FileAttrOverwrite",
    0x00000040: "Link",
    0x00000080: "Unlink",
    0x00000100: "RenameOldName",
    0x00000200: "RenameNewName",
    0x00000800: "SecurityOverride",
    0x00001000: "Compression",
    0x00002000: "ObjectID",
    0x00004000: "Encryption",
}


def _filetime_to_datetime(ft: int) -> datetime | None:
    if ft == 0:
        return None
    try:
        return datetime.fromtimestamp((ft - 116444736000000000) / 10_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


class UsnJrnlParser(BaseParser):
    """Extrae registros MFT_RECORD_USN_V2 del journal de cambios NTFS."""

    @property
    def name(self) -> str:
        return "UsnJrnlParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        low = item.name.lower()
        return "$usnjrnl" in low or low.endswith(".usn") or "usnJRNL".lower() in low

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        stream.seek(0)
        blob = stream.read()
        if len(blob) < 60:
            return []

        # Si contiene la cabecera $J, localizar el primer registro válido; si no,
        # intentar desde offset 0 (volcado sparse).
        start = self._find_first_record(blob)
        if start is None:
            return []

        results: list[Item] = []
        offset = start
        counter = 1
        max_records = 100_000
        while offset + 60 <= len(blob) and counter <= max_records:
            size = struct.unpack_from("<I", blob, offset)[0]
            major = struct.unpack_from("<H", blob, offset + 16)[0]
            if size < 60 or size % 8 != 0 or offset + size > len(blob):
                break
            if major != 2:
                offset += 8
                continue
            rec = self._parse_v2(blob, offset, size)
            if rec is not None:
                child = Item(
                    id=item.id * 1000000 + counter,
                    parent_ids=[item.id],
                    name=f"USN #{counter}: {rec['filename']}",
                    path=f"{item.path}/usn_{counter}",
                    subitem=True,
                    modified=rec["timestamp"],
                    media_type="application/x-ntfs-usn",
                )
                child.add_category("Sistema/USN Journal")
                child.content = (
                    f"{rec['filename']} | reason={','.join(rec['reasons'])} | "
                    f"FRN={rec['frn']:X} Parent={rec['parent_frn']:X}"
                )
                child.set_extra_attribute("Filename", rec["filename"])
                child.set_extra_attribute("Reason", ", ".join(rec["reasons"]))
                child.set_extra_attribute("FRN", f"{rec['frn']:016X}")
                child.set_extra_attribute("ParentFRN", f"{rec['parent_frn']:016X}")
                child.set_extra_attribute("AttributeFlags", rec["attrs"])
                results.append(child)
                counter += 1
            offset += size
        return results

    @staticmethod
    def _find_first_record(blob: bytes) -> int | None:
        for off in range(0, min(len(blob) - 60, 64 * 1024), 8):
            size = struct.unpack_from("<I", blob, off)[0]
            major = struct.unpack_from("<H", blob, off + 16)[0]
            client = struct.unpack_from("<H", blob, off + 58)[0]
            if 60 <= size <= 4096 and size % 8 == 0 and major == 2 and client in (0, 1):
                return off
        return None

    @staticmethod
    def _parse_v2(blob: bytes, off: int, size: int) -> dict | None:
        try:
            (_size, _ver, frn, parent_frn, timestamp, reason, _src, attrs, _state,
             name_len, name_off) = struct.unpack_from("<IIQQQIIHHII", blob, off)
            fname = blob[off + name_off : off + name_off + name_len].decode(
                "utf-16-le", errors="replace"
            )
            reasons = [label for bit, label in USN_REASON.items() if reason & bit]
            return {
                "frn": frn,
                "parent_frn": parent_frn,
                "timestamp": _filetime_to_datetime(timestamp),
                "reasons": reasons or [f"0x{reason:08X}"],
                "attrs": attrs,
                "filename": fname,
            }
        except Exception as exc:  # noqa: BLE001
            logger.debug("Registro USN ilegible @%d: %s", off, exc)
            return None
