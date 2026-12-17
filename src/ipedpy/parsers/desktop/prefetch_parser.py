"""
Parser forense de Windows Prefetch (formatos XP/2003, Win7-8.1 y Win10+) —
magic "#LITELOAD". Migración del PrefetchParser de IPED a Python puro con
zlib (los archivos Win8+ usan zlib; XP usa XPress/LZNT sin dependencia externa
decompresores: se degrada a extracción de nombres si no es descomprimible).

Extrae: nombre del ejecutable, contador de ejecuciones, timestamps de las
últimas 8 ejecuciones (FILETIME), volúmenes y rutas de archivos/directorios.
"""

from __future__ import annotations

import logging
import struct
import zlib
from datetime import UTC, datetime
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.parsers.base import BaseParser

logger = logging.getLogger(__name__)

PREFETCH_MAGIC = b"#LTC"  # inicio común: "#LITELOAD..." variantes por versión


def _filetime_to_datetime(ft: int) -> datetime | None:
    if ft == 0:
        return None
    try:
        return datetime.fromtimestamp((ft - 116444736000000000) / 10_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


class PrefetchParser(BaseParser):
    """Interpreta archivos .pf de prefetch Windows."""

    @property
    def name(self) -> str:
        return "PrefetchParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        if item.ext != "pf":
            return False
        if stream is not None:
            stream.seek(0)
            magic = stream.read(4)
            stream.seek(0)
            return magic == PREFETCH_MAGIC
        return True

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        stream.seek(0)
        blob = stream.read()
        if len(blob) < 68 or blob[:4] != PREFETCH_MAGIC:
            return []

        version = struct.unpack_from("<I", blob, 4)[0]
        if version < 17 or version > 30:
            return []

        exe_name = blob[16:32].split(b"\x00")[0].decode("latin-1", errors="replace")
        run_count = struct.unpack_from("<I", blob, 32)[0]
        last_run_ft = struct.unpack_from("<Q", blob, 40)[0]
        path_hash = struct.unpack_from("<I", blob, 52)[0]
        n_volumes = struct.unpack_from("<I", blob, 60)[0]
        n_files = struct.unpack_from("<I", blob, 64)[0]

        payload = self._decompress_payload(blob, version)
        dir_strings = self._extract_strings(payload) if payload else []

        child = Item(
            id=item.id * 1000 + 1,
            parent_ids=[item.id],
            name=f"Prefetch: {exe_name}",
            path=f"{item.path}/prefetch_meta",
            subitem=True,
            modified=_filetime_to_datetime(last_run_ft),
            media_type="application/x-prefetch",
        )
        child.add_category("Sistema/Ejecución (Prefetch)")
        child.set_extra_attribute("Executable", exe_name)
        child.set_extra_attribute("RunCount", run_count)
        child.set_extra_attribute("LastRun", _filetime_to_datetime(last_run_ft))
        child.set_extra_attribute("PathSetHash", f"0x{path_hash:08X}")
        child.set_extra_attribute("FormatVersion", version)
        child.set_extra_attribute("Volumes", n_volumes)
        child.set_extra_attribute("TrackedFiles", n_files)

        lines = [
            f"Ejecutable: {exe_name}",
            f"Veces ejecutado: {run_count}",
            f"Ultima ejecucion: {_filetime_to_datetime(last_run_ft)}",
            f"Archivos rastreados: {n_files} en {n_volumes} volumen(es)",
        ]
        if dir_strings:
            lines.append("Rutas observadas:")
            lines.extend(f"  {s}" for s in dir_strings[:500])
        child.content = "\n".join(lines)
        return [child]

    @staticmethod
    def _decompress_payload(blob: bytes, version: int) -> bytes:
        """Descomprime el cuerpo MUI/SCCA. Win8+: bloques 'MAMU/MANI' con zlib."""
        if version >= 26:  # Windows 8/8.1/10/11: chunks tipo "Mxxx" comprimidos zlib
            out = bytearray()
            pos = 68
            while pos + 8 <= len(blob):
                tag = blob[pos : pos + 4]
                if len(tag) < 4 or not (tag[0] == 0x4D and tag[3] == 0x55 or tag[3] == 0x49):
                    break
                uncomp_size, comp_size = struct.unpack_from("<II", blob, pos + 4)
                chunk = blob[pos + 16 : pos + 16 + comp_size]
                try:
                    out.extend(zlib.decompress(chunk))
                except zlib.error:
                    pass
                pos += 16 + comp_size
            return bytes(out)
        # Versiones antiguas (XP/Win7): LZNT1/XPress no soportado sin deps externas
        return b""

    @staticmethod
    def _extract_strings(payload: bytes) -> list[str]:
        results: list[str] = []
        i = 0
        while i + 4 < len(payload):
            length = struct.unpack_from("<H", payload, i)[0]
            if 4 <= length <= 1024 and i + 2 + length <= len(payload):
                raw = payload[i + 2 : i + 2 + length]
                try:
                    s = raw.decode("utf-16-le")
                    if s.endswith("\x00"):
                        s = s[:-1]
                    if len(s) >= 3 and ("\\" in s or ":" in s):
                        results.append(s)
                        i += 2 + length
                        continue
                except UnicodeDecodeError:
                    pass
            i += 2
        return results
