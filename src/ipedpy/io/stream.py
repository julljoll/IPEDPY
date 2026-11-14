"""
Abstracciones de I/O Forense en Modo Solo Lectura y Sanitización de Rutas (Prevención CWE-22).
Garantiza que la lectura de evidencias masivas nunca altere el archivo origen
y protege contra ataques de salto de directorio (Tar-Slip / Zip-Slip).
"""

from __future__ import annotations

import io
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from ipedpy.core.exceptions import CorruptedEvidenceException, ZipBombException


def sanitize_forensic_path(raw_member_path: str) -> str:
    """
    Sanitiza una ruta interna proveniente de un contenedor (.tar, .zip, .ab)
    bloqueando saltos de directorio ('..'), rutas absolutas y bytes nulos (CWE-22).
    """
    cleaned = raw_member_path.replace("\x00", "").replace("\\", "/").lstrip("/")
    posix_path = PurePosixPath(cleaned)

    safe_parts: list[str] = []
    for part in posix_path.parts:
        if part in ("", ".", "/"):
            continue
        if part == "..":
            raise CorruptedEvidenceException(
                f"Detectado intento de salto de directorio (Path Traversal CWE-22): {raw_member_path!r}"
            )
        safe_parts.append(part)

    if not safe_parts:
        return "root_unnamed_item"
    return "/".join(safe_parts)


class BoundedStreamWrapper(io.RawIOBase):
    """
    Envoltura de flujo binario con límite máximo de bytes leídos para mitigar ataques ZipBomb.
    """

    def __init__(self, underlying: BinaryIO, max_bytes: int = 512 * 1024 * 1024) -> None:
        self._stream = underlying
        self._max_bytes = max_bytes
        self._bytes_read = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        self._bytes_read += len(chunk)
        if self._bytes_read > self._max_bytes:
            raise ZipBombException(
                f"El flujo excedió el límite de seguridad descomprimido ({self._max_bytes} bytes)."
            )
        return chunk


def open_readonly_stream(path: Path) -> BinaryIO:
    """Abre un archivo local garantizando modo binario estrictamente de solo lectura."""
    return open(path, "rb")
