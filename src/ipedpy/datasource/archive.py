"""
Conector Forense para Contenedores Empaquetados (.tar, .zip, .ufdr y respaldos .ab de Android).
Incluye sanitización anti-Path-Traversal (CWE-22) y desempaquetado .ab nativo sin Java.
"""

from __future__ import annotations

import io
import tarfile
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from ipedpy.android.ab_unpacker import AndroidBackupUnpacker
from ipedpy.core.datasource import DataSource
from ipedpy.core.item import Item
from ipedpy.io.stream import sanitize_forensic_path


class ArchiveDataSource(DataSource):
    """
    Permite ingerir directamente un contenedor .tar, .zip, .ufdr o .ab
    enumerando sus miembros internos como instancias Item en memoria/streaming.
    """

    def __init__(self, archive_path: Path, ab_password: str | None = None) -> None:
        self._archive_path = archive_path.resolve()
        self._ab_password = ab_password
        self._member_bytes: dict[int, bytes] = {}
        self._is_open = False

    @property
    def source_path(self) -> Path:
        return self._archive_path

    def open(self) -> None:
        if not self._archive_path.is_file():
            raise FileNotFoundError(f"El contenedor de evidencia no existe: {self._archive_path}")
        self._is_open = True

    def close(self) -> None:
        self._member_bytes.clear()
        self._is_open = False

    def iterate_items(self) -> Iterator[Item]:
        if not self._is_open:
            self.open()

        suffix = self._archive_path.suffix.lower()
        if suffix == ".ab":
            with open(self._archive_path, "rb") as fp:
                tar_bytes, _, _ = AndroidBackupUnpacker.unpack_to_tar_bytes(
                    fp, password=self._ab_password
                )
            yield from self._iterate_tar_stream(io.BytesIO(tar_bytes))
        elif suffix in (".tar", ".tgz", ".gz"):
            with open(self._archive_path, "rb") as fp:
                yield from self._iterate_tar_stream(fp)
        elif suffix in (".zip", ".ufdr"):
            yield from self._iterate_zip_file(self._archive_path)
        else:
            raise ValueError(f"Formato de contenedor no soportado por ArchiveDataSource: {suffix}")

    def _iterate_tar_stream(self, stream: BinaryIO) -> Iterator[Item]:
        next_id = 1
        with tarfile.open(fileobj=stream, mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                safe_rel = sanitize_forensic_path(member.name)
                fname = Path(safe_rel).name
                ext = Path(fname).suffix.lower().lstrip(".") if Path(fname).suffix else None

                extracted = tf.extractfile(member)
                payload = extracted.read() if extracted else b""
                self._member_bytes[next_id] = payload

                dt = datetime.fromtimestamp(member.mtime, tz=UTC) if member.mtime > 0 else None
                yield Item(
                    id=next_id,
                    name=fname,
                    path=f"/{safe_rel}",
                    ext=ext,
                    size=len(payload),
                    modified=dt,
                    subitem=True,
                )
                next_id += 1

    def _iterate_zip_file(self, zip_path: Path) -> Iterator[Item]:
        next_id = 1
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                safe_rel = sanitize_forensic_path(info.filename)
                fname = Path(safe_rel).name
                ext = Path(fname).suffix.lower().lstrip(".") if Path(fname).suffix else None

                payload = zf.read(info.filename)
                self._member_bytes[next_id] = payload

                dt: datetime | None = None
                if info.date_time and info.date_time[0] >= 1980:
                    dt = datetime(*info.date_time, tzinfo=UTC)

                yield Item(
                    id=next_id,
                    name=fname,
                    path=f"/{safe_rel}",
                    ext=ext,
                    size=len(payload),
                    modified=dt,
                    subitem=True,
                )
                next_id += 1

    def open_stream(self, item: Item) -> BinaryIO:
        data = self._member_bytes.get(item.id)
        if data is None:
            raise FileNotFoundError(f"Contenido no disponible para el ítem {item.id} ({item.name})")
        return io.BytesIO(data)
