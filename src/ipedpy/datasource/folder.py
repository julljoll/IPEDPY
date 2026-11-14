"""
Fuente de datos forense para directorios lógicos y archivos individuales.
Preserva marcas de tiempo MAC (Modified, Accessed, Created/Changed) en UTC.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from ipedpy.core.datasource import DataSource
from ipedpy.core.item import Item


class FolderDataSource(DataSource):
    """
    Enumera de manera determinista y recursiva los archivos contenidos en un directorio
    o un archivo de evidencia individual en modo de solo lectura.
    """

    def __init__(self, root_path: Path) -> None:
        self._root_path = root_path.resolve()
        self._id_to_path: dict[int, Path] = {}
        self._is_open = False

    @property
    def source_path(self) -> Path:
        return self._root_path

    def open(self) -> None:
        if not self._root_path.exists():
            raise FileNotFoundError(f"La fuente de evidencia no existe: {self._root_path}")
        self._is_open = True

    def close(self) -> None:
        self._id_to_path.clear()
        self._is_open = False

    def iterate_items(self) -> Iterator[Item]:
        if not self._is_open:
            self.open()

        next_id = 1
        if self._root_path.is_file():
            self._id_to_path[next_id] = self._root_path
            yield self._build_item(next_id, self._root_path, self._root_path.name)
            return

        for dirpath, dirnames, filenames in os.walk(self._root_path):
            dirnames.sort()
            filenames.sort()
            curr_dir = Path(dirpath)
            for fname in filenames:
                full_path = curr_dir / fname
                if not full_path.is_file():
                    continue
                rel_path = full_path.relative_to(self._root_path).as_posix()
                self._id_to_path[next_id] = full_path
                yield self._build_item(next_id, full_path, rel_path)
                next_id += 1

    def open_stream(self, item: Item) -> BinaryIO:
        target = self._id_to_path.get(item.id)
        if target is None or not target.is_file():
            raise FileNotFoundError(
                f"No se encontró ruta física para el ítem {item.id} ({item.name})"
            )
        return open(target, "rb")

    @staticmethod
    def _build_item(item_id: int, file_path: Path, rel_path: str) -> Item:
        stat = file_path.stat()
        ext = file_path.suffix.lower().lstrip(".") if file_path.suffix else None
        return Item(
            id=item_id,
            name=file_path.name,
            path=f"/{rel_path}",
            ext=ext,
            size=stat.st_size,
            modified=datetime.fromtimestamp(stat.st_mtime, tz=UTC),
            accessed=datetime.fromtimestamp(stat.st_atime, tz=UTC),
            created=datetime.fromtimestamp(stat.st_ctime, tz=UTC),
            is_dir=False,
        )
