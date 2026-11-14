"""
Interfaces abstractas para fuentes de datos y evidencias forenses.
"""

from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from ipedpy.core.item import Item


class DataSource(ABC):
    """
    Abstracción base para cualquier fuente de evidencia digital:
    carpetas locales, imágenes de disco (RAW/DD, E01, VHD) o extracciones móviles (UFED, GrayKey).
    """

    @abstractmethod
    def open(self) -> None:
        """Inicializa los descriptores de lectura en modo solo lectura."""

    @abstractmethod
    def close(self) -> None:
        """Cierra y libera descriptores de archivo de evidencia."""

    @abstractmethod
    def iterate_items(self) -> Iterator[Item]:
        """Enumera todos los ítems contenidos en la evidencia."""

    @abstractmethod
    def open_stream(self, item: Item) -> BinaryIO:
        """Abre un flujo de bytes de solo lectura para el contenido de un ítem."""

    @property
    @abstractmethod
    def source_path(self) -> Path:
        """Ruta al archivo o contenedor de evidencia."""
