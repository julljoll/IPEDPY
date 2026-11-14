"""
Interfaz base y registro de parsers forenses para IPEDPY.
"""

from abc import ABC, abstractmethod
from typing import BinaryIO

from ipedpy.core.item import Item


class BaseParser(ABC):
    """Clase base abstracta para todos los extractores y parsers de evidencia."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Nombre identificativo del parser."""

    @abstractmethod
    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        """
        Determina si el parser es capaz de interpretar el ítem basándose en su nombre,
        extensión, tipo MIME o firma binaria (número mágico).
        """

    @abstractmethod
    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        """
        Procesa el contenido del ítem, extrae metadatos/texto y retorna subítems generados
        (por ejemplo, mensajes individuales, registros de llamadas o archivos adjuntos).
        """
