"""
Modelos de caso de investigación forense y metadatos de sesión en IPEDPY.
"""

from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class CaseInfo(BaseModel):
    """Información general de identificación del caso forense."""

    case_number: str
    investigator: str | None = None
    agency: str | None = None
    description: str | None = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    output_dir: Path


class CaseData:
    """
    Contenedor de estado compartido durante el ciclo de vida del caso.
    Permite compartir cachés, listas de hashes y objetos entre tareas del pipeline.
    """

    def __init__(self, case_info: CaseInfo | None = None) -> None:
        self.info: CaseInfo | None = case_info
        self._objects: dict[str, Any] = {}
        self.categories: dict[str, int] = {}
        self.total_processed_items: int = 0
        self.total_bytes_processed: int = 0

    def set_case_object(self, key: str, value: Any) -> None:
        """Almacena un objeto compartido en el caso."""
        self._objects[key] = value

    def get_case_object(self, key: str, default: Any = None) -> Any:
        """Recupera un objeto compartido."""
        return self._objects.get(key, default)

    def record_category_hit(self, category: str) -> None:
        """Registra la frecuencia de ítems por categoría."""
        self.categories[category] = self.categories.get(category, 0) + 1
