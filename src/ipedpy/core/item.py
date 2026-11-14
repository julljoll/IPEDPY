"""
Modelo central IItem para la representación inmutable de evidencias forenses.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class Item(BaseModel):
    """
    Representa un elemento individual de evidencia digital (archivo, mensaje,
    registro de sistema o archivo recuperado/carved).
    """

    id: int
    parent_ids: list[int] = Field(default_factory=list)
    evidence_uuid: str | None = None

    # Atributos de sistema de archivos
    name: str
    path: str = ""
    ext: str | None = None
    size: int = 0
    created: datetime | None = None
    accessed: datetime | None = None
    modified: datetime | None = None
    changed: datetime | None = None

    # Propiedades lógicas
    is_dir: bool = False
    is_root: bool = False
    has_children: bool = False
    deleted: bool = False
    carved: bool = False
    subitem: bool = False
    file_offset: int = -1

    # Clasificación y tipado
    media_type: str | None = None
    categories: set[str] = Field(default_factory=set)
    labels: list[str] = Field(default_factory=list)

    # Hashes forenses
    hash_md5: str | None = None
    hash_sha1: str | None = None
    hash_sha256: str | None = None
    hash_edonkey: str | None = None
    hash_ssdeep: str | None = None

    # Texto y metadatos extraídos
    content: str | None = None
    extra_attributes: dict[str, Any] = Field(default_factory=dict)
    temp_attributes: dict[str, Any] = Field(default_factory=dict)

    to_ignore: bool = False

    def add_category(self, category: str) -> None:
        """Añade una categoría al ítem."""
        self.categories.add(category)

    def add_label(self, label: str) -> None:
        """Añade un marcador o etiqueta."""
        if label not in self.labels:
            self.labels.append(label)

    def add_parent_id(self, parent_id: int) -> None:
        """Añade un ID de padre en la jerarquía."""
        if parent_id not in self.parent_ids:
            self.parent_ids.append(parent_id)

    def set_extra_attribute(self, key: str, value: Any) -> None:
        """Almacena un atributo extra de procesamiento."""
        self.extra_attributes[key] = value

    def get_extra_attribute(self, key: str, default: Any = None) -> Any:
        """Obtiene un atributo extra de procesamiento."""
        return self.extra_attributes.get(key, default)

    def set_temp_attribute(self, key: str, value: Any) -> None:
        """Almacena un atributo temporal que no se persiste."""
        self.temp_attributes[key] = value

    def get_temp_attribute(self, key: str, default: Any = None) -> Any:
        """Obtiene un atributo temporal."""
        return self.temp_attributes.get(key, default)
