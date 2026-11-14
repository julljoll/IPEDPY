"""
Conectores de fuentes de evidencia forense para IPEDPY.
"""

from pathlib import Path

from ipedpy.core.datasource import DataSource
from ipedpy.datasource.archive import ArchiveDataSource
from ipedpy.datasource.folder import FolderDataSource


def create_datasource(source_path: Path, ab_password: str | None = None) -> DataSource:
    """Selecciona e instancia automáticamente el conector DataSource óptimo para la ruta dada."""
    resolved = source_path.resolve()
    if resolved.is_file() and resolved.suffix.lower() in (".ab", ".tar", ".tgz", ".zip", ".ufdr"):
        return ArchiveDataSource(resolved, ab_password=ab_password)
    return FolderDataSource(resolved)


__all__ = [
    "ArchiveDataSource",
    "DataSource",
    "FolderDataSource",
    "create_datasource",
]
