"""
Framework modular de plugins para artefactos móviles.
Inspirado en la arquitectura __artifacts_v2__ de ALEAPP y iLEAPP.
Permite registrar fácilmente extractores de artefactos mediante decoradores declarativos.
"""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ipedpy.core.item import Item


@dataclass
class ArtifactPluginDefinition:
    name: str
    category: str
    target_files: list[str]  # Nombres exactos o patrones de archivo soportados
    processor: Callable[[Path], list[Item]]
    description: str | None = None


class MobilePluginRegistry:
    """Registro central de plugins de artefactos móviles."""

    _plugins: dict[str, ArtifactPluginDefinition] = {}

    @classmethod
    def register(
        cls,
        name: str,
        category: str,
        target_files: list[str],
        description: str | None = None,
    ) -> Callable[[Callable[[Path], list[Item]]], Callable[[Path], list[Item]]]:
        """Decorador para registrar una función como procesador de artefacto móvil."""

        def decorator(func: Callable[[Path], list[Item]]) -> Callable[[Path], list[Item]]:
            plugin_def = ArtifactPluginDefinition(
                name=name,
                category=category,
                target_files=[f.lower() for f in target_files],
                processor=func,
                description=description,
            )
            cls._plugins[name] = plugin_def
            return func

        return decorator

    @classmethod
    def get_plugin(cls, name: str) -> ArtifactPluginDefinition | None:
        return cls._plugins.get(name)

    @classmethod
    def find_matching_plugins(cls, filename: str) -> list[ArtifactPluginDefinition]:
        """Encuentra todos los plugins registrados que coinciden con un nombre de archivo dado."""
        lower_name = filename.lower()
        matches: list[ArtifactPluginDefinition] = []
        for plugin in cls._plugins.values():
            for target in plugin.target_files:
                if target.startswith("*") and lower_name.endswith(target[1:]):
                    matches.append(plugin)
                    break
                elif lower_name == target or target in lower_name:
                    matches.append(plugin)
                    break
        return matches

    @classmethod
    def all_plugins(cls) -> dict[str, ArtifactPluginDefinition]:
        return dict(cls._plugins)


# Alias amigable para el decorador
mobile_artifact = MobilePluginRegistry.register
