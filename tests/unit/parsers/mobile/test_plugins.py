"""
Pruebas unitarias para el framework de plugins de artefactos móviles (estilo LEAPP).
"""

from pathlib import Path

from ipedpy.core.item import Item
from ipedpy.parsers.mobile.plugin_framework import MobilePluginRegistry, mobile_artifact


def test_mobile_artifact_decorator_and_registry() -> None:
    @mobile_artifact(
        name="MockSignalParser",
        category="Comunicação/Signal",
        target_files=["signal.sqlite", "org.thoughtcrime.securesms.db"],
        description="Parser experimental para Signal",
    )
    def parse_mock_signal(db_path: Path) -> list[Item]:
        return [Item(id=1, name="signal_item")]

    plugin = MobilePluginRegistry.get_plugin("MockSignalParser")
    assert plugin is not None
    assert plugin.name == "MockSignalParser"
    assert plugin.category == "Comunicação/Signal"

    # Buscar coincidencia
    matches = MobilePluginRegistry.find_matching_plugins("signal.sqlite")
    assert any(m.name == "MockSignalParser" for m in matches)
