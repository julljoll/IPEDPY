"""
Pruebas unitarias para los modelos nucleares Item, CaseData y constantes de propiedades.
"""

from datetime import UTC, datetime

from pathlib import Path

from ipedpy.core.case import CaseData, CaseInfo
from ipedpy.core.item import Item
from ipedpy.core.properties import ExtraProperties


def test_item_creation_and_properties() -> None:
    now = datetime.now(UTC)
    item = Item(
        id=101,
        name="test_evidence.bin",
        path="/evidences/test_evidence.bin",
        size=1024,
        created=now,
        hash_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )

    assert item.id == 101
    assert item.name == "test_evidence.bin"
    assert item.size == 1024
    assert item.hash_sha256 is not None
    assert item.file_offset == -1
    assert not item.deleted

    item.add_category("Documentos")
    item.add_label("Relevante")
    item.add_parent_id(1)

    assert "Documentos" in item.categories
    assert "Relevante" in item.labels
    assert item.parent_ids == [1]

    item.set_extra_attribute(ExtraProperties.COMMUNICATION_FROM, "+551199999999")
    assert item.get_extra_attribute(ExtraProperties.COMMUNICATION_FROM) == "+551199999999"


def test_case_data_container(tmp_path: Path) -> None:
    case_info = CaseInfo(
        case_number="CASE-2026-001",
        investigator="Agente Forense",
        output_dir=tmp_path / "output",
    )
    case_data = CaseData(case_info=case_info)

    assert case_data.info is not None
    assert case_data.info.case_number == "CASE-2026-001"

    case_data.set_case_object("custom_config", {"timeout": 30})
    assert case_data.get_case_object("custom_config") == {"timeout": 30}

    case_data.record_category_hit("Comunicação/Chat")
    case_data.record_category_hit("Comunicação/Chat")
    assert case_data.categories["Comunicação/Chat"] == 2
