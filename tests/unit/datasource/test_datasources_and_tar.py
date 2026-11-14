"""Tests for FolderDataSource, ArchiveDataSource, ForensicTarBuilder, and CWE-22 sanitization."""

from __future__ import annotations

from pathlib import Path

import pytest

from ipedpy.android.tar_container import ForensicTarBuilder
from ipedpy.core.exceptions import CorruptedEvidenceException, ZipBombException
from ipedpy.datasource.archive import ArchiveDataSource
from ipedpy.datasource.folder import FolderDataSource
from ipedpy.io.stream import BoundedStreamWrapper, sanitize_forensic_path


def test_sanitize_forensic_path_blocks_cwe22() -> None:
    assert sanitize_forensic_path("/data/data/com.whatsapp/databases/msgstore.db") == (
        "data/data/com.whatsapp/databases/msgstore.db"
    )
    with pytest.raises(CorruptedEvidenceException):
        sanitize_forensic_path("../../etc/shadow")


def test_bounded_stream_wrapper_blocks_zip_bomb(tmp_path: Path) -> None:
    raw_file = tmp_path / "oversized.bin"
    raw_file.write_bytes(b"A" * 2048)
    with open(raw_file, "rb") as fp:
        wrapper = BoundedStreamWrapper(fp, max_bytes=1024)
        with pytest.raises(ZipBombException):
            wrapper.read(2048)


def test_folder_datasource_and_forensic_tar_builder(tmp_path: Path) -> None:
    evidence_dir = tmp_path / "evidence_root"
    (evidence_dir / "DCIM").mkdir(parents=True)
    photo_file = evidence_dir / "DCIM" / "photo1.jpg"
    photo_file.write_bytes(b"\xff\xd8\xff\xe0MOCK_JPEG\xff\xd9")

    ds = FolderDataSource(evidence_dir)
    ds.open()
    items = list(ds.iterate_items())
    assert len(items) == 1
    assert items[0].name == "photo1.jpg"
    assert items[0].ext == "jpg"
    with ds.open_stream(items[0]) as s:
        assert s.read().startswith(b"\xff\xd8\xff")
    ds.close()

    # Empaquetar en contenedor POSIX PAX TAR Forense y re-ingerir con ArchiveDataSource
    tar_out = tmp_path / "acquisition.tar"
    builder = ForensicTarBuilder(tar_out, case_id="CASE-TAR-01")
    digest = builder.add_bytes("DCIM/photo1.jpg", photo_file.read_bytes())
    summary = builder.finalize()

    assert summary.files_count == 1
    assert summary.sidecar_sha256_path.is_file()
    assert summary.container_sha256 in summary.sidecar_sha256_path.read_text(encoding="utf-8")
    assert len(digest) == 64

    arch_ds = ArchiveDataSource(tar_out)
    arch_ds.open()
    tar_items = list(arch_ds.iterate_items())
    names = {it.name for it in tar_items}
    assert "photo1.jpg" in names
    assert "SHA256SUMS" in names
    assert "manifest.json" in names
    arch_ds.close()
