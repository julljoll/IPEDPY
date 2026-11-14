"""Tests for SignatureCarver (JPEG/PNG/PDF recovery) and KnownHashDatabase (NSRL/VIC)."""

from __future__ import annotations

import hashlib

from ipedpy.carvers.raw_carver import SignatureCarver
from ipedpy.core.item import Item
from ipedpy.hashing.hash_db import HashClassification, KnownHashDatabase


def test_signature_carver_recovers_jpeg_and_pdf() -> None:
    jpeg_payload = b"\xff\xd8\xff\xe0\x00\x10JFIF_SECRET_PHOTO_DATA\xff\xd9"
    pdf_payload = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF"
    unallocated_blob = b"\x00" * 128 + jpeg_payload + b"\xff" * 64 + pdf_payload + b"\x00" * 128

    parent = Item(
        id=10,
        name="unallocated_chunk.bin",
        path="/unallocated_chunk.bin",
        size=len(unallocated_blob),
    )
    carver = SignatureCarver()
    recovered = carver.carve_bytes(parent, unallocated_blob)

    assert len(recovered) == 2
    jpg_item, jpg_bytes = recovered[0]
    pdf_item, pdf_bytes = recovered[1]

    assert jpg_item.carved is True
    assert jpg_item.deleted is True
    assert jpg_item.ext == "jpg"
    assert jpg_item.file_offset == 128
    assert jpg_bytes == jpeg_payload
    assert jpg_item.hash_sha256 == hashlib.sha256(jpeg_payload).hexdigest()

    assert pdf_item.ext == "pdf"
    assert pdf_bytes == pdf_payload
    assert pdf_item.hash_sha256 == hashlib.sha256(pdf_payload).hexdigest()


def test_known_hash_database_nsrl_and_alert_lookup() -> None:
    db = KnownHashDatabase(":memory:")
    benign_sha256 = hashlib.sha256(b"system_calculator_apk").hexdigest()
    malware_sha256 = hashlib.sha256(b"pegasus_stage2_payload").hexdigest()

    db.add_hash(
        benign_sha256, HashClassification.KNOWN_BENIGN_NSRL, "NIST-NSRL-2026", "Android Calculator"
    )
    db.add_hash(
        malware_sha256, HashClassification.KNOWN_MALWARE, "Amnesty-MVT-Hashes", "Spyware Implant"
    )

    benign_item = Item(
        id=1, name="Calculator.apk", path="/system/app/Calculator.apk", hash_sha256=benign_sha256
    )
    hit1 = db.check_and_annotate_item(benign_item)
    assert hit1 is not None
    assert "NSRL_KNOWN" in benign_item.labels

    bad_item = Item(
        id=2, name="updater.bin", path="/data/local/tmp/updater.bin", hash_sha256=malware_sha256
    )
    hit2 = db.check_and_annotate_item(bad_item)
    assert hit2 is not None
    assert "HASH_ALERT_HIT" in bad_item.labels
    assert "Alertas/HashConhecido" in bad_item.categories
    db.close()
