"""
Pruebas unitarias para el motor de hashing forense MultiHasher (SHA-256 primario).
"""

import io

from ipedpy.core.item import Item
from ipedpy.hashing.hasher import MultiHasher


def test_hasher_known_vector() -> None:
    # "abc" en ASCII
    # SHA-256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    # MD5: 900150983cd24fb0d6963f7d28e17f72
    # SHA-1: a9993e364706816aba3e25717850c26c9cd0d89d
    data = b"abc"
    res = MultiHasher.hash_bytes(data)

    assert res.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert res.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert res.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert res.size_bytes == 3


def test_hasher_apply_to_item() -> None:
    stream = io.BytesIO(b"Digital Forensics Evidence Stream")
    item = Item(id=1, name="evidence.raw")

    MultiHasher.apply_to_item(item, stream)

    assert item.hash_sha256 is not None
    assert len(item.hash_sha256) == 64  # Longitud SHA-256 en hex
    assert item.hash_md5 is not None
    assert len(item.hash_md5) == 32  # Longitud MD5 en hex
    assert item.size == 33
