"""
Pruebas unitarias de la suite de parsers forenses de escritorio (migración
de iped-parsers Java -> Python): LNK, USN Journal, MFT, Prefetch y Raw NTFS.

Se construyen artefactos binarios sintéticos válidos según las especificaciones
MS-SHLLINK, MS-JRNL y NTFS para validar la extracción de propiedades forenses.
"""

from __future__ import annotations

import struct
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ipedpy.core.item import Item
from ipedpy.datasource.raw_ntfs import decode_data_runs
from ipedpy.parsers.desktop.lnk_parser import LNKParser
from ipedpy.parsers.desktop.mft_parser import MftParser
from ipedpy.parsers.desktop.prefetch_parser import PrefetchParser
from ipedpy.parsers.desktop.usnjrnl_parser import UsnJrnlParser

EPOCH_DIFF_100NS = 116444736000000000


def dt_to_filetime(dt: datetime) -> int:
    return int(dt.timestamp() * 10_000_000) + EPOCH_DIFF_100NS


def make_item(item_id: int, name: str, ext: str) -> Item:
    return Item(id=item_id, name=name, path=f"/{name}", ext=ext)


# ---------------------------------------------------------------------------
# LNK
# ---------------------------------------------------------------------------
def build_lnk_bytes() -> bytes:
    created = dt_to_filetime(datetime(2026, 1, 15, 10, 30, tzinfo=UTC))
    modified = dt_to_filetime(datetime(2026, 1, 16, 11, 0, tzinfo=UTC))
    accessed = dt_to_filetime(datetime(2026, 1, 17, 12, 0, tzinfo=UTC))
    flags = 0x00000004 | 0x00000008 | 0x00000040  # working dir + args + unicode

    header = struct.pack(
        "<4sHHQQQIIHHI",
        b"\x4c\x00\x00\x00",
        flags,
        0,  # not used here (ShellItemID size handled below separately)
        created,
        modified,
        accessed,
        1234,  # target file size
        0x20,  # attributes archive
        1,  # icon offset
        1,  # show command normal
        0,  # hotkey
    )
    # Rebuild strictly following the spec layout (76 bytes):
    hdr = bytearray(b"\x4c\x00\x00\x00")
    hdr += struct.pack("<I", flags)  # LinkFlags
    hdr += b"\x00" * 16  # FileAttributes block start? no — spec order:
    # HeaderSize(4) Flags(4) Attrs(20: 3x FILETIME + SIZE + ATTRIB + SHOWCMD + HOTKEY + 2 reserved)
    # Correct layout:
    hdr = bytearray()
    hdr += b"\x4c\x00\x00\x00"                      # HeaderSize GUID
    hdr += struct.pack("<I", flags)                  # LinkFlags
    hdr += struct.pack("<I", 0x20)                   # FileAttributes
    hdr += struct.pack("<Q", created)                # CreationTime
    hdr += struct.pack("<Q", accessed)               # AccessTime
    hdr += struct.pack("<Q", modified)               # WriteTime
    hdr += struct.pack("<I", 1234)                   # FileSize
    hdr += struct.pack("<I", 1)                      # IconOffset
    hdr += struct.pack("<H", 1)                      # ShowCommand
    hdr += struct.pack("<H", 0)                      # HotKey
    while len(hdr) < 76:
        hdr += b"\x00"

    def ustr(s: str) -> bytes:
        return struct.pack("<H", len(s)) + s.encode("utf-16-le")

    body = ustr("C:\\Windows\\System32")  # working directory
    body += ustr("--forensic-mode")       # arguments
    machine = b"\x04\xa0\x00\x00" + struct.pack("<I", 26) + b"DESKTOP-TEST\x00"
    body += machine
    return bytes(hdr) + body


class TestLNKParser:
    def test_can_parse_magic(self):
        parser = LNKParser()
        item = make_item(1, "shortcut.lnk", "lnk")
        data = build_lnk_bytes()
        import io

        assert parser.can_parse(item, io.BytesIO(data))
        assert not parser.can_parse(make_item(2, "photo.jpg", "jpg"), io.BytesIO(data))

    def test_extracts_forensic_properties(self):
        import io

        parser = LNKParser()
        item = make_item(1, "cmd.exe.lnk", "lnk")
        children = parser.parse(item, io.BytesIO(build_lnk_bytes()))
        assert len(children) == 1
        child = children[0]
        assert child.subitem
        assert "Sistema/Atalhos (LNK)" in child.categories
        props = child.extra_attributes
        assert props["target_file_size"] == 1234
        assert props["working_directory"] == "C:\\Windows\\System32"
        assert props["command_line_arguments"] == "--forensic-mode"
        assert props["machine_id"] == "DESKTOP-TEST"
        assert props["created"].year == 2026
        assert props["modified"].month == 1 and props["modified"].day == 16

    def test_rejects_garbage(self):
        import io

        parser = LNKParser()
        item = make_item(1, "bad.lnk", "lnk")
        assert parser.parse(item, io.BytesIO(b"X" * 100)) == []


# ---------------------------------------------------------------------------
# USN Journal
# ---------------------------------------------------------------------------
def build_usn_record(name: str, reason: int, ts: datetime) -> bytes:
    encoded = name.encode("utf-16-le")
    name_off = 60
    size = name_off + len(encoded)
    size += (-size) % 8
    rec = struct.pack(
        "<IIQQQIIHHII",
        size,           # RecordSize
        2,              # MajorVersion
        0x0000_0000_000A_0001,  # FRN
        0x0000_0000_0005_0001,  # ParentFRN
        dt_to_filetime(ts),
        reason,
        0,              # SourceInfo
        0x20,           # FileAttributes
        0,              # SecurityFlags
        len(encoded),   # FileNameLength
        name_off,       # FileNameOffset
    )
    rec += encoded
    rec += b"\x00" * (size - len(rec))
    return rec


class TestUsnJrnlParser:
    def test_parses_records(self):
        import io

        parser = UsnJrnlParser()
        blob = build_usn_record("evidencia.docx", 0x00000004, datetime(2026, 3, 1, 9, 0, tzinfo=UTC))
        blob += build_usn_record("prueba.txt", 0x00000008, datetime(2026, 3, 2, 9, 0, tzinfo=UTC))
        item = make_item(1, "$UsnJrnl:$J", "")
        assert parser.can_parse(item)
        children = parser.parse(item, io.BytesIO(blob))
        assert len(children) == 2
        assert "evidencia.docx" in children[0].content
        assert "FileCreate" in children[0].extra_attributes["Reason"]
        assert "FileDelete" in children[1].extra_attributes["Reason"]
        assert children[0].modified.day == 1

    def test_empty_on_garbage(self):
        import io

        parser = UsnJrnlParser()
        item = make_item(1, "usn.dump", "usn")
        assert parser.parse(item, io.BytesIO(b"\xff" * 512)) == []


# ---------------------------------------------------------------------------
# $MFT dump
# ---------------------------------------------------------------------------
def resident_attr(atype: int, body: bytes) -> bytes:
    length = 24 + len(body)
    head = struct.pack("<IIHBH", atype, length, 0, 0, 24)
    head += struct.pack("<I", len(body))  # ResidentLength
    head += b"\x00\x00"                    # offset of stream (unused) + padding
    attr = head[:20] + struct.pack("<H", 24) + struct.pack("<I", len(body)) + b"\x00\x00" + body
    return attr


def build_mft_record(idx: int, filename: str, ts: datetime, deleted: bool = False) -> bytes:
    rec = bytearray(b"\x00" * 1024)
    flags = 0x01 if not deleted else 0x00
    attrs_off = 56
    struct.pack_into("<4sHHHI", rec, 0, b"FILE", 48, 1, 1, 1)
    struct.pack_into("<HHBBI4sHHI", rec, 12, attrs_off, flags, 0, 600, 1024, b"\x00" * 16, 0, 3, 0)

    si_body = struct.pack("<QQQQ", *[dt_to_filetime(ts)] * 4) + struct.pack("<II", 0x20, 0)
    si = resident_attr(0x10, si_body)

    fn_enc = filename.encode("utf-16-le")
    fn_body = struct.pack("<Q", 5) + struct.pack("<QQQQ", *[dt_to_filetime(ts)] * 4)
    fn_body += struct.pack("<QQ", 0, 0) + struct.pack("<I", 0x20) + b"\x00" * 4
    fn_body += bytes([len(fn_enc)]) + b"\x00" + struct.pack("<H", 0x42) + fn_enc
    fn = resident_attr(0x30, fn_body)

    rec[attrs_off : attrs_off + len(si)] = si
    rec[attrs_off + len(si) : attrs_off + len(si) + len(fn)] = fn
    end = attrs_off + len(si) + len(fn)
    struct.pack_into("<I", rec, end, 0xFFFFFFFF)
    return bytes(rec)


class TestMftParser:
    def test_parses_dump(self):
        import io

        ts = datetime(2026, 5, 20, 15, 45, tzinfo=UTC)
        blob = build_mft_record(0, "$MFT", ts)
        blob += build_mft_record(1, "informe_pericial.pdf", ts, deleted=True)
        parser = MftParser()
        item = make_item(1, "$MFT", "")
        assert parser.can_parse(item, io.BytesIO(blob))
        children = parser.parse(item, io.BytesIO(blob))
        names = [c.name for c in children]
        assert any("informe_pericial.pdf" in n for n in names)
        deleted_items = [c for c in children if c.deleted]
        assert len(deleted_items) == 1
        assert deleted_items[0].modified.year == 2026

    def test_rejects_non_mft(self):
        import io

        parser = MftParser()
        item = make_item(1, "$MFT", "")
        assert not parser.can_parse(item, io.BytesIO(b"junk" * 10))


# ---------------------------------------------------------------------------
# Prefetch
# ---------------------------------------------------------------------------
def build_prefetch_win10() -> bytes:
    ts = dt_to_filetime(datetime(2026, 6, 1, 8, 0, tzinfo=UTC))
    hdr = b"#LTC" + struct.pack("<I", 30) + b"\x00" * 8
    hdr += b"calc.exe".ljust(16, b"\x00")
    hdr += struct.pack("<I", 7)          # run count
    hdr += struct.pack("<I", 0)
    hdr += struct.pack("<Q", ts)         # last run
    hdr += struct.pack("<Q", 0)
    hdr += struct.pack("<I", 0xDEADBEEF)  # path hash
    hdr += struct.pack("<I", 0)
    hdr += struct.pack("<I", 1)          # volumes
    hdr += struct.pack("<I", 2)          # files
    import zlib

    payload = b"C:\\Windows\\System32\\calc.exe\x00".encode("utf-16-le")
    payload = struct.pack("<H", len(payload)) + payload
    comp = zlib.compress(payload)
    chunk = b"MUIU" + struct.pack("<II", len(payload), len(comp)) + b"\x00" * 4 + comp
    return hdr + chunk


class TestPrefetchParser:
    def test_parses_win10_pf(self):
        import io

        parser = PrefetchParser()
        item = make_item(1, "CALC.EXE-1A2B3C4D.pf", "pf")
        assert parser.can_parse(item, io.BytesIO(build_prefetch_win10()))
        children = parser.parse(item, io.BytesIO(build_prefetch_win10()))
        assert len(children) == 1
        props = children[0].extra_attributes
        assert props["Executable"] == "calc.exe"
        assert props["RunCount"] == 7
        assert props["LastRun"].year == 2026
        assert "calc.exe" in children[0].content


# ---------------------------------------------------------------------------
# Data runs (Raw NTFS)
# ---------------------------------------------------------------------------
class TestDataRuns:
    def test_simple_run(self):
        assert decode_data_runs(b"\x11\x04\x21\x00") == [(33, 4)]

    def test_two_runs_relative_offsets(self):
        # run1: len=1 lcn=10 ; run2: len=1 delta=5 -> lcn=15
        runs = decode_data_runs(b"\x11\x01\x0A\x11\x01\x05\x00")
        assert runs == [(10, 1), (15, 1)]

    def test_sparse_run(self):
        assert decode_data_runs(b"\x01\x03\x00") == [(-1, 3)]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
