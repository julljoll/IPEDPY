"""
Parser forense de $MFT (Master File Table) de NTFS — sin dependencias externas.
Migración del MftParser de IPED (que delegaba en SleuthKit/libyal) a Python puro.

Acepta volcados de $MFT crudos (archivo exportado, tamaño múltiplo de 1024).
Decodifica RESIDENT y NON-RESIDENT attributes, extrayendo de $STANDARD_INFO y
$FILE_NAME los timestamps SI ($StandardInformation) y FN ($FileName), el nombre
(UTF-16), bandera de directorio y estado "in use" vs eliminado.
"""

from __future__ import annotations

import logging
import struct
from datetime import UTC, datetime
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.parsers.base import BaseParser

logger = logging.getLogger(__name__)

MFT_RECORD_SIZE = 1024
FILE_SIGNATURE = b"FILE"

SI_CREATED, SI_MODIFIED, SI_CHANGED, SI_ACCESSD = 0, 8, 16, 24


def _filetime_to_datetime(ft: int) -> datetime | None:
    if ft == 0 or ft >= 0x7FFF_FFFF_FFFF_FFFF:
        return None
    try:
        return datetime.fromtimestamp((ft - 116444736000000000) / 10_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


class MftParser(BaseParser):
    """Recorre registros FILE de una tabla $MFT volcada."""

    @property
    def name(self) -> str:
        return "MftParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        low = item.name.lower()
        if "$mft" not in low and not low.endswith(".mft"):
            return False
        if stream is not None:
            stream.seek(0)
            magic = stream.read(4)
            stream.seek(0)
            return magic == FILE_SIGNATURE
        return True

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        stream.seek(0)
        blob = stream.read()
        n_records = len(blob) // MFT_RECORD_SIZE
        results: list[Item] = []
        counter = 1
        max_entries = 500_000

        for idx in range(n_records):
            rec = blob[idx * MFT_RECORD_SIZE : (idx + 1) * MFT_RECORD_SIZE]
            if rec[:4] != FILE_SIGNATURE:
                continue
            parsed = self._parse_record(rec, idx)
            if parsed is None:
                continue
            name, info = parsed
            flags = info["flags"]
            deleted = not (flags & 0x01)
            child = Item(
                id=item.id * 1_000_000 + counter,
                parent_ids=[item.id],
                name=f"MFT#{idx}: {name}",
                path=f"{item.path}/mft_{idx}",
                subitem=True,
                deleted=deleted,
                is_dir=bool(flags & 0x02),
                created=info.get("si_created"),
                modified=info.get("fn_modified") or info.get("si_modified"),
                accessed=info.get("si_accessd"),
                changed=info.get("si_changed"),
                media_type="application/x-ntfs-mft-record",
            )
            child.add_category("Sistema/MFT")
            child.content = (
                f"$MFT record #{idx} ({'DELETED' if deleted else 'IN USE'})\n"
                f"Name: {name}\n"
                f"FN created/modified/accessed/changed: "
                f"{info.get('fn_created')}/{info.get('fn_modified')}/"
                f"{info.get('fn_accessd')}/{info.get('fn_changed')}\n"
                f"SI created/modified/accessed/changed: "
                f"{info.get('si_created')}/{info.get('si_modified')}/"
                f"{info.get('si_accessd')}/{info.get('si_changed')}"
            )
            child.set_extra_attribute("MFTRecordNumber", idx)
            child.set_extra_attribute("ParentFRN", info.get("parent_frn"))
            child.set_extra_attribute("LogicalSize", info.get("logical_size"))
            results.append(child)
            counter += 1
            if counter > max_entries:
                break
        return results

    @staticmethod
    def _parse_record(rec: bytes, idx: int) -> tuple[str, dict] | None:
        try:
            (_sig, _upd_off, _upd_cnt, _seq, _link_count, attrs_off, flags,
             _res1, _used, _alloc, _base_ref, _next_attr, _n_attrs, _obj_id) = (
                struct.unpack_from("<4sHHHIHBB2xI4sHHI", rec, 0)
            )
        except struct.error:
            return None

        info: dict = {"flags": flags}
        name = f"<sin nombre #{idx}>"
        offset = attrs_off
        while offset + 4 <= MFT_RECORD_SIZE:
            attr_type = struct.unpack_from("<I", rec, offset)[0]
            if attr_type == 0xFFFFFFFF or attr_type == 0:
                break
            non_resident = rec[offset + 8]
            attr_len = struct.unpack_from("<I", rec, offset + 4)[0]
            if attr_len < 16 or offset + attr_len > MFT_RECORD_SIZE:
                break

            if attr_type == 0x10 and not non_resident:  # $STANDARD_INFORMATION
                body_off = struct.unpack_from("<H", rec, offset + 20)[0]
                si = rec[offset + body_off : offset + body_off + 48]
                if len(si) >= 32:
                    c, m, a, ch = struct.unpack_from("<QQQQ", si, 0)
                    info["si_created"] = _filetime_to_datetime(c)
                    info["si_modified"] = _filetime_to_datetime(m)
                    info["si_accessd"] = _filetime_to_datetime(a)
                    info["si_changed"] = _filetime_to_datetime(ch)
            elif attr_type == 0x30 and not non_resident:  # $FILE_NAME
                body_off = struct.unpack_from("<H", rec, offset + 20)[0]
                fn = rec[offset + body_off : offset + attr_len]
                if len(fn) >= 0x42 + 2:
                    parent = struct.unpack_from("<Q", fn, 0)[0]
                    c, m, a, ch = struct.unpack_from("<QQQQ", fn, 8)
                    name_len = fn[0x40]
                    name_off = struct.unpack_from("<H", fn, 0x42)[0]
                    raw = fn[name_off : name_off + name_len * 2]
                    candidate = raw.decode("utf-16-le", errors="replace")
                    if candidate and not candidate.startswith(("G", ".")):
                        name = candidate
                    elif candidate and name.startswith("<"):
                        name = candidate
                    info["parent_frn"] = parent & 0xFFFFFFFFFFFF
                    info["fn_created"] = _filetime_to_datetime(c)
                    info["fn_modified"] = _filetime_to_datetime(m)
                    info["fn_accessd"] = _filetime_to_datetime(a)
                    info["fn_changed"] = _filetime_to_datetime(ch)
            elif attr_type == 0x80:  # $DATA
                if non_resident:
                    run_off = struct.unpack_from("<H", rec, offset + 32)[0]
                    logical = struct.unpack_from("<Q", rec, offset + 48)[0]
                    info["logical_size"] = logical
                    _ = run_off
                else:
                    body_off = struct.unpack_from("<H", rec, offset + 20)[0]
                    info["logical_size"] = struct.unpack_from(
                        "<I", rec, offset + body_off
                    )[0]
            offset += attr_len
        return name, info
