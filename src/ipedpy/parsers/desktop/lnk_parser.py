"""
Parser forense de archivos Shell Link (.lnk) — especificación MS-SHLLINK.
Migración del LNKParser de IPED (Java) a Python puro con struct.

Extrae: GUID, flags, timestamps MAC (created/accessed/modified), file size,
file attributes, drive type/volume, network/share path, local base path,
arguments, working directory, icon location y MachineID (extra data).
"""

from __future__ import annotations

import logging
import struct
from datetime import UTC, datetime
from typing import BinaryIO

from ipedpy.core.item import Item
from ipedpy.parsers.base import BaseParser

logger = logging.getLogger(__name__)

LNK_GUID = b"\x4c\x00\x00\x00"
EPOCH_DIFF_100NS = 116444736000000000  # 1601-01-01 -> 1970-01-01 en intervalos 100ns


def _filetime_to_datetime(ft: int) -> datetime | None:
    """Convierte un FILETIME (100ns desde 1601-01-01 UTC) a datetime UTC."""
    if ft == 0:
        return None
    try:
        return datetime.fromtimestamp((ft - EPOCH_DIFF_100NS) / 10_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _read_unicode_z(data: bytes, offset: int, char_count: int) -> str:
    raw = data[offset : offset + char_count * 2]
    return raw.decode("utf-16-le", errors="replace")


class LNKParser(BaseParser):
    """Interpreta accesos directos de Windows (.lnk) como ítems de evidencia."""

    @property
    def name(self) -> str:
        return "LNKParser"

    def can_parse(self, item: Item, stream: BinaryIO | None = None) -> bool:
        if item.ext != "lnk":
            return False
        if stream is not None:
            stream.seek(0)
            magic = stream.read(4)
            stream.seek(0)
            return magic == LNK_GUID
        return True

    def parse(self, item: Item, stream: BinaryIO) -> list[Item]:
        stream.seek(0)
        data = stream.read()
        if len(data) < 76 or data[:4] != LNK_GUID:
            return []

        try:
            props = self._parse_link(data)
        except Exception as exc:  # noqa: BLE001 - tolerancia a datos corruptos/truncados
            logger.debug("LNK corrupto %s: %s", item.name, exc)
            return []

        child = Item(
            id=item.id * 1000 + 1,
            parent_ids=[item.id],
            name=f"{item.name} [Atalho]",
            path=f"{item.path}/link_target",
            subitem=True,
            media_type="application/x-mslnk",
            created=props.get("created"),
            accessed=props.get("accessed"),
            modified=props.get("modified"),
            extra_attributes={k: v for k, v in props.items() if v is not None},
        )
        child.add_category("Sistema/Atalhos (LNK)")
        target = props.get("local_base_path") or props.get("common_network_rel_path")
        if target:
            child.content = f"Target: {target}"
        return [child]

    @staticmethod
    def _parse_link(data: bytes) -> dict:
        (
            header_size,
            link_flags,
        ) = struct.unpack_from("<II", data, 0)
        if header_size < 76:
            raise ValueError("HeaderSize inválido")

        created_ts, accessed_ts, modified_ts, file_size = struct.unpack_from(
            "<QQQI", data, 8
        )
        file_attrs, _icon_off = struct.unpack_from("<II", data, 24)
        show_cmd, hotkey = struct.unpack_from("<HH", data, 32)
        drive_type = struct.unpack_from("<I", data, 52)[0]

        props: dict = {
            "shell_item_id_size": struct.unpack_from("<H", data, 4)[0],
            "flags": link_flags,
            "created": _filetime_to_datetime(created_ts),
            "accessed": _filetime_to_datetime(accessed_ts),
            "modified": _filetime_to_datetime(modified_ts),
            "target_file_size": file_size,
            "file_attributes": file_attrs,
            "show_command": show_cmd,
            "hotkey": hotkey,
            "drive_type": drive_type,
            "has_relative_path": bool(link_flags & 0x00000002),
            "has_working_dir": bool(link_flags & 0x00000004),
            "has_arguments": bool(link_flags & 0x00000008),
            "has_icon_location": bool(link_flags & 0x00000010),
            "is_unicode": bool(link_flags & 0x00000040),
            "target_is_local_volume": bool(link_flags & 0x00000100),
            "target_is_common_network_path": bool(link_flags & 0x00000200),
        }

        unicode_mode = bool(link_flags & 0x00000040)
        offset = 76 + props["shell_item_id_size"]

        # LinkInfo (opcional)
        if link_flags & 0x00000001:
            li_size = struct.unpack_from("<I", data, offset)[0]
            if li_size >= 28:
                vol_type, vol_offset = struct.unpack_from("<II", data, offset + 8)
                net_type, net_offset = struct.unpack_from("<II", data, offset + 16)
                props["volume_type"] = vol_type
                if vol_offset and li_size > vol_offset:
                    end = offset + li_size
                    if unicode_mode:
                        cs = data[offset + vol_offset : end].split(b"\x00\x00")[0]
                        props["volume_label"] = cs.decode("utf-16-le", errors="replace")
                    else:
                        props["volume_label"] = (
                            data[offset + vol_offset : end]
                            .split(b"\x00")[0]
                            .decode("latin-1", errors="replace")
                        )
                if net_type in (1, 2) and net_offset:
                    props["net_resource"] = net_type
            offset += max(li_size, 4)

        def read_string(n_bytes: int) -> str:
            nonlocal offset
            if offset + 2 > len(data):
                return ""
            length = struct.unpack_from("<H", data, offset)[0]
            offset += 2
            end = min(offset + length * n_bytes, len(data))
            raw = data[offset:end]
            offset = end
            enc = "utf-16-le" if n_bytes == 2 else "latin-1"
            return raw.decode(enc, errors="replace")

        if link_flags & 0x00000002:
            props["relative_path"] = read_string(2 if unicode_mode else 1)
        if link_flags & 0x00000004:
            props["working_directory"] = read_string(2 if unicode_mode else 1)
        if link_flags & 0x00000008:
            props["command_line_arguments"] = read_string(2 if unicode_mode else 1)
        if link_flags & 0x00000010:
            props["icon_location"] = read_string(2 if unicode_mode else 1)

        # Extra Data blocks
        while offset + 4 <= len(data):
            block_size, block_sig = struct.unpack_from("<II", data, offset)
            if block_size < 4:
                break
            if offset + block_size > len(data):
                block_size = len(data) - offset
            if block_sig == 0xA0000001:  # EnvironmentPropertiesData
                props["target_env"] = _read_unicode_z(data, offset + 8, 0) or None
            elif block_sig == 0xA0000003:  # SpecialFolderData
                props["special_folder_id"] = struct.unpack_from("<I", data, offset + 4)[0]
            elif block_sig == 0xA0000004:  # MachineIDData
                props["machine_id"] = (
                    data[offset + 8 : offset + block_size]
                    .split(b"\x00")[0]
                    .decode("ascii", errors="replace")
                )
            elif block_sig == 0xA0000002:  # ConsoleData
                props["console_host"] = _read_unicode_z(data, offset + 16, 60).rstrip(
                    "\x00"
                )
            offset += block_size

        return props
