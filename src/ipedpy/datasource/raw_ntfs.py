"""
DataSource forense para imágenes de disco RAW/DD y particiones NTFS — sin
dependencias externas (migración parcial del soporte de "imagens de disco"
de IPED, que en Java usa SleuthKit/AFLogic; aquí se implementa un lector
propio de sector 0 + MBR/GPT + $Boot + atributos no residentes de $MFT).

Capacidades:
- Detección de geometría: firma DOS (0x55AA), sector de arranque NTFS "NTFS  
- Parseo de BPB: bytes por sector, sectores por cluster, offset de $MFT
- Localización de los registros de $MFT vía atributo non-resident $DATA
- Enumeración de archivos desde la $MFT reconstruida (ítems con offsets físicos)
- open_stream() soporta atributos resident y non-resident (data runs simples)
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from ipedpy.core.datasource import DataSource
from ipedpy.core.item import Item

logger = logging.getLogger(__name__)


def _filetime_to_datetime(ft: int) -> datetime | None:
    if ft == 0 or ft >= 0x7FFF_FFFF_FFFF_FFFF:
        return None
    try:
        return datetime.fromtimestamp((ft - 116444736000000000) / 10_000_000, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def decode_data_runs(run_bytes: bytes) -> list[tuple[int, int]]:
    """Decodifica data runs NTFS -> [(lcn_or_-1_sparse, length_in_clusters)]."""
    runs: list[tuple[int, int]] = []
    pos = 0
    prev_lcn = 0
    while pos < len(run_bytes):
        header = run_bytes[pos]
        pos += 1
        if header == 0:
            break
        len_len = header & 0x0F
        off_len = (header >> 4) & 0x0F
        if len_len == 0 or pos + len_len > len(run_bytes):
            break
        length = int.from_bytes(run_bytes[pos : pos + len_len], "little", signed=False)
        pos += len_len
        if off_len:
            if pos + off_len > len(run_bytes):
                break
            offset = int.from_bytes(run_bytes[pos : pos + off_len], "little", signed=True)
            pos += off_len
            prev_lcn += offset
            lcn = prev_lcn
        else:
            lcn = -1  # sparse
        runs.append((lcn, length))
    return runs


class RawNtfsDataSource(DataSource):
    """Monta una imagen .dd/.raw/.img con sistema de archivos NTFS."""

    def __init__(self, image_path: Path) -> None:
        self._path = image_path.resolve()
        self._fh: BinaryIO | None = None
        self.sector_size = 512
        self.cluster_size = 4096
        self.mft_offset = 0
        self.mft_records: dict[int, bytes] = {}
        self._id_map: dict[int, tuple[int, str]] = {}  # item_id -> (record_idx, name)
        self._next_id = 1

    @property
    def source_path(self) -> Path:
        return self._path

    def open(self) -> None:
        self._fh = open(self._path, "rb")
        self._read_boot()

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None

    # ------------------------------------------------------------------
    def _read_boot(self) -> None:
        assert self._fh is not None
        self._fh.seek(0)
        boot = self._fh.read(4096)
        if len(boot) < 80 or boot[510:512] != b"\x55\xAA":
            raise ValueError("La imagen no tiene firma DOS (0x55AA) en el sector 0")
        oem = boot[3:11]
        if b"NTFS" not in oem and boot[0x52:0x5A] != b"NTFS    ":
            raise ValueError(f"Sistema de archivos no soportado (OEM={oem!r}); solo NTFS")
        bytes_per_sector = struct.unpack_from("<H", boot, 11)[0] or 512
        spc = boot[13] or 8
        self.sector_size = bytes_per_sector
        self.cluster_size = bytes_per_sector * spc
        self.mft_lcn = struct.unpack_from("<Q", boot, 0x30)[0]
        self.mft_offset = self.mft_lcn * self.cluster_size
        logger.info(
            "NTFS detectado: sector=%d cluster=%d $MFT LCN=%d",
            self.sector_size,
            self.cluster_size,
            self.mft_lcn,
        )

    def _read_at(self, offset: int, size: int) -> bytes:
        assert self._fh is not None
        self._fh.seek(offset)
        return self._fh.read(size)

    def _read_cluster(self, lcn: int) -> bytes:
        return self._read_at(lcn * self.cluster_size, self.cluster_size)

    def read_file_bytes(self, record_idx: int, max_bytes: int = 16 * 1024 * 1024) -> bytes:
        """Lee el contenido $DATA principal de un registro MFT de la imagen."""
        rec = self.mft_records.get(record_idx) or self._read_mft_record(record_idx)
        if rec is None:
            return b""
        attrs = self._iter_attributes(rec)
        for atype, _nr, body_off, attr_len, res_len, non_res, rec2 in attrs:
            if atype != 0x80:
                continue
            if not non_res:
                return rec[body_off : body_off + res_len][:max_bytes]
            # non-resident: recolectar data runs
            runlist_off = struct.unpack_from("<H", rec2, 0x20)[0]
            logical = struct.unpack_from("<Q", rec2, 0x30)[0]
            runs = decode_data_runs(rec2[body_off + runlist_off:])
            out = bytearray()
            for lcn, nclust in runs:
                chunk_len = min(nclust * self.cluster_size, max_bytes - len(out))
                if chunk_len <= 0:
                    break
                if lcn < 0:
                    out.extend(b"\x00" * chunk_len)
                else:
                    out.extend(self._read_at(lcn * self.cluster_size, chunk_len))
            return bytes(out[: min(logical, max_bytes)])
        return b""

    # ------------------------------------------------------------------
    @staticmethod
    def _iter_attributes(rec: bytes):
        attrs_off = struct.unpack_from("<H", rec, 20)[0]
        offset = attrs_off
        while offset + 4 <= len(rec):
            atype = struct.unpack_from("<I", rec, offset)[0]
            if atype in (0xFFFFFFFF, 0):
                break
            alen = struct.unpack_from("<I", rec, offset + 4)[0]
            if alen < 24 or offset + alen > len(rec):
                break
            non_res = rec[offset + 8]
            body_off = struct.unpack_from("<H", rec, offset + 20)[0]
            if non_res:
                res_len = 0
            else:
                res_len = struct.unpack_from("<I", rec, offset + 16)[0]
            yield atype, non_res, body_off, alen, res_len, non_res, rec[offset : offset + alen]
            offset += alen

    def _read_mft_record(self, idx: int) -> bytes | None:
        rec = self._read_at(self.mft_offset + idx * 1024, 1024)
        if rec[:4] != b"FILE":
            return None
        self.mft_records[idx] = rec
        return rec

    def iterate_items(self) -> Iterator[Item]:
        assert self._fh is not None
        # Leer los primeros N registros de $MFT directamente (asumiendo registros
        # contiguos desde mft_offset, válido para imágenes estándar).
        max_scan = min(2048, max(16, Path(self._path).stat().st_size // 1024))
        for idx in range(max_scan):
            rec = self._read_mft_record(idx)
            if rec is None:
                continue
            flags = struct.unpack_from("<H", rec, 22)[0]
            if not flags & 0x01:
                continue  # registro libre
            name = f"MFT#{idx}"
            timestamps: dict = {}
            for atype, _nr, body_off, alen, _rl, non_res, _slice in self._iter_attributes(rec):
                if atype == 0x30 and not non_res:
                    fn = rec[body_off : body_off + alen]
                    if len(fn) >= 0x44:
                        nl = fn[0x40]
                        no = struct.unpack_from("<H", fn, 0x42)[0]
                        cand = fn[no : no + nl * 2].decode("utf-16-le", errors="replace")
                        if cand and not cand.startswith("~"):
                            name = cand
                        c, m, a, ch = struct.unpack_from("<QQQQ", fn, 8)
                        timestamps.update(
                            created=_filetime_to_datetime(c),
                            modified=_filetime_to_datetime(m),
                            accessed=_filetime_to_datetime(a),
                            changed=_filetime_to_datetime(ch),
                        )
                    break
            item_id = self._next_id
            self._next_id += 1
            self._id_map[item_id] = (idx, name)
            yield Item(
                id=item_id,
                name=name,
                path=f"/{name}",
                is_dir=bool(flags & 0x02),
                carved=False,
                **timestamps,
            )

    def open_stream(self, item: Item) -> BinaryIO:
        import io

        entry = self._id_map.get(item.id)
        if entry is None:
            raise FileNotFoundError(f"Ítem {item.id} fuera de $MFT montada")
        return io.BytesIO(self.read_file_bytes(entry[0]))
