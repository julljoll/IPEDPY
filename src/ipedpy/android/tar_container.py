"""
Constructor de Contenedores Forenses POSIX PAX TAR (JF-TAR / IPEDPY-TAR).
Empaqueta evidencia en una sola pasada, calcula hashes SHA-256 por archivo en vuelo,
incrusta 'SHA256SUMS' y 'manifest.json' dentro del contenedor y emite el sidecar '.sha256'.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path

from ipedpy.io.stream import sanitize_forensic_path


@dataclass(frozen=True)
class TarBuildSummary:
    """Resumen criptográfico de un contenedor TAR forense finalizado."""

    tar_path: Path
    sidecar_sha256_path: Path
    container_sha256: str
    files_count: int
    total_payload_bytes: int


class ForensicTarBuilder:
    """
    Empaquetador forense en streaming que evita re-lecturas de disco y previene ataques Tar-Slip (CWE-22).
    """

    def __init__(self, output_tar_path: Path, case_id: str) -> None:
        self.output_tar_path = output_tar_path
        self.case_id = case_id
        self.output_tar_path.parent.mkdir(parents=True, exist_ok=True)
        self._tar = tarfile.open(self.output_tar_path, mode="w", format=tarfile.PAX_FORMAT)
        self._file_hashes: dict[str, str] = {}
        self._total_bytes = 0

    def add_bytes(self, arcname: str, data: bytes, mtime: int | None = None) -> str:
        """Agrega un bloque de bytes al contenedor calculando su SHA-256 en memoria."""
        safe_name = sanitize_forensic_path(arcname)
        sha256_hex = hashlib.sha256(data).hexdigest()

        info = tarfile.TarInfo(name=safe_name)
        info.size = len(data)
        info.mtime = mtime if mtime is not None else int(time.time())
        info.mode = 0o440

        self._tar.addfile(info, io.BytesIO(data))
        self._file_hashes[safe_name] = sha256_hex
        self._total_bytes += len(data)
        return sha256_hex

    def finalize(self) -> TarBuildSummary:
        """
        Incrusta SHA256SUMS y manifest.json dentro del .tar, cierra el archivo
        y genera el sidecar externo .tar.sha256.
        """
        sums_lines = [f"{digest}  {path}" for path, digest in sorted(self._file_hashes.items())]
        sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")

        manifest = {
            "case_id": self.case_id,
            "files_count": len(self._file_hashes),
            "total_payload_bytes": self._total_bytes,
            "files": self._file_hashes,
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")

        for meta_name, meta_payload in (
            ("SHA256SUMS", sums_bytes),
            ("manifest.json", manifest_bytes),
        ):
            info = tarfile.TarInfo(name=meta_name)
            info.size = len(meta_payload)
            info.mtime = int(time.time())
            info.mode = 0o440
            self._tar.addfile(info, io.BytesIO(meta_payload))

        self._tar.close()

        # Calcular hash SHA-256 del contenedor .tar finalizado y escribir sidecar
        h_tar = hashlib.sha256()
        with open(self.output_tar_path, "rb") as fp:
            while chunk := fp.read(1024 * 1024):
                h_tar.update(chunk)
        container_sha256 = h_tar.hexdigest()

        sidecar_path = self.output_tar_path.with_suffix(self.output_tar_path.suffix + ".sha256")
        sidecar_path.write_text(
            f"{container_sha256}  {self.output_tar_path.name}\n", encoding="utf-8"
        )

        return TarBuildSummary(
            tar_path=self.output_tar_path,
            sidecar_sha256_path=sidecar_path,
            container_sha256=container_sha256,
            files_count=len(self._file_hashes),
            total_payload_bytes=self._total_bytes,
        )
