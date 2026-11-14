"""
Motor de cálculo de hashes forenses de alto rendimiento en IPEDPY.
Estandarizado en SHA-256 como hash principal (cumplimiento NIST / FIPS 180-4 / DOJ).
Calcula SHA-256, MD5 y SHA-1 en un único pase de flujo (single streaming pass).
"""

import hashlib
from dataclasses import dataclass
from typing import BinaryIO

from ipedpy.core.item import Item


@dataclass(frozen=True)
class HashResult:
    """Contenedor inmutable de resultados criptográficos forenses."""

    sha256: str
    md5: str
    sha1: str
    size_bytes: int


class MultiHasher:
    """
    Calculador de hashes múltiples en streaming.
    Garantiza el cálculo concurrente de SHA-256, MD5 y SHA-1 en un único ciclo I/O
    utilizando búferes de memoria optimizados para evitar sobrecarga de RAM.
    """

    CHUNK_SIZE = 1024 * 1024  # 1 MB chunk

    @classmethod
    def hash_stream(cls, stream: BinaryIO) -> HashResult:
        """Calcula los hashes leyendo secuencialmente el flujo binario."""
        h_sha256 = hashlib.sha256()
        h_md5 = hashlib.md5()
        h_sha1 = hashlib.sha1()

        total_bytes = 0
        stream.seek(0)
        while chunk := stream.read(cls.CHUNK_SIZE):
            h_sha256.update(chunk)
            h_md5.update(chunk)
            h_sha1.update(chunk)
            total_bytes += len(chunk)

        return HashResult(
            sha256=h_sha256.hexdigest(),
            md5=h_md5.hexdigest(),
            sha1=h_sha1.hexdigest(),
            size_bytes=total_bytes,
        )

    @classmethod
    def hash_bytes(cls, data: bytes) -> HashResult:
        """Calcula los hashes directamente sobre un arreglo de bytes."""
        return HashResult(
            sha256=hashlib.sha256(data).hexdigest(),
            md5=hashlib.md5(data).hexdigest(),
            sha1=hashlib.sha1(data).hexdigest(),
            size_bytes=len(data),
        )

    @classmethod
    def apply_to_item(cls, item: Item, stream: BinaryIO) -> None:
        """Calcula y estampa los hashes forenses directamente en un Item."""
        res = cls.hash_stream(stream)
        item.hash_sha256 = res.sha256
        item.hash_md5 = res.md5
        item.hash_sha1 = res.sha1
        if item.size == 0 and res.size_bytes > 0:
            item.size = res.size_bytes
