"""
Motor de Tallado Forense de Datos (Data Carver) por Cabeceras y Pies de Firma (Header/Footer).
Recupera archivos eliminados (JPEG, PNG, PDF) desde espacio no asignado, blobs o bases de datos.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from mmap import mmap

from ipedpy.core.item import Item


@dataclass(frozen=True)
class CarverSignature:
    """Definición de firma binaria (magic header y footer) para recuperación de archivos."""

    name: str
    extension: str
    media_type: str
    category: str
    header: bytes
    footer: bytes
    max_size_bytes: int = 20 * 1024 * 1024  # 20 MB máximo por defecto


DEFAULT_SIGNATURES: tuple[CarverSignature, ...] = (
    CarverSignature(
        name="JPEG",
        extension="jpg",
        media_type="image/jpeg",
        category="Imagens",
        header=b"\xff\xd8\xff",
        footer=b"\xff\xd9",
        max_size_bytes=15 * 1024 * 1024,
    ),
    CarverSignature(
        name="PNG",
        extension="png",
        media_type="image/png",
        category="Imagens",
        header=b"\x89PNG\r\n\x1a\n",
        footer=b"IEND\xaeB`\x82",
        max_size_bytes=20 * 1024 * 1024,
    ),
    CarverSignature(
        name="PDF",
        extension="pdf",
        media_type="application/pdf",
        category="Documentos/PDF",
        header=b"%PDF-",
        footer=b"%%EOF",
        max_size_bytes=50 * 1024 * 1024,
    ),
)


class SignatureCarver:
    """
    Escanea un flujo o bloque de bytes buscando cabeceras y pies de archivos conocidos
    para reconstruir evidencias borradas con su offset exacto y hash SHA-256.
    """

    def __init__(self, signatures: tuple[CarverSignature, ...] = DEFAULT_SIGNATURES) -> None:
        self.signatures = signatures

    def carve_bytes(
        self,
        parent_item: Item,
        data: bytes | mmap,
        *,
        include_payload: bool = True,
    ) -> list[tuple[Item, bytes]]:
        """
        Escanea un bloque binario y retorna una lista de tuplas (carved_item, carved_bytes).
        """
        carved_results: list[tuple[Item, bytes]] = []
        counter = 1

        for sig in self.signatures:
            start_pos = 0
            while True:
                idx = data.find(sig.header, start_pos)
                if idx == -1:
                    break

                footer_idx = data.find(sig.footer, idx + len(sig.header))
                if footer_idx == -1:
                    start_pos = idx + len(sig.header)
                    continue

                end_offset = footer_idx + len(sig.footer)
                length = end_offset - idx

                # Ignorar si coincide con el archivo completo original desde offset 0
                if idx == 0 and end_offset == len(data):
                    start_pos = idx + len(sig.header)
                    continue

                if 0 < length <= sig.max_size_bytes:
                    payload = data[idx:end_offset]
                    sha256_hex = hashlib.sha256(payload).hexdigest()
                    md5_hex = hashlib.md5(payload).hexdigest()

                    carved_id = (parent_item.id * 100000) + 90000 + counter
                    counter += 1

                    carved_item = Item(
                        id=carved_id,
                        parent_ids=[parent_item.id],
                        name=f"Carved_{idx}.{sig.extension}",
                        path=f"{parent_item.path}/Carved_{idx}.{sig.extension}",
                        ext=sig.extension,
                        size=length,
                        carved=True,
                        deleted=True,
                        subitem=True,
                        file_offset=idx,
                        media_type=sig.media_type,
                        hash_sha256=sha256_hex,
                        hash_md5=md5_hex,
                    )
                    carved_item.add_category(sig.category)
                    carved_item.add_label("CARVED_RECOVERED")
                    carved_results.append((carved_item, payload if include_payload else b""))

                    start_pos = end_offset
                else:
                    start_pos = idx + len(sig.header)

        return carved_results
