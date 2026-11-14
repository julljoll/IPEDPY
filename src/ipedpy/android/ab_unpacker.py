"""
Desempaquetador Forense Nativo 100% Python para archivos Android Backup (.ab).
Elimina por completo la dependencia de Java y 'abe.jar' (Android Backup Extractor).
Soporta backups versión 1 a 5 (Android 4.0 a Android 16+), tanto sin cifrar (zlib)
como cifrados con contraseña de usuario (AES-256-CBC + PBKDF2).
"""

from __future__ import annotations

import hashlib
import io
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from Crypto.Cipher import AES

from ipedpy.core.exceptions import CorruptedEvidenceException, DecryptionException

ANDROID_BACKUP_MAGIC = b"ANDROID BACKUP"


@dataclass(frozen=True)
class AndroidBackupHeader:
    """Metadatos extraídos de la cabecera de un archivo .ab de Android."""

    version: int
    is_compressed: bool
    encryption: str  # 'none' o 'AES-256'
    user_salt_hex: str | None = None
    ck_salt_hex: str | None = None
    pbkdf2_rounds: int | None = None
    user_iv_hex: str | None = None
    master_key_blob_hex: str | None = None


class AndroidBackupUnpacker:
    """
    Motor nativo en Python para inspeccionar, descifrar y convertir respaldos .ab
    de Android a contenedores .tar estándar con cálculo de hash SHA-256 en vuelo.
    """

    @staticmethod
    def _read_header_line(stream: BinaryIO) -> str:
        line_bytes = bytearray()
        while True:
            ch = stream.read(1)
            if not ch:
                raise CorruptedEvidenceException(
                    "Fin de archivo inesperado leyendo cabecera Android Backup (.ab)."
                )
            if ch == b"\n":
                break
            line_bytes.extend(ch)
        return line_bytes.decode("ascii", errors="strict").strip()

    @classmethod
    def parse_header(cls, stream: BinaryIO) -> AndroidBackupHeader:
        """Lee y valida las líneas de cabecera del flujo .ab dejando el cursor al inicio del payload."""
        magic = cls._read_header_line(stream)
        if magic != "ANDROID BACKUP":
            raise CorruptedEvidenceException(f"Cabecera inválida para Android Backup: {magic!r}")

        try:
            version = int(cls._read_header_line(stream))
            compressed_flag = int(cls._read_header_line(stream))
            encryption = cls._read_header_line(stream)
        except ValueError as e:
            raise CorruptedEvidenceException(f"Parámetros de cabecera .ab corruptos: {e}") from e

        is_compressed = compressed_flag == 1

        if encryption == "none":
            return AndroidBackupHeader(
                version=version,
                is_compressed=is_compressed,
                encryption="none",
            )
        elif encryption == "AES-256":
            user_salt = cls._read_header_line(stream)
            ck_salt = cls._read_header_line(stream)
            rounds = int(cls._read_header_line(stream))
            user_iv = cls._read_header_line(stream)
            mk_blob = cls._read_header_line(stream)
            return AndroidBackupHeader(
                version=version,
                is_compressed=is_compressed,
                encryption="AES-256",
                user_salt_hex=user_salt,
                ck_salt_hex=ck_salt,
                pbkdf2_rounds=rounds,
                user_iv_hex=user_iv,
                master_key_blob_hex=mk_blob,
            )
        else:
            raise CorruptedEvidenceException(f"Algoritmo de cifrado .ab desconocido: {encryption}")

    @classmethod
    def unpack_to_tar_bytes(
        cls,
        ab_stream: BinaryIO,
        password: str | None = None,
    ) -> tuple[bytes, str, AndroidBackupHeader]:
        """
        Convierte un flujo .ab en bytes de un archivo .tar estándar.
        Retorna: (tar_bytes, sha256_hex_of_tar, header_info).
        """
        ab_stream.seek(0)
        header = cls.parse_header(ab_stream)
        payload = ab_stream.read()

        if header.encryption == "AES-256":
            if not password:
                raise DecryptionException(
                    "El archivo .ab está cifrado con AES-256 y requiere contraseña."
                )
            payload = cls._decrypt_aes256_payload(header, payload, password)

        if header.is_compressed:
            try:
                tar_bytes = zlib.decompress(payload)
            except zlib.error as e:
                raise CorruptedEvidenceException(
                    f"Error descomprimiendo flujo zlib del backup .ab: {e}"
                ) from e
        else:
            tar_bytes = payload

        sha256_hex = hashlib.sha256(tar_bytes).hexdigest()
        return tar_bytes, sha256_hex, header

    @classmethod
    def unpack_file(
        cls,
        ab_path: Path,
        output_tar_path: Path,
        password: str | None = None,
    ) -> tuple[str, AndroidBackupHeader]:
        """Desempaqueta un archivo .ab en disco hacia un archivo .tar verificando su SHA-256."""
        with open(ab_path, "rb") as fp:
            tar_bytes, sha256_hex, header = cls.unpack_to_tar_bytes(fp, password=password)

        output_tar_path.parent.mkdir(parents=True, exist_ok=True)
        output_tar_path.write_bytes(tar_bytes)
        return sha256_hex, header

    @classmethod
    def _decrypt_aes256_payload(
        cls,
        header: AndroidBackupHeader,
        encrypted_payload: bytes,
        password: str,
    ) -> bytes:
        """Descifra el master key blob de Android Backup y luego el payload principal."""
        if (
            not header.user_salt_hex
            or not header.pbkdf2_rounds
            or not header.user_iv_hex
            or not header.master_key_blob_hex
        ):
            raise DecryptionException(
                "Faltan parámetros criptográficos en la cabecera AES-256 del archivo .ab."
            )

        user_salt = bytes.fromhex(header.user_salt_hex)
        user_iv = bytes.fromhex(header.user_iv_hex)
        mk_blob_enc = bytes.fromhex(header.master_key_blob_hex)

        # Derivar user key con PBKDF2-HMAC-SHA1 (32 bytes / 256 bits)
        user_key = hashlib.pbkdf2_hmac(
            "sha1",
            password.encode("utf-8"),
            user_salt,
            header.pbkdf2_rounds,
            dklen=32,
        )

        try:
            cipher_mk = AES.new(user_key, AES.MODE_CBC, iv=user_iv)
            mk_blob_dec = cipher_mk.decrypt(mk_blob_enc)
            # Quitar padding PKCS#7
            pad_len = mk_blob_dec[-1]
            if 1 <= pad_len <= 16:
                mk_blob_dec = mk_blob_dec[:-pad_len]

            blob_stream = io.BytesIO(mk_blob_dec)
            iv_len = blob_stream.read(1)[0]
            master_iv = blob_stream.read(iv_len)
            mk_len = blob_stream.read(1)[0]
            master_key = blob_stream.read(mk_len)

            cipher_payload = AES.new(master_key, AES.MODE_CBC, iv=master_iv)
            decrypted = cipher_payload.decrypt(encrypted_payload)
            p_pad = decrypted[-1]
            if 1 <= p_pad <= 16:
                decrypted = decrypted[:-p_pad]
            return decrypted
        except Exception as e:
            raise DecryptionException(
                f"Contraseña incorrecta o blob maestro .ab corrupto: {e}"
            ) from e
