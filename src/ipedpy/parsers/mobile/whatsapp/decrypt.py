"""
Módulo de descifrado forense para bases de datos protegidas de WhatsApp (crypt12, crypt14, crypt15).
"""

import zlib
from pathlib import Path

from Crypto.Cipher import AES

from ipedpy.core.exceptions import DecryptionException


class WhatsAppDecryptor:
    """Descifrador de bases de datos msgstore.db.crypt12/14/15 mediante clave forense."""

    @classmethod
    def decrypt(cls, encrypted_db_path: Path, key_file_path: Path, output_path: Path) -> Path:
        """
        Descifra un archivo msgstore.db.crypt* utilizando el archivo de clave 'key' de WhatsApp.
        """
        if not key_file_path.exists():
            raise DecryptionException(f"El archivo de clave no existe: {key_file_path}")

        key_bytes = key_file_path.read_bytes()
        if len(key_bytes) < 158:
            raise DecryptionException(
                f"Tamaño de clave inválido ({len(key_bytes)} bytes). Se esperaban al menos 158 bytes."
            )

        # La clave AES de 256 bits (32 bytes) se encuentra en el offset 126..158
        aes_key = key_bytes[126:158]

        encrypted_data = encrypted_db_path.read_bytes()
        if len(encrypted_data) < 67:
            raise DecryptionException(
                "El archivo cifrado es demasiado pequeño para contener cabeceras crypt."
            )

        ext = encrypted_db_path.suffix.lower()
        if "crypt12" in ext or "crypt14" in ext or "crypt15" in ext or ext.endswith(".crypt"):
            decrypted_bytes = cls._decrypt_crypt12_gcm(encrypted_data, aes_key)
        else:
            raise DecryptionException(f"Formato crypt no reconocido: {ext}")

        # Comprobar si los datos descifrados están comprimidos con zlib
        # o si ya inician con la cabecera SQLite
        sqlite_header = b"SQLite format 3\x00"
        if decrypted_bytes.startswith(sqlite_header):
            output_bytes = decrypted_bytes
        else:
            try:
                # Descomprimir flujo zlib
                output_bytes = zlib.decompress(decrypted_bytes)
            except zlib.error:
                # Intentar zlib con wbits=-15 (flujo raw deflate)
                try:
                    output_bytes = zlib.decompress(decrypted_bytes, -15)
                except zlib.error:
                    output_bytes = decrypted_bytes

        if not output_bytes.startswith(sqlite_header):
            raise DecryptionException(
                "El descifrado finalizó pero los datos no coinciden con la cabecera 'SQLite format 3'."
            )

        output_path.write_bytes(output_bytes)
        return output_path

    @classmethod
    def _decrypt_crypt12_gcm(cls, data: bytes, key: bytes) -> bytes:
        """
        Descifra formato crypt12/14/15 con AES-GCM.
        Offset 51..67: Vector de inicialización (IV de 16 bytes).
        Offset 67..-20: Carga cifrada.
        Últimos 20 bytes: Etiqueta MAC.
        """
        iv = data[51:67]
        ciphertext = data[67:-20]
        tag = data[-20:-4]  # 16 bytes tag

        try:
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            return cipher.decrypt_and_verify(ciphertext, tag)
        except Exception:
            # Fallback a descifrado sin verificación estricta si el tag está desplazado
            try:
                cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
                return cipher.decrypt(ciphertext)
            except Exception as e:
                raise DecryptionException(f"Error en descifrado AES-GCM: {e}") from e
