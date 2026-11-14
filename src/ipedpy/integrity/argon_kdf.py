"""
Derivación criptográfica de claves y bóveda de custodia forense con Argon2id (RFC 9106).
Supera a PBKDF2 y scrypt brindando resistencia contra ataques de GPU/ASIC y canal lateral.
Combinado con AES-256-GCM (NIST FIPS 197 / SP 800-38D) para cifrado autenticado de evidencia.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ipedpy.core.exceptions import DecryptionException


@dataclass(frozen=True)
class Argon2Parameters:
    """Parámetros criptográficos para Argon2id conforme a RFC 9106 y OWASP."""

    time_cost: int = 3
    memory_cost_kib: int = 65536  # 64 MiB por defecto
    parallelism: int = 4
    hash_len: int = 32  # 256 bits para AES-256 o HMAC-SHA256
    salt_len: int = 16


DEFAULT_ARGON2_PARAMS = Argon2Parameters()

# Perfil rápido para entornos de pruebas unitarias CI/CD sin sacrificar el flujo algorítmico
FAST_TEST_PARAMS = Argon2Parameters(
    time_cost=1,
    memory_cost_kib=8192,  # 8 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
)


def generate_forensic_salt(length: int = 16) -> bytes:
    """Genera una sal criptográficamente aleatoria de al menos 128 bits."""
    if length < 16:
        raise ValueError("La sal forense debe tener al menos 16 bytes (128 bits).")
    return os.urandom(length)


def derive_key_argon2id(
    passphrase: str | bytes,
    salt: bytes,
    params: Argon2Parameters = DEFAULT_ARGON2_PARAMS,
) -> bytes:
    """
    Deriva una llave simétrica de 256 bits usando Argon2id (RFC 9106).
    """
    if not passphrase:
        raise ValueError("La frase de paso del perito forense no puede estar vacía.")
    if len(salt) < 16:
        raise ValueError("La sal debe tener al menos 16 bytes.")

    secret = passphrase.encode("utf-8") if isinstance(passphrase, str) else bytes(passphrase)

    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost_kib,
        parallelism=params.parallelism,
        hash_len=params.hash_len,
        type=Type.ID,
    )


def wipe_memory(buffer: bytearray) -> None:
    """Sobrescribe destructivamente un bytearray en memoria RAM con ceros."""
    for i in range(len(buffer)):
        buffer[i] = 0


class ArgonVault:
    """
    Bóveda criptográfica para sellar y proteger contenedores de evidencia (.ipedv).
    Utiliza Argon2id para derivar la llave de 256 bits y AES-256-GCM con datos asociados (AAD)
    para garantizar confidencialidad e integridad simultáneas.
    """

    MAGIC_HEADER = b"IPEDPY_VAULT_V2\n"

    @classmethod
    def seal_evidence(
        cls,
        plaintext: bytes,
        passphrase: str,
        case_id: str,
        params: Argon2Parameters = DEFAULT_ARGON2_PARAMS,
    ) -> bytes:
        """
        Cifra y autentica un bloque de evidencia digital vinculándolo al ID del caso.
        """
        salt = generate_forensic_salt(params.salt_len)
        nonce = os.urandom(12)  # 96-bit nonce estándar para AES-GCM

        key = derive_key_argon2id(passphrase, salt, params)
        key_buf = bytearray(key)

        try:
            header_dict = {
                "v": 2,
                "kdf": "argon2id",
                "t": params.time_cost,
                "m": params.memory_cost_kib,
                "p": params.parallelism,
                "case_id": case_id,
                "salt_hex": salt.hex(),
                "nonce_hex": nonce.hex(),
            }
            header_bytes = json.dumps(header_dict, sort_keys=True).encode("utf-8")
            header_len = len(header_bytes).to_bytes(4, byteorder="big")

            # AAD vincula la cabecera completa para que cualquier alteración invalide el tag GCM
            aad = cls.MAGIC_HEADER + header_len + header_bytes
            aesgcm = AESGCM(bytes(key_buf))
            ciphertext = aesgcm.encrypt(nonce, plaintext, aad)

            return aad + ciphertext
        finally:
            wipe_memory(key_buf)

    @classmethod
    def unseal_evidence(
        cls, sealed_blob: bytes, passphrase: str, expected_case_id: str | None = None
    ) -> bytes:
        """
        Verifica la autenticidad de la bóveda y descifra la evidencia original.
        Lanza DecryptionException si la contraseña o un solo bit fueron alterados.
        """
        magic_len = len(cls.MAGIC_HEADER)
        if len(sealed_blob) < magic_len + 4 or not sealed_blob.startswith(cls.MAGIC_HEADER):
            raise DecryptionException("El contenedor no posee una cabecera IPEDPY_VAULT_V2 válida.")

        header_len = int.from_bytes(sealed_blob[magic_len : magic_len + 4], byteorder="big")
        header_start = magic_len + 4
        header_end = header_start + header_len

        if len(sealed_blob) < header_end + 16:
            raise DecryptionException("Contenedor truncado o corrupto.")

        header_bytes = sealed_blob[header_start:header_end]
        ciphertext = sealed_blob[header_end:]

        try:
            header_dict = json.loads(header_bytes.decode("utf-8"))
            if expected_case_id is not None and header_dict.get("case_id") != expected_case_id:
                raise DecryptionException(
                    f"El case_id del contenedor ({header_dict.get('case_id')}) no coincide con el esperado ({expected_case_id})."
                )

            params = Argon2Parameters(
                time_cost=int(header_dict["t"]),
                memory_cost_kib=int(header_dict["m"]),
                parallelism=int(header_dict["p"]),
                hash_len=32,
            )
            salt = bytes.fromhex(header_dict["salt_hex"])
            nonce = bytes.fromhex(header_dict["nonce_hex"])
        except DecryptionException:
            raise
        except Exception as e:
            raise DecryptionException(f"Metadatos de cabecera corruptos: {e}") from e

        key = derive_key_argon2id(passphrase, salt, params)
        key_buf = bytearray(key)

        try:
            aad = sealed_blob[:header_end]
            aesgcm = AESGCM(bytes(key_buf))
            return aesgcm.decrypt(nonce, ciphertext, aad)
        except Exception as e:
            raise DecryptionException(
                "Fallo de autenticación criptográfica (contraseña incorrecta o evidencia alterada)."
            ) from e
        finally:
            wipe_memory(key_buf)
