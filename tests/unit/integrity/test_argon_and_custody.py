"""
Pruebas unitarias para el motor criptográfico Argon2id (RFC 9106),
bóveda autenticada AES-256-GCM y cadena de custodia ChainedCustodyLog + Ed25519.
"""

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ipedpy.core.exceptions import DecryptionException
from ipedpy.integrity.argon_kdf import (
    FAST_TEST_PARAMS,
    ArgonVault,
    derive_key_argon2id,
    generate_forensic_salt,
    wipe_memory,
)
from ipedpy.integrity.chained_log import ChainedCustodyLog


def test_argon2id_key_derivation_determinism() -> None:
    salt = generate_forensic_salt(16)
    k1 = derive_key_argon2id("PeritoForense#2026!", salt, FAST_TEST_PARAMS)
    k2 = derive_key_argon2id("PeritoForense#2026!", salt, FAST_TEST_PARAMS)
    k_diff = derive_key_argon2id("OtraClave", salt, FAST_TEST_PARAMS)

    assert len(k1) == 32
    assert k1 == k2
    assert k1 != k_diff


def test_argon2id_validation_errors() -> None:
    salt = generate_forensic_salt(16)
    with pytest.raises(ValueError):
        derive_key_argon2id("", salt, FAST_TEST_PARAMS)
    with pytest.raises(ValueError):
        derive_key_argon2id("valid", b"short_salt", FAST_TEST_PARAMS)
    with pytest.raises(ValueError):
        generate_forensic_salt(8)


def test_wipe_memory_zeroes_buffer() -> None:
    buf = bytearray(b"secret_master_key_bytes_12345678")
    wipe_memory(buf)
    assert all(b == 0 for b in buf)


def test_argon_vault_seal_and_unseal() -> None:
    evidence = b"Evidencia critica extraida de Android 15: coordenadas y llaves."
    sealed = ArgonVault.seal_evidence(
        plaintext=evidence,
        passphrase="StrongCustodyKey2026",
        case_id="EXP-2026-991",
        params=FAST_TEST_PARAMS,
    )

    unsealed = ArgonVault.unseal_evidence(
        sealed_blob=sealed,
        passphrase="StrongCustodyKey2026",
        expected_case_id="EXP-2026-991",
    )
    assert unsealed == evidence

    # Contraseña incorrecta debe fallar
    with pytest.raises(DecryptionException):
        ArgonVault.unseal_evidence(sealed, passphrase="WrongPassword")

    # Case ID distinto debe fallar
    with pytest.raises(DecryptionException):
        ArgonVault.unseal_evidence(
            sealed, passphrase="StrongCustodyKey2026", expected_case_id="EXP-FAKE"
        )

    # Alterar 1 solo bit del ciphertext debe disparar fallo GCM
    tampered = bytearray(sealed)
    tampered[-1] ^= 0x01
    with pytest.raises(DecryptionException):
        ArgonVault.unseal_evidence(bytes(tampered), passphrase="StrongCustodyKey2026")


def test_chained_custody_log_and_ed25519(tmp_path: Path) -> None:
    log_file = tmp_path / "custody.jsonl"
    log = ChainedCustodyLog(
        log_path=log_file,
        passphrase="CustodyPassphrase",
        params=FAST_TEST_PARAMS,
    )

    e1 = log.append("CASE_OPENED", "Examiner_01", {"case": "CASE-100"})
    e2 = log.append("DEVICE_ACQUIRED", "Examiner_01", {"serial": "RZ8N12345", "sdk": 34})

    assert e1.seq == 1
    assert e2.seq == 2
    assert e2.prev_hmac == e1.entry_hmac
    assert log.verify_chain() is True

    # Firmar el cierre con Ed25519
    priv_key = Ed25519PrivateKey.generate()
    pub_key = priv_key.public_key()
    sig = log.sign_final_head(priv_key)

    assert ChainedCustodyLog.verify_head_signature(pub_key, e2.entry_hmac, sig) is True
    assert ChainedCustodyLog.verify_head_signature(pub_key, "0" * 64, sig) is False

    # Manipular el archivo en disco y comprobar que verify_chain detecta la alteración
    raw_text = log_file.read_text(encoding="utf-8")
    log_file.write_text(raw_text.replace("RZ8N12345", "TAMPERED_SERIAL"), encoding="utf-8")
    assert log.verify_chain() is False
