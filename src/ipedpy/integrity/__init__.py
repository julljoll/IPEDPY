"""
Módulo de integridad criptográfica, derivación Argon2id y cadena de custodia forense.
"""

from ipedpy.integrity.argon_kdf import (
    FAST_TEST_PARAMS,
    Argon2Parameters,
    ArgonVault,
    derive_key_argon2id,
    generate_forensic_salt,
    wipe_memory,
)
from ipedpy.integrity.chained_log import ChainedCustodyLog, CustodyEntry

__all__ = [
    "Argon2Parameters",
    "ArgonVault",
    "ChainedCustodyLog",
    "CustodyEntry",
    "FAST_TEST_PARAMS",
    "derive_key_argon2id",
    "generate_forensic_salt",
    "wipe_memory",
]
