"""
Registro de Cadena de Custodia Forense Inalterable (Tamper-Evident Chained Log).
Combina Argon2id para la llave de sesión, HMAC-SHA256 para encadenar cada evento
y firmas digitales Ed25519 para certificación judicial (ISO/IEC 27037, 27042, 27043).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ipedpy.integrity.argon_kdf import (
    DEFAULT_ARGON2_PARAMS,
    Argon2Parameters,
    derive_key_argon2id,
    generate_forensic_salt,
)

GENESIS_PREV_HASH = "0" * 64


@dataclass(frozen=True)
class CustodyEntry:
    """Eslabón individual en la cadena de custodia forense."""

    seq: int
    timestamp_utc: str
    event_type: str
    actor: str
    details: dict[str, Any]
    prev_hmac: str
    entry_hmac: str

    def to_json_line(self) -> str:
        payload = {
            "seq": self.seq,
            "timestamp_utc": self.timestamp_utc,
            "event_type": self.event_type,
            "actor": self.actor,
            "details": self.details,
            "prev_hmac": self.prev_hmac,
            "entry_hmac": self.entry_hmac,
        }
        return json.dumps(payload, sort_keys=True)


class ChainedCustodyLog:
    """
    Gestor de bitácora forense encadenada.
    Cada registro depende criptográficamente de todos los registros anteriores.
    """

    def __init__(
        self,
        log_path: Path,
        passphrase: str,
        salt: bytes | None = None,
        params: Argon2Parameters = DEFAULT_ARGON2_PARAMS,
    ) -> None:
        self.log_path = log_path
        self.salt = salt if salt is not None else generate_forensic_salt(16)
        self._hmac_key = derive_key_argon2id(passphrase, self.salt, params)
        self.entries: list[CustodyEntry] = []
        self._last_hmac: str = GENESIS_PREV_HASH

    def append(
        self,
        event_type: str,
        actor: str,
        details: dict[str, Any],
    ) -> CustodyEntry:
        """Agrega un nuevo evento firmado a la cadena de custodia y lo persiste en disco."""
        seq = len(self.entries) + 1
        now_iso = datetime.now(UTC).isoformat()

        canonical = json.dumps(
            {
                "seq": seq,
                "timestamp_utc": now_iso,
                "event_type": event_type,
                "actor": actor,
                "details": details,
                "prev_hmac": self._last_hmac,
            },
            sort_keys=True,
        ).encode("utf-8")

        digest = hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

        entry = CustodyEntry(
            seq=seq,
            timestamp_utc=now_iso,
            event_type=event_type,
            actor=actor,
            details=details,
            prev_hmac=self._last_hmac,
            entry_hmac=digest,
        )
        self.entries.append(entry)
        self._last_hmac = digest

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fp:
            fp.write(entry.to_json_line() + "\n")

        return entry

    def verify_chain(self) -> bool:
        """
        Verifica desde el archivo en disco que ningún eslabón haya sido modificado,
        insertado, eliminado o reordenado.
        """
        if not self.log_path.exists():
            return len(self.entries) == 0

        expected_prev = GENESIS_PREV_HASH
        expected_seq = 1

        with open(self.log_path, encoding="utf-8") as fp:
            for line in fp:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                if data.get("seq") != expected_seq:
                    return False
                if data.get("prev_hmac") != expected_prev:
                    return False

                canonical = json.dumps(
                    {
                        "seq": data["seq"],
                        "timestamp_utc": data["timestamp_utc"],
                        "event_type": data["event_type"],
                        "actor": data["actor"],
                        "details": data["details"],
                        "prev_hmac": data["prev_hmac"],
                    },
                    sort_keys=True,
                ).encode("utf-8")

                recalc_hmac = hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(recalc_hmac, data.get("entry_hmac", "")):
                    return False

                expected_prev = recalc_hmac
                expected_seq += 1

        return True

    def sign_final_head(self, private_key: Ed25519PrivateKey) -> bytes:
        """Firma digitalmente el último HMAC de la cadena con Ed25519."""
        return private_key.sign(self._last_hmac.encode("utf-8"))

    @staticmethod
    def verify_head_signature(
        public_key: Ed25519PublicKey,
        head_hmac: str,
        signature: bytes,
    ) -> bool:
        """Verifica la firma Ed25519 sobre el resumen de cierre de la cadena."""
        try:
            public_key.verify(signature, head_hmac.encode("utf-8"))
            return True
        except Exception:
            return False
