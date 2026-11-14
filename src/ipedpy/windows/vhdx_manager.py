"""
Gestor de Unidad Virtual Forense Windows (.vhdx -> Z:\\) y Cumplimiento Normativo FCCO (SHA256.US).
Implementa el ciclo pericial ISO/IEC 27037, 27042, 27043, MUCC-2017 y NIST SP 800-88 Rev. 1
a través de las 6 fases canónicas (F0 a F5):
- Validación de IMEI (15 dígitos) por Algoritmo de Luhn (Fase F1).
- Verificación bloqueante de Hash Génesis SHA-256 (64 caracteres) para la PRCC (Fase F1/F2).
- Gestión de Discos Virtuales Windows (.vhdx) con soporte Read-Only Write-Blocker en Z:\\ (Fase F2/F3).
- Sanitización certificada NIST SP 800-88 Rev. 1 (Zeroization) de copias de trabajo (Fase F5).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from ipedpy.hashing.hasher import MultiHasher


class VhdxMountMode(StrEnum):
    """Modo de montaje del contenedor .vhdx en Windows."""

    READ_ONLY = "readonly"  # Bloqueador de escritura lógico (Fase F2 ISO/IEC 27037)
    READ_WRITE = "readwrite"  # Copia de trabajo de laboratorio (Fase F3 ISO/IEC 27042)


@dataclass(frozen=True)
class ForensicDriveLayout:
    """Estructura canónica de directorios dentro de la unidad virtual Z:\\ (Estándar SHA256.US / FCCO)."""

    drive_root: Path
    bin_iped: Path
    bin_platform_tools: Path
    evidencias_f1_f2: Path
    casos_f3: Path
    dictamenes_f4: Path
    sanitizacion_f5: Path

    @classmethod
    def for_root(cls, root: Path | str = "Z:/") -> ForensicDriveLayout:
        base = Path(root)
        return cls(
            drive_root=base,
            bin_iped=base / "bin" / "iped",
            bin_platform_tools=base / "bin" / "platform-tools",
            evidencias_f1_f2=base / "evidencias_f1_f2",
            casos_f3=base / "casos_f3",
            dictamenes_f4=base / "dictamenes_f4",
            sanitizacion_f5=base / "sanitizacion_f5",
        )

    def ensure_directories(self) -> list[Path]:
        """Crea todos los directorios canónicos del laboratorio dentro de la raíz especificada."""
        dirs = [
            self.bin_iped,
            self.bin_platform_tools,
            self.evidencias_f1_f2,
            self.casos_f3,
            self.dictamenes_f4,
            self.sanitizacion_f5,
        ]
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)
        return dirs


@dataclass(frozen=True)
class PrccHashVerificationResult:
    """Resultado de la verificación de Hash Génesis SHA-256 para la Planilla PRCC (Regla 2 FCCO)."""

    evidence_path: str
    expected_genesis_sha256: str
    calculated_sha256: str
    calculated_sha1: str
    calculated_md5: str
    size_bytes: int
    verified_match: bool
    stage_f3_unlocked: bool
    timestamp_utc: str
    compliance_message: str


@dataclass(frozen=True)
class SanitizationCertificate:
    """Certificado de Sanitización de Medios de Laboratorio conforme a NIST SP 800-88 Rev. 1 (Fase F5)."""

    case_number: str
    examiner: str
    sanitized_directory: str
    files_zeroized_count: int
    bytes_zeroized_total: int
    method: str
    standard: str
    timestamp_utc: str
    certificate_sha256: str


def validate_imei_luhn(imei: str) -> bool:
    """
    Valida un número IMEI de 15 dígitos mediante el algoritmo matemático de Luhn
    (Regla 5 de forensic-chief-compliance-officer para Fase F1 - Obtención).
    """
    cleaned = imei.strip().replace("-", "").replace(" ", "")
    if len(cleaned) != 15 or not cleaned.isdigit():
        return False

    total = 0
    for idx, ch in enumerate(cleaned):
        digit = int(ch)
        # En un IMEI de 15 dígitos (índices 0..14), se duplican los índices impares (1, 3, 5, ..., 13)
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit

    return total % 10 == 0


def verify_prcc_genesis_sha256(
    evidence_path: Path,
    expected_genesis_sha256: str,
) -> PrccHashVerificationResult:
    """
    Compara el Hash Génesis SHA-256 (64 caracteres hexadecimales) asentado en la PRCC (Fase F1)
    contra el Hash recalculado en recepción de laboratorio (Fase F2 - ISO/IEC 27042).
    Si hay discrepancia de un solo bit, bloquea el avance a la Fase F3 (Reglas 1 y 2 de FCCO).
    """
    clean_expected = expected_genesis_sha256.strip().lower()
    if len(clean_expected) != 64 or any(c not in "0123456789abcdef" for c in clean_expected):
        raise ValueError(
            "El Hash Génesis SHA-256 debe contener exactamente 64 caracteres hexadecimales."
        )

    with open(evidence_path, "rb") as fp:
        res = MultiHasher.hash_stream(fp)

    calc_sha256 = res.sha256.lower()
    is_match = hmac.compare_digest(clean_expected, calc_sha256)
    now_iso = datetime.now(UTC).isoformat()

    if is_match:
        msg = (
            "VERIFICACIÓN EXITOSA (ISO/IEC 27037 / COPP Art. 187): "
            "El Hash SHA-256 de laboratorio coincide al 100% con el Hash Génesis de la PRCC. "
            "Etapa F3 (Análisis Pericial) DESBLOQUEADA."
        )
    else:
        msg = (
            "ALERTA ROJA CRÍTICA — RUPTURA DE CADENA DE CUSTODIA: "
            "Discrepancia detectada entre el Hash Génesis de la PRCC y la evidencia recibida. "
            "Etapa F3 BLOQUEADA por incumplimiento de integridad."
        )

    return PrccHashVerificationResult(
        evidence_path=str(evidence_path.resolve()),
        expected_genesis_sha256=clean_expected,
        calculated_sha256=calc_sha256,
        calculated_sha1=res.sha1,
        calculated_md5=res.md5,
        size_bytes=res.size_bytes,
        verified_match=is_match,
        stage_f3_unlocked=is_match,
        timestamp_utc=now_iso,
        compliance_message=msg,
    )


def sanitize_work_directory_nist800_88(
    target_dir: Path,
    case_number: str,
    examiner: str,
    cert_output_path: Path,
) -> SanitizationCertificate:
    """
    Ejecuta la sanitización certificada (Zeroization + eliminación física) de un directorio
    de copia de trabajo conforme a NIST SP 800-88 Rev. 1 (Clear / Purge) para la Fase F5
    y emite el Acta / Certificado JSON firmado con SHA-256.
    """
    files_count = 0
    bytes_total = 0

    if target_dir.exists() and target_dir.is_dir():
        all_files = sorted(
            [p for p in target_dir.rglob("*") if p.is_file()],
            reverse=True,
        )
        for file_path in all_files:
            fsize = file_path.stat().st_size
            # Sobrescritura con ceros (Zeroization NIST SP 800-88 Clear)
            with open(file_path, "r+b") as fp:
                fp.seek(0)
                remaining = fsize
                chunk_zero = b"\x00" * min(65536, max(1, fsize))
                while remaining > 0:
                    write_len = min(len(chunk_zero), remaining)
                    fp.write(chunk_zero[:write_len])
                    remaining -= write_len
                fp.flush()
            file_path.unlink()
            files_count += 1
            bytes_total += fsize

        # Eliminar subdirectorios vacíos
        for sub in sorted([p for p in target_dir.rglob("*") if p.is_dir()], reverse=True):
            sub.rmdir()

    now_iso = datetime.now(UTC).isoformat()
    payload = {
        "case_number": case_number,
        "examiner": examiner,
        "sanitized_directory": str(target_dir.resolve()),
        "files_zeroized_count": files_count,
        "bytes_zeroized_total": bytes_total,
        "method": "NIST_SP_800_88_REV1_ZEROIZATION_AND_UNLINK",
        "standard": "NIST SP 800-88 Rev. 1 / ISO/IEC 27001 / MUCC-2017 Fase F5",
        "timestamp_utc": now_iso,
    }
    canonical_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
    cert_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    payload["certificate_sha256"] = cert_sha256

    cert_output_path.parent.mkdir(parents=True, exist_ok=True)
    cert_output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    return SanitizationCertificate(
        case_number=case_number,
        examiner=examiner,
        sanitized_directory=str(target_dir.resolve()),
        files_zeroized_count=files_count,
        bytes_zeroized_total=bytes_total,
        method="NIST_SP_800_88_REV1_ZEROIZATION_AND_UNLINK",
        standard="NIST SP 800-88 Rev. 1 / ISO/IEC 27001 / MUCC-2017 Fase F5",
        timestamp_utc=now_iso,
        certificate_sha256=cert_sha256,
    )


class VhdxForensicManager:
    """
    Generador determinista de comandos DiskPart y PowerShell para crear, montar y desmontar
    contenedores de Disco Duro Virtual de Windows (.vhdx) en la letra canónica Z:\\.
    """

    DEFAULT_DRIVE_LETTER = "Z"

    @classmethod
    def generate_diskpart_create_script(
        cls,
        vhdx_path: Path,
        size_mb: int = 4096,
        drive_letter: str = DEFAULT_DRIVE_LETTER,
        label: str = "SHA256_US_LAB",
    ) -> str:
        """Genera el guion DiskPart para crear, inicializar en GPT y formatear en NTFS un .vhdx."""
        letter = drive_letter.strip().rstrip(":").upper()
        if size_mb < 64:
            raise ValueError("El tamaño mínimo del contenedor .vhdx forense es 64 MB.")
        resolved = str(vhdx_path.resolve())
        lines = [
            f'create vdisk file="{resolved}" maximum={size_mb} type=expandable',
            f'select vdisk file="{resolved}"',
            "attach vdisk",
            "convert gpt",
            "create partition primary",
            f'format fs=ntfs label="{label}" quick',
            f"assign letter={letter}",
            "exit",
        ]
        return "\n".join(lines) + "\n"

    @classmethod
    def generate_diskpart_mount_script(
        cls,
        vhdx_path: Path,
        mode: VhdxMountMode = VhdxMountMode.READ_WRITE,
        drive_letter: str = DEFAULT_DRIVE_LETTER,
    ) -> str:
        """
        Genera el guion DiskPart para montar un .vhdx existente en Z:\\.
        En modo READ_ONLY aplica bloqueo de escritura lógico ('attach vdisk readonly').
        """
        letter = drive_letter.strip().rstrip(":").upper()
        resolved = str(vhdx_path.resolve())
        attach_cmd = "attach vdisk readonly" if mode == VhdxMountMode.READ_ONLY else "attach vdisk"
        lines = [
            f'select vdisk file="{resolved}"',
            attach_cmd,
            "select partition 1",
            f"assign letter={letter}",
            "exit",
        ]
        return "\n".join(lines) + "\n"

    @classmethod
    def generate_diskpart_dismount_script(cls, vhdx_path: Path) -> str:
        """Genera el guion DiskPart para desmontar de forma segura el contenedor .vhdx."""
        resolved = str(vhdx_path.resolve())
        lines = [
            f'select vdisk file="{resolved}"',
            "detach vdisk",
            "exit",
        ]
        return "\n".join(lines) + "\n"
