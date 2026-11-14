"""Tests for Windows .VHDX Manager, IMEI Luhn Validation, PRCC Genesis SHA-256 Gating, and NIST SP 800-88 Sanitization."""

from __future__ import annotations

import hashlib
from pathlib import Path

from typer.testing import CliRunner

from ipedpy.cli.main import app
from ipedpy.windows.vhdx_manager import (
    ForensicDriveLayout,
    VhdxForensicManager,
    VhdxMountMode,
    sanitize_work_directory_nist800_88,
    validate_imei_luhn,
    verify_prcc_genesis_sha256,
)


def test_validate_imei_luhn_algorithm() -> None:
    # IMEI válido estándar de 15 dígitos (490154203237518)
    assert validate_imei_luhn("490154203237518") is True
    assert validate_imei_luhn("49-015420-323751-8") is True
    # IMEI inválido (dígito verificador alterado)
    assert validate_imei_luhn("490154203237519") is False
    # Longitud incorrecta
    assert validate_imei_luhn("12345") is False


def test_verify_prcc_genesis_sha256_match_and_mismatch(tmp_path: Path) -> None:
    ev_file = tmp_path / "evidence_image.bin"
    payload = b"FORENSIC_MOBILE_IMAGE_PAYLOAD_V1"
    ev_file.write_bytes(payload)
    real_sha256 = hashlib.sha256(payload).hexdigest()

    # Caso 1: Coincidencia exacta -> Desbloquea Fase F3
    res_ok = verify_prcc_genesis_sha256(ev_file, real_sha256)
    assert res_ok.verified_match is True
    assert res_ok.stage_f3_unlocked is True
    assert "DESBLOQUEADA" in res_ok.compliance_message

    # Caso 2: Discrepancia de 1 bit -> Bloquea Fase F3 con Alerta Roja
    tampered_sha256 = ("0" if real_sha256[0] != "0" else "1") + real_sha256[1:]
    res_bad = verify_prcc_genesis_sha256(ev_file, tampered_sha256)
    assert res_bad.verified_match is False
    assert res_bad.stage_f3_unlocked is False
    assert "BLOQUEADA" in res_bad.compliance_message


def test_sanitize_work_directory_nist800_88_and_certificate(tmp_path: Path) -> None:
    work_dir = tmp_path / "casos_f3" / "MP-2026-0099"
    work_dir.mkdir(parents=True)
    temp_file1 = work_dir / "extracted_db.sqlite"
    temp_file2 = work_dir / "sub" / "carved.jpg"
    temp_file2.parent.mkdir(parents=True)
    temp_file1.write_bytes(b"SENSITIVE_CHAT_DATA" * 100)
    temp_file2.write_bytes(b"\xff\xd8\xffPHOTO\xff\xd9")

    cert_path = tmp_path / "sanitizacion_f5" / "Acta_Sanitizacion.json"
    cert = sanitize_work_directory_nist800_88(
        target_dir=work_dir,
        case_number="MP-2026-0099",
        examiner="Perito Jull",
        cert_output_path=cert_path,
    )

    assert cert.files_zeroized_count == 2
    assert cert.bytes_zeroized_total > 0
    assert len(cert.certificate_sha256) == 64
    assert cert_path.is_file()
    assert not temp_file1.exists()
    assert not temp_file2.exists()


def test_vhdx_forensic_manager_scripts_and_layout(tmp_path: Path) -> None:
    layout = ForensicDriveLayout.for_root(tmp_path / "Z_sim")
    created_dirs = layout.ensure_directories()
    assert len(created_dirs) == 6
    assert layout.bin_iped.is_dir()
    assert layout.evidencias_f1_f2.is_dir()
    assert layout.sanitizacion_f5.is_dir()

    vhdx_file = tmp_path / "IPEDPY_Forensic_Lab.vhdx"
    create_script = VhdxForensicManager.generate_diskpart_create_script(
        vhdx_file, size_mb=2048, drive_letter="Z"
    )
    assert "create vdisk" in create_script
    assert "assign letter=Z" in create_script

    ro_mount_script = VhdxForensicManager.generate_diskpart_mount_script(
        vhdx_file, mode=VhdxMountMode.READ_ONLY, drive_letter="Z"
    )
    assert "attach vdisk readonly" in ro_mount_script

    dismount_script = VhdxForensicManager.generate_diskpart_dismount_script(vhdx_file)
    assert "detach vdisk" in dismount_script


def test_cli_fcco_commands(tmp_path: Path) -> None:
    runner = CliRunner()

    # 1. validate-imei
    r_imei = runner.invoke(app, ["validate-imei", "490154203237518"])
    assert r_imei.exit_code == 0

    # 2. verify-prcc
    ev = tmp_path / "sample.dd"
    ev.write_bytes(b"RAW_EVIDENCE_BYTES")
    digest = hashlib.sha256(b"RAW_EVIDENCE_BYTES").hexdigest()
    r_prcc = runner.invoke(app, ["verify-prcc", str(ev), digest])
    assert r_prcc.exit_code == 0
