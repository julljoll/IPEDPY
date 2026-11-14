"""
Pruebas unitarias para la Matriz Forense Universal de Android (API 14 a 36+),
el motor de desempaquetado nativo .ab (AndroidBackupUnpacker) y el motor ADB seguro.
"""

import io
import zlib
from pathlib import Path

import pytest

from ipedpy.android.ab_unpacker import AndroidBackupUnpacker
from ipedpy.android.adb_engine import AdbCommandRisk, AdbForensicEngine
from ipedpy.android.version_matrix import (
    AdbBackupBehavior,
    AndroidEncryptionScheme,
    AndroidVersionMatrix,
    UsageStatsFormat,
)
from ipedpy.core.exceptions import CorruptedEvidenceException


def test_android_version_matrix_across_all_eras() -> None:
    # Era 1: Android 4.4 KitKat (API 19)
    p19 = AndroidVersionMatrix.resolve_profile(19)
    assert p19.version_name == "4.4"
    assert p19.encryption_scheme == AndroidEncryptionScheme.UNENCRYPTED
    assert p19.adb_backup_status == AdbBackupBehavior.FULL_SUPPORT
    assert p19.usagestats_format == UsageStatsFormat.UNSUPPORTED
    assert "wpa_supplicant.conf" in p19.wifi_config_path

    # Era 2: Android 8.0 Oreo (API 26)
    p26 = AndroidVersionMatrix.resolve_profile(26)
    assert p26.encryption_scheme == AndroidEncryptionScheme.FBE_V1
    assert p26.usagestats_format == UsageStatsFormat.LEGACY_XML
    assert len(p26.accounts_db_paths) == 2
    assert "WifiConfigStore.xml" in p26.wifi_config_path

    # Era 3: Android 11 (API 30)
    p30 = AndroidVersionMatrix.resolve_profile(30)
    assert p30.encryption_scheme == AndroidEncryptionScheme.FBE_V2
    assert p30.usagestats_format == UsageStatsFormat.PROTOBUF_BINARY
    assert p30.supports_scoped_storage is True

    # Era 4: Android 14, 15 y 16 (API 34, 35, 36)
    p35 = AndroidVersionMatrix.resolve_profile(35)
    assert p35.version_name == "15.0"
    assert p35.adb_backup_status == AdbBackupBehavior.BLOCKED_TARGET_SDK_31
    assert "com.android.wifi/WifiConfigStore.xml" in p35.wifi_config_path

    p36 = AndroidVersionMatrix.resolve_profile(36)
    assert p36.version_name == "16.0"


def test_android_backup_unpacker_unencrypted_zlib(tmp_path: Path) -> None:
    mock_tar_content = b"USTAR_MOCK_PAYLOAD_CONTENT_1234567890" * 10
    compressed_payload = zlib.compress(mock_tar_content)

    ab_bytes = b"ANDROID BACKUP\n5\n1\nnone\n" + compressed_payload
    ab_file = tmp_path / "backup.ab"
    out_tar = tmp_path / "unpacked.tar"
    ab_file.write_bytes(ab_bytes)

    sha256_hex, header = AndroidBackupUnpacker.unpack_file(ab_file, out_tar)

    assert header.version == 5
    assert header.is_compressed is True
    assert header.encryption == "none"
    assert out_tar.read_bytes() == mock_tar_content
    assert len(sha256_hex) == 64


def test_android_backup_unpacker_invalid_magic() -> None:
    bad_stream = io.BytesIO(b"NOT_AN_ANDROID_BACKUP\n1\n1\nnone\n")
    with pytest.raises(CorruptedEvidenceException):
        AndroidBackupUnpacker.unpack_to_tar_bytes(bad_stream)


def test_adb_forensic_engine_command_classification() -> None:
    assert AdbForensicEngine.classify_command(["devices", "-l"]) == AdbCommandRisk.HOST
    assert AdbForensicEngine.classify_command(["shell", "getprop"]) == AdbCommandRisk.READ
    assert AdbForensicEngine.classify_command(["pull", "/sdcard/DCIM"]) == AdbCommandRisk.READ_HEAVY
    assert (
        AdbForensicEngine.classify_command(["shell", "input", "swipe", "100", "500", "100", "100"])
        == AdbCommandRisk.INTRUSIVE
    )
    assert AdbForensicEngine.classify_command(["reboot", "bootloader"]) == AdbCommandRisk.FORBIDDEN
    assert (
        AdbForensicEngine.classify_command(["shell", "rm -rf /sdcard/*"])
        == AdbCommandRisk.FORBIDDEN
    )


def test_adb_parse_getprop_and_png_screenshot() -> None:
    sample_getprop = """
[ro.serialno]: [R58M998877Z]
[ro.product.manufacturer]: [Samsung]
[ro.product.model]: [SM-S928B]
[ro.product.brand]: [samsung]
[ro.build.version.release]: [14]
[ro.build.version.sdk]: [34]
[ro.build.version.security_patch]: [2026-10-01]
[ro.build.fingerprint]: [samsung/e3qxxx/SM-S928B:14/UP1A/S928BXXU:user/release-keys]
[ro.crypto.state]: [encrypted]
[ro.crypto.type]: [file]
"""
    identity = AdbForensicEngine.parse_getprop_output(sample_getprop)
    assert identity.serial == "R58M998877Z"
    assert identity.manufacturer == "Samsung"
    assert identity.model == "SM-S928B"
    assert identity.sdk_int == 34
    assert identity.version_profile.encryption_scheme == AndroidEncryptionScheme.FBE_V2

    # Cabecera PNG sintética con ancho=1080, alto=2400
    png_header = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + (1080).to_bytes(4, "big")
        + (2400).to_bytes(4, "big")
        + b"\x08\x06\x00\x00\x00"
    )
    shot = AdbForensicEngine.parse_png_screenshot(png_header)
    assert shot.width == 1080
    assert shot.height == 2400
    assert len(shot.sha256) == 64
    assert shot.flag_secure_suspected is True


def test_cli_commands(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from ipedpy.cli.main import app

    runner = CliRunner()
    res_matrix = runner.invoke(app, ["android-matrix", "--sdk", "34"])
    assert res_matrix.exit_code == 0
    assert "Android 14.0" in res_matrix.stdout

    sample_file = tmp_path / "evidence.bin"
    sample_file.write_bytes(b"abc")
    res_hash = runner.invoke(app, ["hash", str(sample_file)])
    assert res_hash.exit_code == 0
    assert "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in res_hash.stdout


def test_airplane_mode_auto_activation_and_ram_screenshot_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Prueba de parser de Parcel IMEI (técnica service call iphonesubinfo de AvillaForensics)
    sample_parcel = """
Result: Parcel(
  0x00000000: 00000000 0000000f 00350033 00390038 '........3.5.8.9.'
  0x00000010: 00300031 00320030 00340033 00360035 '1.0.0.2.3.4.5.6.'
  0x00000020: 00380037 00000034                   '7.8.4...        ')
"""
    imei = AdbForensicEngine.parse_iphonesubinfo_imei(sample_parcel)
    assert imei == "358910023456784"

    # 2. Clasificación de riesgo para comandos de aislamiento RF
    assert (
        AdbForensicEngine.classify_command(
            ["shell", "cmd", "connectivity", "airplane-mode", "enable"]
        )
        == AdbCommandRisk.INTRUSIVE
    )
    assert (
        AdbForensicEngine.classify_command(
            ["shell", "settings", "get", "global", "airplane_mode_on"]
        )
        == AdbCommandRisk.READ
    )

    # 3. Simulación de dispositivo conectado con Modo Avión APAGADO ('0') que se activa automáticamente
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + (1080).to_bytes(4, "big")
        + (2400).to_bytes(4, "big")
        + b"\x08\x06\x00\x00\x00"
        + (b"A" * 6000)
    )
    state = {"airplane": "0"}

    def fake_run_safe(
        self: AdbForensicEngine,
        args: list[str],
        serial: str | None = None,
        timeout: int = 30,
        allow_intrusive: bool = False,
    ) -> bytes:
        cmd_str = " ".join(args)
        if "settings get global airplane_mode_on" in cmd_str:
            return f"{state['airplane']}\n".encode()
        if "cmd connectivity airplane-mode enable" in cmd_str:
            assert allow_intrusive is True
            state["airplane"] = "1"
            return b""
        if "cmd connectivity airplane-mode" in cmd_str:
            return b"disabled\n" if state["airplane"] == "0" else b"enabled\n"
        if "screencap -p" in cmd_str:
            return png_bytes
        if "uiautomator dump /dev/tty" in cmd_str:
            return b'<?xml version="1.0" encoding="UTF-8"?><hierarchy rotation="0"><node text="Modo Avion"/></hierarchy>'
        return b""

    monkeypatch.setattr(AdbForensicEngine, "run_safe", fake_run_safe)
    engine = AdbForensicEngine()
    audit = engine.verify_or_enable_airplane_mode(
        output_dir=tmp_path,
        serial="R58M998877Z",
        auto_enable=True,
        capture_screenshot_proof=True,
        expand_quick_settings=True,
    )

    assert audit.airplane_mode_enabled is True
    assert audit.auto_activated_by_examiner is True
    assert audit.screenshot_path is not None
    assert Path(audit.screenshot_path).is_file()
    assert audit.screenshot_sha256 is not None and len(audit.screenshot_sha256) == 64
    assert audit.ui_hierarchy_xml_sha256 is not None and len(audit.ui_hierarchy_xml_sha256) == 64
    assert (tmp_path / "F1_RF_Isolation_Audit_R58M998877Z.json").is_file()
