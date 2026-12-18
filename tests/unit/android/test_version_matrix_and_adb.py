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

    from ipedpy.cli.main import app, create_android_datasource
    from ipedpy.datasource.archive import ArchiveDataSource
    from ipedpy.datasource.folder import FolderDataSource

    runner = CliRunner()
    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert "analyze" in help_result.stdout
    assert "search" in help_result.stdout
    assert "extract-usb" not in help_result.stdout
    assert "sanitize-f5" not in help_result.stdout
    assert "android-matrix" not in help_result.stdout

    raw_image = tmp_path / "userdata.img"
    raw_image.write_bytes(b"android-image")
    assert isinstance(create_android_datasource(raw_image), FolderDataSource)

    backup = tmp_path / "backup.tar"
    backup.write_bytes(b"")
    assert isinstance(create_android_datasource(backup), ArchiveDataSource)

    unrelated = tmp_path / "desktop.e01"
    unrelated.write_bytes(b"not an Android image")
    with pytest.raises(ValueError, match="Formato de evidencia Android no soportado"):
        create_android_datasource(unrelated)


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


def test_live_android_extractor_and_content_provider_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ipedpy.android.live_extractor import LiveAndroidExtractor
    from ipedpy.core.case import CaseInfo
    from ipedpy.datasource.archive import ArchiveDataSource
    from ipedpy.engine.pipeline import ForensicPipeline
    from ipedpy.index.search_engine import ForensicSearchIndex

    png_base = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + (1080).to_bytes(4, "big")
        + (2400).to_bytes(4, "big")
        + b"\x08\x06\x00\x00\x00"
    )
    # 3 capturas: Frame 1 y Frame 2 distintos, Frame 3 idéntico a Frame 2 (fin de scroll detectado)
    frames_seq = [
        png_base + (b"FRAME_1_" * 800),
        png_base + (b"FRAME_2_" * 800),
        png_base + (b"FRAME_2_" * 800),
    ]
    call_idx = {"screen": 0}

    def fake_live_run_safe(
        self: AdbForensicEngine,
        args: list[str],
        serial: str | None = None,
        timeout: int = 30,
        allow_intrusive: bool = False,
    ) -> bytes:
        cmd_str = " ".join(args)
        if "settings get global airplane_mode_on" in cmd_str:
            return b"1\n"
        if "cmd connectivity airplane-mode" in cmd_str:
            return b"enabled\n"
        if "screencap -p" in cmd_str:
            idx = min(call_idx["screen"], len(frames_seq) - 1)
            call_idx["screen"] += 1
            return frames_seq[idx]
        if "uiautomator dump /dev/tty" in cmd_str:
            return f'<?xml version="1.0"?><hierarchy><node index="{call_idx["screen"]}"/></hierarchy>'.encode()
        if "getprop" in cmd_str:
            return b"[ro.serialno]: [ZX1G42]\n[ro.product.manufacturer]: [Google]\n[ro.product.model]: [Pixel 9]\n[ro.build.version.release]: [15]\n[ro.build.version.sdk]: [35]\n"
        if "iphonesubinfo" in cmd_str:
            # IMEI válido Luhn: 490154203237518
            return b"Result: Parcel(0x00: 00000000 '4.9.0.1.5.4.2.0.3.2.3.7.5.1.8.')\n"
        if "content://sms/" in cmd_str:
            return "Row: 0 _id=101, address=+584129998877, date=1710000000000, type=1, read=1, body=Transferencia confirmada a bóveda offshore Suiza\n".encode()
        if "content://call_log/calls" in cmd_str:
            return b"Row: 0 _id=202, number=+584141112233, date=1710000500000, duration=320, type=1, name=Testigo Clave\n"
        if "content://com.android.contacts/data/phones/" in cmd_str:
            return b"Row: 0 _id=303, display_name=Fiscalia Superior, data1=+582125550000, account_name=perito@mp.gob\n"
        if "dumpsys notification" in cmd_str:
            return b"  NotificationRecord(0x1a2b: pkg=com.whatsapp user=UserHandle{0} id=1 tag=null importance=4)\n    extras={\n      android.title=String (Socio)\n      android.text=String (Borra el chat ahora)\n    }\n"
        return b""

    monkeypatch.setattr(AdbForensicEngine, "run_safe", fake_live_run_safe)

    out_tar = tmp_path / "Extraccion_USB_Caso01.tar"
    extractor = LiveAndroidExtractor()
    # Reiniciar contador de pantallas para que F1 tome index 0 y auto-scroll tome index 1, 2, 2
    frames_seq.insert(0, png_base + (b"F1_INIT_" * 800))

    report = extractor.extract_live_usb_to_tar(
        output_tar_path=out_tar,
        case_id="MP-2026-999",
        serial="ZX1G42",
        auto_airplane_mode=True,
        scroll_frames=5,
    )

    assert report.airplane_audit.airplane_mode_enabled is True
    assert report.imei_slot_1 == "490154203237518"
    assert report.imei_slot_1_luhn_valid is True
    # Auto-scroll debe haberse detenido en 2 cuadros al detectar que el 3ro era idéntico al 2do
    assert report.scrolling_frames_captured == 2
    assert out_tar.is_file()
    assert len(report.tar_summary.container_sha256) == 64

    # Procesar el contenedor .tar recién adquirido con ForensicPipeline y buscar en FTS5
    case_out = tmp_path / "case_out"
    pipeline = ForensicPipeline(
        case_info=CaseInfo(
            case_number="MP-2026-999",
            investigator="Perito",
            description="Test USB Live",
            output_dir=case_out,
        ),
        passphrase="Test-Passphrase-2026",
    )
    exec_res = pipeline.run(ArchiveDataSource(out_tar))
    assert exec_res.html_report_path.is_file()

    idx = ForensicSearchIndex(exec_res.index_db_path)
    try:
        hits_sms = idx.search("offshore")
        assert len(hits_sms) >= 1
        hits_contact = idx.search("Fiscalia")
        assert len(hits_contact) >= 1
    finally:
        idx.close()
