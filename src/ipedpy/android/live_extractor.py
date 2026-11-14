"""
Orquestador de Adquisición Forense USB en Vivo Todo-en-Uno (LiveAndroidExtractor).
Integra aislamiento radioeléctrico automático (Modo Avión + Screenshot SHA-256 en RAM),
extracción Dual-SIM IMEI (Binder Parcel + validación Luhn), consultas a Content Providers
sin instalar APKs, volcados especiales (dumpsys) y captura secuencial con Auto-Scroll en RAM
hacia un único contenedor POSIX PAX TAR sellado con Hash Génesis SHA-256 (Fase F1 PRCC).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from ipedpy.android.adb_engine import (
    AdbForensicEngine,
    AirplaneModeAudit,
    AndroidDeviceIdentity,
)
from ipedpy.android.tar_container import ForensicTarBuilder, TarBuildSummary
from ipedpy.core.exceptions import IPEDException
from ipedpy.windows.vhdx_manager import validate_imei_luhn


@dataclass(frozen=True)
class ScrollScreenshotFrame:
    """Cuadro individual de captura secuencial con Auto-Scroll adquirido 100% en RAM."""

    frame_index: int
    png_bytes: bytes
    png_sha256: str
    width: int
    height: int
    ui_xml_bytes: bytes | None
    ui_xml_sha256: str | None


@dataclass(frozen=True)
class LiveExtractionReport:
    """Reporte y Certificado de Hash Génesis de una adquisición USB en vivo (Fase F1)."""

    case_id: str
    device_identity: AndroidDeviceIdentity
    imei_slot_1: str | None
    imei_slot_1_luhn_valid: bool
    imei_slot_2: str | None
    imei_slot_2_luhn_valid: bool
    airplane_audit: AirplaneModeAudit
    tar_summary: TarBuildSummary
    scrolling_frames_captured: int
    timestamp_utc: str


class LiveAndroidExtractor:
    """
    Motor de adquisición USB en vivo que consolida las mejores técnicas de JullForensics
    y AvillaForensics eliminando la contaminación de '/sdcard/' y '/data/'.
    """

    CONTENT_PROVIDER_TARGETS: tuple[tuple[str, str], ...] = (
        ("content_providers/content_sms.txt", "content://sms/"),
        ("content_providers/content_call_log.txt", "content://call_log/calls"),
        (
            "content_providers/content_contacts.txt",
            "content://com.android.contacts/data/phones/",
        ),
    )

    SPECIAL_DUMPSYS_TARGETS: tuple[tuple[str, list[str]], ...] = (
        ("dumpsys/dumpsys_notification.txt", ["shell", "dumpsys", "notification", "--noredact"]),
        ("dumpsys/dumpsys_usagestats.txt", ["shell", "dumpsys", "usagestats"]),
        ("dumpsys/dumpsys_wifi.txt", ["shell", "dumpsys", "wifi"]),
        ("dumpsys/dumpsys_account.txt", ["shell", "dumpsys", "account"]),
        ("dumpsys/dumpsys_package.txt", ["shell", "dumpsys", "package"]),
    )

    def __init__(self, adb_engine: AdbForensicEngine | None = None) -> None:
        self.adb = adb_engine or AdbForensicEngine()

    def capture_scrolling_screens(
        self,
        serial: str | None = None,
        max_frames: int = 10,
        swipe_coords: tuple[int, int, int, int] = (540, 1600, 540, 400),
    ) -> list[ScrollScreenshotFrame]:
        """
        Captura secuencialmente pantallas y jerarquía XML en RAM avanzando con swipe vertical.
        Se detiene automáticamente si dos cuadros consecutivos tienen el mismo SHA-256
        (detección de fin de conversación/pantalla), sin escribir archivos en '/sdcard/'.
        """
        frames: list[ScrollScreenshotFrame] = []
        prev_png_hash: str | None = None
        prev_xml_hash: str | None = None
        x1, y1, x2, y2 = swipe_coords

        for idx in range(1, max_frames + 1):
            png_raw = self.adb.run_safe(["exec-out", "screencap", "-p"], serial=serial)
            shot = self.adb.parse_png_screenshot(png_raw)

            xml_bytes: bytes | None = None
            xml_hash: str | None = None
            try:
                raw_xml = self.adb.run_safe(
                    ["exec-out", "uiautomator", "dump", "/dev/tty"],
                    serial=serial,
                )
                if b"<hierarchy" in raw_xml:
                    xml_bytes = raw_xml
                    xml_hash = hashlib.sha256(raw_xml).hexdigest()
            except IPEDException:
                pass

            # Detener auto-scroll si la pantalla ya no desplazó más contenido
            if prev_png_hash == shot.sha256 or (xml_hash is not None and prev_xml_hash == xml_hash):
                break

            frames.append(
                ScrollScreenshotFrame(
                    frame_index=idx,
                    png_bytes=shot.png_bytes,
                    png_sha256=shot.sha256,
                    width=shot.width,
                    height=shot.height,
                    ui_xml_bytes=xml_bytes,
                    ui_xml_sha256=xml_hash,
                )
            )
            prev_png_hash = shot.sha256
            prev_xml_hash = xml_hash

            if idx < max_frames:
                try:
                    self.adb.run_safe(
                        [
                            "shell",
                            "input",
                            "swipe",
                            str(x1),
                            str(y1),
                            str(x2),
                            str(y2),
                            "350",
                        ],
                        serial=serial,
                        allow_intrusive=True,
                    )
                except IPEDException:
                    break

        return frames

    def extract_live_usb_to_tar(
        self,
        output_tar_path: Path,
        case_id: str,
        serial: str | None = None,
        auto_airplane_mode: bool = True,
        scroll_frames: int = 0,
    ) -> LiveExtractionReport:
        """
        Ejecuta la adquisición USB completa de Fase F1 empaquetando todos los artefactos
        en un único contenedor POSIX PAX '.tar' con su sidecar '.tar.sha256'.
        """
        tar_builder = ForensicTarBuilder(output_tar_path=output_tar_path, case_id=case_id)

        # 1. Aislamiento Radioeléctrico (Modo Avión Automático + Prueba Visual en RAM)
        with TemporaryDirectory() as tmp_rf_dir:
            rf_path = Path(tmp_rf_dir)
            airplane_audit = self.adb.verify_or_enable_airplane_mode(
                output_dir=rf_path,
                serial=serial,
                auto_enable=auto_airplane_mode,
                capture_screenshot_proof=True,
                expand_quick_settings=True,
            )
            for f_item in sorted(rf_path.iterdir()):
                if f_item.is_file():
                    tar_builder.add_bytes(f"f1_isolation/{f_item.name}", f_item.read_bytes())

        # 2. Identidad del Dispositivo (getprop) + Extracción Dual-SIM IMEI 1 & 2 (Binder Parcel)
        raw_getprop = self.adb.run_safe(["shell", "getprop"], serial=serial).decode(
            "utf-8", errors="replace"
        )
        tar_builder.add_bytes("device_info/getprop.txt", raw_getprop.encode("utf-8"))
        identity = self.adb.parse_getprop_output(raw_getprop, fallback_serial=serial or "USB_DEV")

        imei_1: str | None = None
        imei_2: str | None = None
        try:
            parcel_1 = self.adb.run_safe(
                ["shell", "service", "call", "iphonesubinfo", "1"], serial=serial
            ).decode("utf-8", errors="replace")
            imei_1 = self.adb.parse_iphonesubinfo_imei(parcel_1)
        except IPEDException:
            pass

        try:
            parcel_2 = self.adb.run_safe(
                ["shell", "service", "call", "iphonesubinfo", "4", "i32", "1"], serial=serial
            ).decode("utf-8", errors="replace")
            imei_2 = self.adb.parse_iphonesubinfo_imei(parcel_2)
        except IPEDException:
            pass

        imei_1_valid = validate_imei_luhn(imei_1) if imei_1 else False
        imei_2_valid = validate_imei_luhn(imei_2) if imei_2 else False

        identity_manifest = {
            "serial": identity.serial,
            "manufacturer": identity.manufacturer,
            "model": identity.model,
            "brand": identity.brand,
            "android_version": identity.android_version,
            "sdk_int": identity.sdk_int,
            "security_patch": identity.security_patch,
            "build_fingerprint": identity.build_fingerprint,
            "crypto_state": identity.crypto_state,
            "crypto_type": identity.crypto_type,
            "imei_slot_1": imei_1,
            "imei_slot_1_luhn_valid": imei_1_valid,
            "imei_slot_2": imei_2,
            "imei_slot_2_luhn_valid": imei_2_valid,
            "airplane_mode_audit": asdict(airplane_audit),
        }
        tar_builder.add_bytes(
            "device_info/device_identity.json",
            json.dumps(identity_manifest, indent=2, ensure_ascii=False).encode("utf-8"),
        )

        # 3. Extracción Lógica de Content Providers en RAM (SMS, Llamadas, Contactos)
        for arc_path, uri in self.CONTENT_PROVIDER_TARGETS:
            try:
                cp_bytes = self.adb.run_safe(
                    ["shell", "content", "query", "--uri", uri],
                    serial=serial,
                )
                if cp_bytes.strip():
                    tar_builder.add_bytes(arc_path, cp_bytes)
            except IPEDException:
                continue

        # 4. Volcado Especial de Subsistemas (Special Dumpsys)
        for arc_path, dump_cmd in self.SPECIAL_DUMPSYS_TARGETS:
            try:
                dump_bytes = self.adb.run_safe(dump_cmd, serial=serial, timeout=45)
                if dump_bytes.strip():
                    tar_builder.add_bytes(arc_path, dump_bytes)
            except IPEDException:
                continue

        # 5. Captura Secuencial con Auto-Scroll en RAM (opcional)
        captured_frames: list[ScrollScreenshotFrame] = []
        if scroll_frames > 0:
            captured_frames = self.capture_scrolling_screens(
                serial=serial, max_frames=scroll_frames
            )
            for frame in captured_frames:
                tar_builder.add_bytes(
                    f"scrolling_capture/frame_{frame.frame_index:03d}.png",
                    frame.png_bytes,
                )
                if frame.ui_xml_bytes is not None:
                    tar_builder.add_bytes(
                        f"scrolling_capture/frame_{frame.frame_index:03d}.xml",
                        frame.ui_xml_bytes,
                    )

        # 6. Cierre y Sellado SHA-256 del Contenedor POSIX PAX TAR
        tar_summary = tar_builder.finalize()

        return LiveExtractionReport(
            case_id=case_id,
            device_identity=identity,
            imei_slot_1=imei_1,
            imei_slot_1_luhn_valid=imei_1_valid,
            imei_slot_2=imei_2,
            imei_slot_2_luhn_valid=imei_2_valid,
            airplane_audit=airplane_audit,
            tar_summary=tar_summary,
            scrolling_frames_captured=len(captured_frames),
            timestamp_utc=datetime.now(UTC).isoformat(),
        )
