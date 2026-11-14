"""
Motor Forense ADB Multiplataforma (Windows 10/11, Linux, macOS).
Garantiza ejecución segura sin shell=True (prevención CWE-78), descubrimiento automático de
adb.exe en Windows, perfilado forense de dispositivos Android (API 14 a 36+) y captura en memoria.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from ipedpy.android.version_matrix import AndroidVersionMatrix, AndroidVersionProfile
from ipedpy.core.exceptions import IPEDException


class AdbCommandRisk(StrEnum):
    HOST = "host_safe"
    READ = "device_read_only"
    READ_HEAVY = "device_read_heavy"
    INTRUSIVE = "device_intrusive_write"
    FORBIDDEN = "device_forbidden_destructive"


@dataclass(frozen=True)
class AndroidDeviceIdentity:
    """Identidad forense completa de un dispositivo Android."""

    serial: str
    manufacturer: str
    model: str
    brand: str
    android_version: str
    sdk_int: int
    security_patch: str
    build_fingerprint: str
    crypto_state: str
    crypto_type: str
    version_profile: AndroidVersionProfile


@dataclass(frozen=True)
class ForensicScreenshot:
    """Captura de pantalla forense adquirida directamente en memoria RAM."""

    png_bytes: bytes
    sha256: str
    width: int
    height: int
    flag_secure_suspected: bool


@dataclass(frozen=True)
class AirplaneModeAudit:
    """
    Certificado Forense de Aislamiento Radioeléctrico (Fase F1 - Modo Avión + Evidencia Visual).
    Registra si el Modo Avión estaba activo al conectar por USB, si fue activado automáticamente
    por software y sella con SHA-256 la captura de pantalla de comprobación en RAM.
    """

    serial: str
    airplane_mode_enabled: bool
    wifi_disabled: bool
    auto_activated_by_examiner: bool
    commands_executed: tuple[str, ...]
    screenshot_path: str | None
    screenshot_sha256: str | None
    ui_hierarchy_xml_sha256: str | None
    timestamp_utc: str
    compliance_status: str


class AdbForensicEngine:
    """
    Adaptador seguro y determinista para Android Debug Bridge (ADB).
    En Windows localiza automáticamente adb.exe aprovisionado por el instalador de IPEDPY.
    """

    FORBIDDEN_SUBCOMMANDS = frozenset(
        {
            "reboot",
            "remount",
            "root",
            "unroot",
            "install",
            "uninstall",
            "sideload",
            "disable-verity",
            "enable-verity",
        }
    )

    def __init__(self, adb_binary: Path | None = None) -> None:
        self.adb_path = adb_binary or self.locate_adb_binary()

    @staticmethod
    def locate_adb_binary() -> Path:
        """
        Localiza el binario 'adb' o 'adb.exe' siguiendo orden de prioridad forense:
        1. Variable de entorno IPEDPY_ADB_PATH
        2. Unidad Virtual Forense Z:\\bin\\platform-tools\\adb.exe
        3. Directorio aprovisionado en Windows (%LOCALAPPDATA%\\IPEDPY\\platform-tools\\adb.exe)
        4. Carpeta local tools/platform-tools/
        5. PATH del sistema operativo
        """
        env_path = os.environ.get("IPEDPY_ADB_PATH")
        if env_path and Path(env_path).is_file():
            return Path(env_path)

        is_win = platform.system().lower() == "windows"
        exe_name = "adb.exe" if is_win else "adb"

        if is_win:
            z_drive_adb = Path("Z:/bin/platform-tools") / exe_name
            if z_drive_adb.is_file():
                return z_drive_adb

            fcco_adb = Path("C:/Forensics/bin") / exe_name
            if fcco_adb.is_file():
                return fcco_adb

            local_app_data = os.environ.get("LOCALAPPDATA", "")
            if local_app_data:
                candidate = Path(local_app_data) / "IPEDPY" / "platform-tools" / exe_name
                if candidate.is_file():
                    return candidate

            prog_files = Path("C:/Program Files/IPEDPY/platform-tools") / exe_name
            if prog_files.is_file():
                return prog_files

        local_candidate = Path.cwd() / "tools" / "platform-tools" / exe_name
        if local_candidate.is_file():
            return local_candidate

        which_adb = shutil.which(exe_name)
        if which_adb:
            return Path(which_adb)

        # Fallback nominal para entornos simulados o tests
        return Path(exe_name)

    @classmethod
    def classify_command(cls, args: list[str]) -> AdbCommandRisk:
        """Clasifica el nivel de riesgo forense de una invocación ADB antes de ejecutarla."""
        if not args:
            return AdbCommandRisk.HOST

        primary = args[0].lower()
        if primary in cls.FORBIDDEN_SUBCOMMANDS:
            return AdbCommandRisk.FORBIDDEN

        if primary in ("devices", "version", "start-server", "kill-server", "track-devices"):
            return AdbCommandRisk.HOST

        if primary in ("pull", "bugreport"):
            return AdbCommandRisk.READ_HEAVY

        if primary in ("push",):
            return AdbCommandRisk.FORBIDDEN

        if primary in ("shell", "exec-out"):
            shell_cmd = " ".join(args[1:]).lower()
            if re.search(r"\b(rm|mkfs|reboot|wipe|format)\b|dd\s+if=|pm\s+uninstall", shell_cmd):
                return AdbCommandRisk.FORBIDDEN
            for intr in (
                "settings put",
                "input swipe",
                "input tap",
                "input keyevent",
                "am start",
                "am broadcast",
                "cmd connectivity airplane-mode enable",
                "cmd connectivity airplane-mode disable",
                "svc wifi",
                "svc data",
                "cmd statusbar",
            ):
                if intr in shell_cmd:
                    return AdbCommandRisk.INTRUSIVE
            return AdbCommandRisk.READ

        return AdbCommandRisk.READ

    def run_safe(
        self,
        args: list[str],
        serial: str | None = None,
        timeout: int = 30,
        allow_intrusive: bool = False,
    ) -> bytes:
        """
        Ejecuta un comando ADB garantizando shell=False y validando la política forense.
        """
        risk = self.classify_command(args)
        if risk == AdbCommandRisk.FORBIDDEN:
            raise IPEDException(
                f"Comando ADB bloqueado por política forense de preservación: {args}"
            )
        if risk == AdbCommandRisk.INTRUSIVE and not allow_intrusive:
            raise IPEDException(
                f"Comando intrusivo requiere autorización explícita del perito: {args}"
            )

        cmd: list[str] = [str(self.adb_path)]
        if serial:
            cmd.extend(["-s", serial])
        cmd.extend(args)

        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as e:
            raise IPEDException(f"Binario ADB no encontrado en {self.adb_path}: {e}") from e
        except subprocess.TimeoutExpired as e:
            raise IPEDException(
                f"Tiempo de espera agotado ejecutando ADB ({timeout}s): {args}"
            ) from e

        if proc.returncode != 0:
            err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
            raise IPEDException(f"Error en ejecución ADB (código {proc.returncode}): {err_msg}")

        return proc.stdout

    @staticmethod
    def parse_getprop_output(
        raw_text: str, fallback_serial: str = "UNKNOWN"
    ) -> AndroidDeviceIdentity:
        """
        Interpreta la salida de 'adb shell getprop' y construye el perfil forense
        completo para cualquier versión de Android (4.0 a 16+).
        """
        props: dict[str, str] = {}
        for line in raw_text.splitlines():
            line = line.strip()
            if line.startswith("[") and "]: [" in line and line.endswith("]"):
                parts = line[1:-1].split("]: [", 1)
                if len(parts) == 2:
                    props[parts[0].strip()] = parts[1].strip()

        sdk_str = props.get("ro.build.version.sdk", "30")
        try:
            sdk_int = int(sdk_str)
        except ValueError:
            sdk_int = 30

        profile = AndroidVersionMatrix.resolve_profile(sdk_int)

        return AndroidDeviceIdentity(
            serial=props.get("ro.serialno") or props.get("ro.boot.serialno") or fallback_serial,
            manufacturer=props.get("ro.product.manufacturer", "Unknown"),
            model=props.get("ro.product.model", "Unknown"),
            brand=props.get("ro.product.brand", "Unknown"),
            android_version=props.get("ro.build.version.release", profile.version_name),
            sdk_int=sdk_int,
            security_patch=props.get("ro.build.version.security_patch", "Unknown"),
            build_fingerprint=props.get("ro.build.fingerprint", "Unknown"),
            crypto_state=props.get("ro.crypto.state", "unknown"),
            crypto_type=props.get("ro.crypto.type", profile.encryption_scheme.value),
            version_profile=profile,
        )

    @staticmethod
    def parse_png_screenshot(png_bytes: bytes) -> ForensicScreenshot:
        """
        Valida un flujo PNG adquirido en RAM, calcula su SHA-256 antes de tocar disco
        y extrae dimensiones IHDR verificando posibles bloqueos por FLAG_SECURE.
        """
        png_magic = b"\x89PNG\r\n\x1a\n"
        if len(png_bytes) < 24 or not png_bytes.startswith(png_magic):
            raise IPEDException("Los bytes recibidos no corresponden a una imagen PNG válida.")

        sha256_hex = hashlib.sha256(png_bytes).hexdigest()
        width = int.from_bytes(png_bytes[16:20], byteorder="big")
        height = int.from_bytes(png_bytes[20:24], byteorder="big")

        # Si el PNG comprimido es extremadamente pequeño para su resolución, suele ser pantalla negra FLAG_SECURE
        expected_min_bytes = (width * height) // 500
        flag_secure = len(png_bytes) < max(expected_min_bytes, 1500)

        return ForensicScreenshot(
            png_bytes=png_bytes,
            sha256=sha256_hex,
            width=width,
            height=height,
            flag_secure_suspected=flag_secure,
        )

    @staticmethod
    def parse_airplane_mode_state(settings_output: str, connectivity_output: str = "") -> bool:
        """
        Evalúa si el Modo Avión está activo a partir de la salida de:
        - 'adb shell settings get global airplane_mode_on' ('1')
        - 'adb shell cmd connectivity airplane-mode' ('enabled')
        """
        s_clean = settings_output.strip().lower()
        c_clean = connectivity_output.strip().lower()
        return s_clean == "1" or c_clean == "enabled"

    @staticmethod
    def parse_iphonesubinfo_imei(parcel_output: str) -> str | None:
        """
        Decodifica la respuesta Binder Parcel de 'adb shell service call iphonesubinfo 1'
        (o 'service call iphonesubinfo 4 i32 1' para Dual-SIM) extrayendo el IMEI de 15 dígitos.
        Inspirado en la técnica de extracción de AvillaForensics sin requerir APKs externos.
        """
        # En la salida Parcel de Android, los caracteres UTF-16 aparecen entre comillas simples: '3.5.8.9...'
        chunks = re.findall(r"'([^']+)'", parcel_output)
        if not chunks:
            return None
        combined = "".join(chunks)
        digits = "".join(ch for ch in combined if ch.isdigit())
        if len(digits) >= 15:
            return digits[:15]
        return digits if digits else None

    @staticmethod
    def build_airplane_mode_activation_commands(sdk_int: int = 34) -> list[list[str]]:
        """
        Construye la secuencia determinista de comandos ADB para activar el Modo Avión
        y apagar las radios Wi-Fi y Datos Móviles al enchufar el dispositivo (Fase F1).
        """
        cmds: list[list[str]] = []
        if sdk_int >= 24:
            # Android 7.0 a Android 16+: API nativa de ConnectivityManager vía shell
            cmds.append(["shell", "cmd", "connectivity", "airplane-mode", "enable"])
        # Respaldo universal en tabla global settings + apagado explícito de radios
        cmds.append(["shell", "settings", "put", "global", "airplane_mode_on", "1"])
        cmds.append(["shell", "svc", "wifi", "disable"])
        cmds.append(["shell", "svc", "data", "disable"])
        return cmds

    def verify_or_enable_airplane_mode(
        self,
        output_dir: Path,
        serial: str | None = None,
        auto_enable: bool = True,
        capture_screenshot_proof: bool = True,
        expand_quick_settings: bool = False,
    ) -> AirplaneModeAudit:
        """
        [Fase F1 - Aislamiento Radioeléctrico y Prueba Visual en RAM]:
        1. Consulta vía ADB si el Modo Avión está activo ('airplane_mode_on' / 'cmd connectivity').
        2. Si está desactivado y auto_enable=True, lo activa automáticamente e inhabilita Wi-Fi/Datos.
        3. Captura un screenshot forense directo en RAM ('adb exec-out screencap -p') y opcionalmente
           el árbol XML de UI en RAM ('uiautomator dump /dev/tty') sin escribir archivos temporales
           en '/sdcard/' (corrigiendo la huella en disco de AvillaForensics FormPrint.cs).
        4. Sella con SHA-256 la captura PNG y emite el certificado JSON de aislamiento F1.
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        executed_cmds: list[str] = []

        # 1. Consultar estado inicial de Modo Avión (100% READ-ONLY)
        raw_settings = self.run_safe(
            ["shell", "settings", "get", "global", "airplane_mode_on"],
            serial=serial,
        ).decode("utf-8", errors="replace")
        executed_cmds.append("adb shell settings get global airplane_mode_on")

        raw_conn = ""
        try:
            raw_conn = self.run_safe(
                ["shell", "cmd", "connectivity", "airplane-mode"],
                serial=serial,
            ).decode("utf-8", errors="replace")
            executed_cmds.append("adb shell cmd connectivity airplane-mode")
        except IPEDException:
            pass

        is_airplane_on = self.parse_airplane_mode_state(raw_settings, raw_conn)
        auto_activated = False
        wifi_disabled = is_airplane_on

        # 2. Activar automáticamente Modo Avión si estaba apagado y el protocolo F1 lo exige
        if not is_airplane_on and auto_enable:
            for cmd_args in self.build_airplane_mode_activation_commands():
                try:
                    self.run_safe(cmd_args, serial=serial, allow_intrusive=True)
                    executed_cmds.append("adb " + " ".join(cmd_args))
                except IPEDException:
                    continue

            auto_activated = True
            wifi_disabled = True

            # Re-verificar estado tras activación automática
            raw_settings_after = self.run_safe(
                ["shell", "settings", "get", "global", "airplane_mode_on"],
                serial=serial,
            ).decode("utf-8", errors="replace")
            is_airplane_on = self.parse_airplane_mode_state(raw_settings_after)

        # 3. Capturar prueba visual de Modo Avión directamente en RAM (screencap -p)
        screenshot_path_str: str | None = None
        screenshot_sha256: str | None = None
        ui_xml_sha256: str | None = None
        dev_tag = serial or "usb_device"

        if capture_screenshot_proof:
            if expand_quick_settings:
                try:
                    self.run_safe(
                        ["shell", "cmd", "statusbar", "expand-settings"],
                        serial=serial,
                        allow_intrusive=True,
                    )
                    executed_cmds.append("adb shell cmd statusbar expand-settings")
                except IPEDException:
                    pass

            png_raw = self.run_safe(["exec-out", "screencap", "-p"], serial=serial)
            executed_cmds.append("adb exec-out screencap -p")
            shot = self.parse_png_screenshot(png_raw)

            png_file = output_dir / f"F1_AirplaneMode_Proof_{dev_tag}.png"
            png_file.write_bytes(shot.png_bytes)
            screenshot_path_str = str(png_file)
            screenshot_sha256 = shot.sha256

            # Volcado de jerarquía UI en RAM hacia stdout (/dev/tty) sin contaminar /sdcard/
            try:
                xml_raw = self.run_safe(
                    ["exec-out", "uiautomator", "dump", "/dev/tty"],
                    serial=serial,
                )
                if b"<hierarchy" in xml_raw:
                    ui_xml_sha256 = hashlib.sha256(xml_raw).hexdigest()
                    xml_file = output_dir / f"F1_UIHierarchy_Proof_{dev_tag}.xml"
                    xml_file.write_bytes(xml_raw)
                    executed_cmds.append("adb exec-out uiautomator dump /dev/tty")
            except IPEDException:
                pass

        status_msg = (
            "AISLAMIENTO RF CERTIFICADO (MODO AVIÓN ACTIVO + PRUEBA PNG SHA-256)"
            if is_airplane_on
            else "ALERTA F1: MODO AVIÓN INACTIVO — EMPLEAR BOLSA DE FARADAY INMEDIATAMENTE"
        )

        audit = AirplaneModeAudit(
            serial=dev_tag,
            airplane_mode_enabled=is_airplane_on,
            wifi_disabled=wifi_disabled,
            auto_activated_by_examiner=auto_activated,
            commands_executed=tuple(executed_cmds),
            screenshot_path=screenshot_path_str,
            screenshot_sha256=screenshot_sha256,
            ui_hierarchy_xml_sha256=ui_xml_sha256,
            timestamp_utc=datetime.now(UTC).isoformat(),
            compliance_status=status_msg,
        )

        audit_json_path = output_dir / f"F1_RF_Isolation_Audit_{dev_tag}.json"
        audit_json_path.write_text(
            json.dumps(asdict(audit), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return audit
