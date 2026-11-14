"""
Motor Forense ADB Multiplataforma (Windows 10/11, Linux, macOS).
Garantiza ejecución segura sin shell=True (prevención CWE-78), descubrimiento automático de
adb.exe en Windows, perfilado forense de dispositivos Android (API 14 a 36+) y captura en memoria.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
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
        2. Directorio aprovisionado en Windows (%LOCALAPPDATA%\\IPEDPY\\platform-tools\\adb.exe)
        3. Carpeta local tools/platform-tools/
        4. PATH del sistema operativo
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
            for intr in ("settings put", "input swipe", "input tap", "input keyevent", "am start"):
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
