"""
Matriz de Inteligencia Forense por Versión de Android (API 14 a API 36+ / Android 4.0 a Android 16+).
Permite adaptar automáticamente los métodos de extracción, rutas de bases de datos,
esquemas de cifrado (FDE vs FBE) y formatos de artefactos según el SDK del dispositivo.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class AndroidEncryptionScheme(StrEnum):
    UNENCRYPTED = "unencrypted_by_default"
    FDE = "full_disk_encryption"
    FBE_V1 = "file_based_encryption_v1"
    FBE_V2 = "file_based_encryption_v2"


class AdbBackupBehavior(StrEnum):
    FULL_SUPPORT = "full_support"
    RESTRICTED_KEY_VALUE = "restricted_key_value_and_opt_in"
    BLOCKED_TARGET_SDK_31 = "blocked_for_target_sdk_31_plus"


class UsageStatsFormat(StrEnum):
    UNSUPPORTED = "unsupported"
    LEGACY_XML = "legacy_xml"
    PROTOBUF_BINARY = "protobuf_binary"


@dataclass(frozen=True)
class AndroidVersionProfile:
    """Perfil técnico forense de una versión específica de Android."""

    sdk_int: int
    version_name: str
    codename: str
    encryption_scheme: AndroidEncryptionScheme
    adb_backup_status: AdbBackupBehavior
    usagestats_format: UsageStatsFormat
    wifi_config_path: str
    accounts_db_paths: tuple[str, ...]
    supports_scoped_storage: bool
    recommended_strategies: tuple[str, ...]


class AndroidVersionMatrix:
    """
    Motor de resolución de capacidades forenses para todas las versiones de Android.
    Cubre desde Android 4.0 (API 14) hasta Android 16+ (API 36+).
    """

    CODENAMES: dict[int, tuple[str, str]] = {
        14: ("4.0", "Ice Cream Sandwich"),
        15: ("4.0.3", "Ice Cream Sandwich"),
        16: ("4.1", "Jelly Bean"),
        17: ("4.2", "Jelly Bean"),
        18: ("4.3", "Jelly Bean"),
        19: ("4.4", "KitKat"),
        20: ("4.4W", "KitKat Wear"),
        21: ("5.0", "Lollipop"),
        22: ("5.1", "Lollipop"),
        23: ("6.0", "Marshmallow"),
        24: ("7.0", "Nougat"),
        25: ("7.1", "Nougat"),
        26: ("8.0", "Oreo"),
        27: ("8.1", "Oreo"),
        28: ("9.0", "Pie"),
        29: ("10.0", "Quince Tart / Android 10"),
        30: ("11.0", "Red Velvet Cake / Android 11"),
        31: ("12.0", "Snow Cone / Android 12"),
        32: ("12L", "Snow Cone v2 / Android 12L"),
        33: ("13.0", "Tiramisu / Android 13"),
        34: ("14.0", "Upside Down Cake / Android 14"),
        35: ("15.0", "Vanilla Ice Cream / Android 15"),
        36: ("16.0", "Baklava / Android 16"),
    }

    @classmethod
    def resolve_profile(cls, sdk_int: int) -> AndroidVersionProfile:
        """Devuelve el perfil forense exacto para cualquier nivel de API de Android."""
        if sdk_int < 14:
            sdk_int = 14

        ver_str, codename = cls.CODENAMES.get(sdk_int, (f"Android API {sdk_int}", "Modern Android"))

        # 1. Determinar esquema de cifrado por defecto
        if sdk_int <= 20:
            encryption = AndroidEncryptionScheme.UNENCRYPTED
        elif sdk_int <= 23:
            encryption = AndroidEncryptionScheme.FDE
        elif sdk_int <= 29:
            encryption = AndroidEncryptionScheme.FBE_V1
        else:
            encryption = AndroidEncryptionScheme.FBE_V2

        # 2. Determinar comportamiento de adb backup
        if sdk_int <= 22:
            adb_backup = AdbBackupBehavior.FULL_SUPPORT
        elif sdk_int <= 30:
            adb_backup = AdbBackupBehavior.RESTRICTED_KEY_VALUE
        else:
            adb_backup = AdbBackupBehavior.BLOCKED_TARGET_SDK_31

        # 3. Formato de UsageStats
        if sdk_int < 21:
            usagestats = UsageStatsFormat.UNSUPPORTED
        elif sdk_int <= 28:
            usagestats = UsageStatsFormat.LEGACY_XML
        else:
            usagestats = UsageStatsFormat.PROTOBUF_BINARY

        # 4. Ruta de configuración Wi-Fi
        if sdk_int <= 25:
            wifi_path = "/data/misc/wifi/wpa_supplicant.conf"
        elif sdk_int <= 29:
            wifi_path = "/data/misc/wifi/WifiConfigStore.xml"
        else:
            wifi_path = "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml"

        # 5. Rutas de bases de datos de cuentas (Separación CE/DE introducida en Android 7.0 Nougat API 24)
        accounts_paths: tuple[str, ...]
        if sdk_int <= 23:
            accounts_paths = ("/data/system/users/0/accounts.db",)
        else:
            accounts_paths = (
                "/data/system_ce/0/accounts_ce.db",
                "/data/system_de/0/accounts_de.db",
            )

        # 6. Scoped Storage (Android 10 API 29+)
        scoped_storage = sdk_int >= 29

        # 7. Estrategias de adquisición recomendadas en orden de prioridad
        strategies: tuple[str, ...]
        if sdk_int <= 23:
            strategies = (
                "adb_backup_ab_full",
                "content_providers_query",
                "shared_storage_tar_stream",
                "dumpsys_telemetry",
            )
        elif sdk_int <= 30:
            strategies = (
                "shared_storage_tar_stream",
                "content_providers_query",
                "adb_backup_ab_optin",
                "bugreportz_deep_telemetry",
                "dumpsys_telemetry",
            )
        else:
            strategies = (
                "shared_storage_tar_stream",
                "bugreportz_deep_telemetry",
                "dumpsys_notification_usagestats",
                "content_providers_query",
                "apk_packages_manifest_pull",
            )

        return AndroidVersionProfile(
            sdk_int=sdk_int,
            version_name=ver_str,
            codename=codename,
            encryption_scheme=encryption,
            adb_backup_status=adb_backup,
            usagestats_format=usagestats,
            wifi_config_path=wifi_path,
            accounts_db_paths=accounts_paths,
            supports_scoped_storage=scoped_storage,
            recommended_strategies=strategies,
        )
