"""
Suite especializada de adquisición, desempaquetado y perfilado forense de Android (API 14 a API 36+).
"""

from ipedpy.android.ab_unpacker import AndroidBackupHeader, AndroidBackupUnpacker
from ipedpy.android.adb_engine import (
    AdbCommandRisk,
    AdbForensicEngine,
    AndroidDeviceIdentity,
    ForensicScreenshot,
)
from ipedpy.android.version_matrix import (
    AdbBackupBehavior,
    AndroidEncryptionScheme,
    AndroidVersionMatrix,
    AndroidVersionProfile,
    UsageStatsFormat,
)

__all__ = [
    "AdbBackupBehavior",
    "AdbCommandRisk",
    "AdbForensicEngine",
    "AndroidBackupHeader",
    "AndroidBackupUnpacker",
    "AndroidDeviceIdentity",
    "AndroidEncryptionScheme",
    "AndroidVersionMatrix",
    "AndroidVersionProfile",
    "ForensicScreenshot",
    "UsageStatsFormat",
]
