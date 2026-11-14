"""
Extractor Forense de Ejecución de Aplicaciones Android (UsageStats).
Soporta archivos XML nativos (Android 5.0 Lollipop a Android 9.0 Pie) y volcados
de telemetría 'dumpsys usagestats' (Android 10 a Android 16+).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime


@dataclass(frozen=True)
class AppUsageEvent:
    """Registro individual de actividad o tiempo en primer plano de una aplicación Android."""

    package_name: str
    last_time_active: datetime | None
    total_time_ms: int
    event_type: str = "PACKAGE_SUMMARY"
    class_name: str | None = None


class AndroidUsageStatsParser:
    """
    Reconstruye la línea de tiempo de uso de aplicaciones Android.
    Evidencia irrefutable de qué aplicaciones abrió el usuario y durante cuánto tiempo.
    """

    DUMPSYS_LINE_RE = re.compile(
        r"package=([\w\.]+)\s+.*?totalTime(?:Used|InForeground)=([0-9:]+|\d+)\s+.*?lastTime(?:Used|Active)=([0-9\-:\s\.]+|\d+)",
        re.IGNORECASE,
    )

    @classmethod
    def parse_xml(cls, xml_content: str, base_timestamp_ms: int = 0) -> list[AppUsageEvent]:
        """
        Interpreta un archivo XML de /data/system/usagestats/0/daily/<timestamp> (Android 5-9).
        """
        events: list[AppUsageEvent] = []
        try:
            root = ET.fromstring(xml_content)
        except ET.ParseError:
            return events

        for pkg_el in root.findall(".//package"):
            pkg_name = pkg_el.get("package", "")
            if not pkg_name:
                continue

            total_time = int(pkg_el.get("timeActive", "0") or 0)
            last_time_offset = int(pkg_el.get("lastTimeActive", "0") or 0)

            dt: datetime | None = None
            if last_time_offset > 0:
                abs_ms = (
                    base_timestamp_ms + last_time_offset
                    if base_timestamp_ms > 0
                    else last_time_offset
                )
                dt = datetime.fromtimestamp(abs_ms / 1000.0, tz=UTC)

            events.append(
                AppUsageEvent(
                    package_name=pkg_name,
                    last_time_active=dt,
                    total_time_ms=total_time,
                    event_type="XML_PACKAGE_USAGE",
                )
            )

        for ev_el in root.findall(".//event"):
            pkg_name = ev_el.get("package", "")
            cls_name = ev_el.get("class")
            ev_type_code = ev_el.get("type", "0")
            time_offset = int(ev_el.get("time", "0") or 0)

            ev_label = {
                "1": "MOVE_TO_FOREGROUND",
                "2": "MOVE_TO_BACKGROUND",
                "5": "CONFIGURATION_CHANGE",
                "7": "USER_INTERACTION",
                "8": "SHORTCUT_INVOCATION",
            }.get(ev_type_code, f"TYPE_{ev_type_code}")

            dt_ev: datetime | None = None
            if time_offset > 0:
                abs_ms = base_timestamp_ms + time_offset if base_timestamp_ms > 0 else time_offset
                dt_ev = datetime.fromtimestamp(abs_ms / 1000.0, tz=UTC)

            events.append(
                AppUsageEvent(
                    package_name=pkg_name,
                    last_time_active=dt_ev,
                    total_time_ms=0,
                    event_type=ev_label,
                    class_name=cls_name,
                )
            )

        return events

    @classmethod
    def parse_dumpsys(cls, dumpsys_text: str) -> list[AppUsageEvent]:
        """
        Extrae registros de uso de aplicaciones a partir de la salida de 'adb shell dumpsys usagestats'
        (Android 10, 11, 12, 13, 14, 15 y 16+).
        """
        events: list[AppUsageEvent] = []
        for line in dumpsys_text.splitlines():
            match = cls.DUMPSYS_LINE_RE.search(line)
            if not match:
                continue

            pkg = match.group(1)
            raw_total = match.group(2)
            raw_last = match.group(3).strip()

            total_ms = cls._parse_duration_to_ms(raw_total)
            dt = cls._parse_timestamp(raw_last)

            events.append(
                AppUsageEvent(
                    package_name=pkg,
                    last_time_active=dt,
                    total_time_ms=total_ms,
                    event_type="DUMPSYS_USAGE_SUMMARY",
                )
            )

        return events

    @staticmethod
    def _parse_duration_to_ms(val: str) -> int:
        if val.isdigit():
            return int(val)
        parts = val.split(":")
        try:
            if len(parts) == 2:
                return (int(parts[0]) * 60 + int(parts[1])) * 1000
            if len(parts) == 3:
                return (int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2])) * 1000
        except ValueError:
            pass
        return 0

    @staticmethod
    def _parse_timestamp(val: str) -> datetime | None:
        if val.isdigit():
            ts = int(val)
            if ts > 0:
                return datetime.fromtimestamp(ts / 1000.0, tz=UTC)
        try:
            return datetime.fromisoformat(val.replace(" ", "T")).replace(tzinfo=UTC)
        except ValueError:
            return None
