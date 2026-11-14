"""
Extractor Forense de Notificaciones del Sistema Android (Android 4.3 a Android 16+).
Permite recuperar mensajes efímeros o eliminados de WhatsApp, Telegram, Signal y redes
sociales que quedaron cacheados en el NotificationManagerService ('dumpsys notification').
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime


@dataclass(frozen=True)
class AndroidNotificationRecord:
    """Registro forense de una notificación capturada en el sistema Android."""

    package_name: str
    title: str | None
    text: str | None
    post_time: datetime | None
    channel_id: str | None = None
    is_historical: bool = False


class AndroidNotificationExtractor:
    """
    Analiza la salida de 'dumpsys notification --noredact' o 'dumpsys notification'
    para extraer el título, cuerpo y marca de tiempo de notificaciones activas y archivadas.
    """

    RECORD_HEADER_RE = re.compile(
        r"NotificationRecord\([^:]+:\s+pkg=([\w\.]+)",
        re.IGNORECASE,
    )
    TITLE_RE = re.compile(r"android\.title=(?:String\s*\()?([^\n\r\)]+)", re.IGNORECASE)
    TEXT_RE = re.compile(r"android\.text=(?:String\s*\()?([^\n\r\)]+)", re.IGNORECASE)
    POST_TIME_RE = re.compile(r"(?:postTime|when)=(\d{10,13})", re.IGNORECASE)
    CHANNEL_RE = re.compile(r"channel=([\w\.\-_]+)", re.IGNORECASE)

    @classmethod
    def parse_dumpsys(cls, raw_dumpsys: str) -> list[AndroidNotificationRecord]:
        """Extrae todas las notificaciones con contenido legible del volcado de sistema."""
        records: list[AndroidNotificationRecord] = []
        blocks = re.split(r"(?=NotificationRecord\()", raw_dumpsys)

        for block in blocks:
            pkg_match = cls.RECORD_HEADER_RE.search(block)
            if not pkg_match:
                continue

            pkg = pkg_match.group(1)
            title_m = cls.TITLE_RE.search(block)
            text_m = cls.TEXT_RE.search(block)
            time_m = cls.POST_TIME_RE.search(block)
            chan_m = cls.CHANNEL_RE.search(block)

            title = title_m.group(1).strip() if title_m else None
            text = text_m.group(1).strip() if text_m else None

            dt: datetime | None = None
            if time_m:
                ts_val = int(time_m.group(1))
                if ts_val > 10**11:  # Milisegundos
                    dt = datetime.fromtimestamp(ts_val / 1000.0, tz=UTC)
                elif ts_val > 0:
                    dt = datetime.fromtimestamp(float(ts_val), tz=UTC)

            records.append(
                AndroidNotificationRecord(
                    package_name=pkg,
                    title=title,
                    text=text,
                    post_time=dt,
                    channel_id=chan_m.group(1) if chan_m else None,
                    is_historical="mArchive" in block or "Historical" in block,
                )
            )

        return records
