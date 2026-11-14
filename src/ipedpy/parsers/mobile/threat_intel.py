"""
Motor de inteligencia de amenazas móviles y detección de Spyware (Pegasus, Predator, Stalkerware).
Inspirado en MVT (Mobile Verification Toolkit de Amnistía Internacional).
Permite auditar mensajes, historiales de navegación y artefactos frente a Indicadores de Compromiso (IoCs).
"""

import re
from dataclasses import dataclass
from enum import StrEnum

from ipedpy.core.item import Item
from ipedpy.parsers.mobile.models import ChatMessage


class ThreatSeverity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class ThreatHit:
    """Representa una coincidencia con un indicador de compromiso (IoC)."""

    severity: ThreatSeverity
    threat_name: str
    indicator_matched: str
    context: str
    description: str


class ThreatIntelligenceScanner:
    """
    Escáner forense de amenazas móviles.
    Inspecciona mensajes de texto, URLs de navegación y nombres de procesos
    contrastándolos con feeds de IoCs de spyware gubernamental y stalkerware comercial.
    """

    # Base integrada de dominios y patrones asociados a campañas de spyware conocidas
    DEFAULT_SPYWARE_DOMAINS: set[str] = {
        # Dominios históricos documentados de NSO Group / Pegasus
        "free24balance.com",
        "infonewsalerts.cc",
        "rednews.info",
        "news-alert.info",
        "url-shortener.me",
        "tracking-delivery.info",
        # Dominios documentados de Cytrox / Predator
        "al-akhbar-eg.com",
        "al-masry-al-youm.net",
        "shorouk-news.org",
        # Stalkerware y herramientas de espionaje comercial
        "mspy.com",
        "flexispy.com",
        "cocospy.com",
        "hoverwatch.com",
        "cerberusapp.com",
    }

    URL_REGEX = re.compile(r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[^\s]*", re.IGNORECASE)

    def __init__(self, custom_domains: set[str] | None = None) -> None:
        self.suspicious_domains = set(self.DEFAULT_SPYWARE_DOMAINS)
        if custom_domains:
            self.suspicious_domains.update(d.lower() for d in custom_domains)

    def scan_text(self, text: str) -> list[ThreatHit]:
        """Busca URLs e indicadores maliciosos dentro de un texto arbitrario."""
        hits: list[ThreatHit] = []
        if not text:
            return hits

        # 1. Extraer URLs
        urls = self.URL_REGEX.findall(text)
        for url in urls:
            url_lower = url.lower()
            for domain in self.suspicious_domains:
                if domain in url_lower:
                    is_pegasus = "pegasus" in domain or any(
                        p in domain for p in ["infonews", "free24balance", "rednews"]
                    )
                    threat_name = (
                        "Pegasus/Predator Spyware" if is_pegasus else "Commercial Stalkerware"
                    )
                    severity = ThreatSeverity.CRITICAL if is_pegasus else ThreatSeverity.HIGH

                    hits.append(
                        ThreatHit(
                            severity=severity,
                            threat_name=threat_name,
                            indicator_matched=domain,
                            context=url,
                            description=(
                                f"Detectada URL vinculada a infraestructura conocida de {threat_name}: {url}"
                            ),
                        )
                    )
        return hits

    def scan_message(self, message: ChatMessage) -> list[ThreatHit]:
        """Analiza un mensaje de WhatsApp, Telegram, SMS o iMessage."""
        if not message.text:
            return []
        return self.scan_text(message.text)

    def scan_and_annotate_item(self, item: Item) -> list[ThreatHit]:
        """
        Escanea el contenido de un Item y, de hallar amenazas,
        estampa etiquetas forenses y metadatos de alerta directamente en el ítem.
        """
        content_to_scan = item.content or ""
        hits = self.scan_text(content_to_scan)

        if hits:
            highest_severity = max(hits, key=lambda h: h.severity.value).severity
            item.add_label("ALERTA_AMENAZA")
            item.add_category("Ameaças/Spyware")
            item.set_extra_attribute("threat:severity", highest_severity.value)
            item.set_extra_attribute("threat:hits_count", len(hits))
            item.set_extra_attribute(
                "threat:details",
                [{"name": h.threat_name, "ioc": h.indicator_matched} for h in hits],
            )

        return hits
