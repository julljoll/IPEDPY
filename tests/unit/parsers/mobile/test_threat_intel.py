"""
Pruebas unitarias para el motor de Threat Intelligence y Spyware Scanner (estilo MVT).
"""

from ipedpy.core.item import Item
from ipedpy.parsers.mobile.models import ChatMessage, MessageType
from ipedpy.parsers.mobile.threat_intel import ThreatIntelligenceScanner, ThreatSeverity


def test_threat_intel_detect_spyware_url() -> None:
    scanner = ThreatIntelligenceScanner()
    suspicious_text = "Hola, revisa tus paquetes pendientes en https://free24balance.com/track?id=83721 urgentemente"

    hits = scanner.scan_text(suspicious_text)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.severity == ThreatSeverity.CRITICAL
    assert "Pegasus" in hit.threat_name
    assert hit.indicator_matched == "free24balance.com"


def test_threat_intel_clean_text() -> None:
    scanner = ThreatIntelligenceScanner()
    clean_text = "Reunión confirmada en la oficina mañana a las 10:00 AM."

    hits = scanner.scan_text(clean_text)
    assert len(hits) == 0


def test_threat_intel_scan_message_and_annotate_item() -> None:
    scanner = ThreatIntelligenceScanner()

    msg = ChatMessage(
        id="99",
        chat_id="chat_1",
        sender="+123456789",
        text="Instala la actualización aquí: http://infonewsalerts.cc/update.apk",
        message_type=MessageType.TEXT,
    )

    hits = scanner.scan_message(msg)
    assert len(hits) == 1

    item = Item(
        id=50,
        name="whatsapp_msg_50",
        content=msg.text,
    )
    scanner.scan_and_annotate_item(item)

    assert "ALERTA_AMENAZA" in item.labels
    assert "Ameaças/Spyware" in item.categories
    assert item.get_extra_attribute("threat:severity") == "CRITICAL"
