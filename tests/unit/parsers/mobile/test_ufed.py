"""
Pruebas unitarias para el parser de Cellebrite UFED / UFDR.
"""

import io

from ipedpy.core.item import Item
from ipedpy.core.properties import ExtraProperties
from ipedpy.parsers.mobile.ufed.parser import UfedParser

MOCK_UFED_XML = """<?xml version="1.0" encoding="UTF-8"?>
<report>
    <model type="ChatActivity">
        <property name="ServiceName"><value>WhatsApp</value></property>
        <property name="Body"><value>Reunión secreta a las 14:00</value></property>
        <property name="From"><value>+123456789</value></property>
        <property name="To"><value>+987654321</value></property>
        <property name="Direction"><value>Incoming</value></property>
        <property name="TimeStamp"><value>2023-05-10T14:30:00Z</value></property>
    </model>
    <model type="Call">
        <property name="Parties"><value>+123456789</value></property>
        <property name="CallType"><value>Missed</value></property>
        <property name="Duration"><value>0</value></property>
        <property name="TimeStamp"><value>2023-05-10T15:00:00Z</value></property>
    </model>
    <model type="Contact">
        <property name="Name"><value>John Doe</value></property>
        <property name="Entries"><value>+123456789, john@example.com</value></property>
    </model>
    <model type="Location">
        <property name="Latitude"><value>-15.793889</value></property>
        <property name="Longitude"><value>-47.882778</value></property>
        <property name="TimeStamp"><value>2023-05-10T16:00:00Z</value></property>
    </model>
</report>
"""


def test_ufed_parser_xml() -> None:
    parent_item = Item(id=10, name="report.xml", path="/case/ufed/report.xml")
    parser = UfedParser()

    assert parser.can_parse(parent_item)

    stream = io.BytesIO(MOCK_UFED_XML.encode("utf-8"))
    items = parser.parse(parent_item, stream)

    # 1 chat + 1 call + 1 contact + 1 location = 4 items
    assert len(items) == 4

    chat_item = next(i for i in items if i.media_type == "application/x-iped-chat-message")
    assert chat_item.content == "Reunión secreta a las 14:00"
    assert chat_item.get_extra_attribute(ExtraProperties.COMMUNICATION_FROM) == "+123456789"
    assert chat_item.get_extra_attribute(ExtraProperties.COMMUNICATION_DIRECTION) == "Incoming"

    call_item = next(i for i in items if i.media_type == "application/x-iped-call-record")
    assert call_item.get_extra_attribute("call:type") == "Missed"
    assert "Comunicação/Chamadas" in call_item.categories

    contact_item = next(i for i in items if i.media_type == "application/x-iped-contact")
    assert contact_item.get_extra_attribute("contact:name") == "John Doe"
    assert "Contatos" in contact_item.categories

    loc_item = next(i for i in items if i.media_type == "application/x-iped-location")
    assert loc_item.get_extra_attribute(ExtraProperties.GEO_LATITUDE) == -15.793889
    assert loc_item.get_extra_attribute(ExtraProperties.GEO_LONGITUDE) == -47.882778
    assert "Geolocalização" in loc_item.categories
