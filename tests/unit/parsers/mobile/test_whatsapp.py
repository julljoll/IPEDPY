"""
Pruebas unitarias para el extractor y parser forense de WhatsApp (Android e iOS).
"""

import sqlite3
from pathlib import Path

from ipedpy.core.item import Item
from ipedpy.core.properties import ExtraProperties
from ipedpy.parsers.mobile.models import MessageType
from ipedpy.parsers.mobile.whatsapp.android import WhatsAppAndroidExtractor
from ipedpy.parsers.mobile.whatsapp.ios import WhatsAppIOSExtractor
from ipedpy.parsers.mobile.whatsapp.parser import WhatsAppParser


def create_mock_android_modern_db(db_path: Path) -> None:
    """Crea una base de datos sintética con el esquema moderno de WhatsApp Android."""
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE jid (
            _id INTEGER PRIMARY KEY,
            raw_string TEXT
        );
    """)
    cursor.execute("""
        CREATE TABLE chat (
            _id INTEGER PRIMARY KEY,
            jid_row_id INTEGER,
            subject TEXT
        );
    """)
    cursor.execute("""
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY,
            chat_row_id INTEGER,
            from_me INTEGER,
            key_id TEXT,
            sender_jid_row_id INTEGER,
            timestamp INTEGER,
            message_type INTEGER,
            text_data TEXT
        );
    """)
    cursor.execute("""
        CREATE TABLE message_media (
            message_row_id INTEGER PRIMARY KEY,
            file_path TEXT,
            file_size INTEGER,
            mime_type TEXT,
            file_hash TEXT
        );
    """)
    cursor.execute("""
        CREATE TABLE message_location (
            message_row_id INTEGER PRIMARY KEY,
            latitude REAL,
            longitude REAL
        );
    """)

    # Datos de prueba
    cursor.execute("INSERT INTO jid VALUES (1, '5511999990001@s.whatsapp.net');")
    cursor.execute("INSERT INTO jid VALUES (2, '5511999990002@s.whatsapp.net');")
    cursor.execute("INSERT INTO chat VALUES (10, 1, 'Contacto 1');")

    # Mensaje 1: Texto entrante
    cursor.execute("""
        INSERT INTO message VALUES (
            1001, 10, 0, 'KEY_MSG_1', 1, 1672531199000, 0, 'Hola, ¿tienes la información?'
        );
    """)
    # Mensaje 2: Ubicación saliente
    cursor.execute("""
        INSERT INTO message VALUES (
            1002, 10, 1, 'KEY_MSG_2', 2, 1672531250000, 5, 'Aquí estoy'
        );
    """)
    cursor.execute("INSERT INTO message_location VALUES (1002, -23.55052, -46.633308);")

    conn.commit()
    conn.close()


def create_mock_ios_db(db_path: Path) -> None:
    """Crea una base de datos sintética con el esquema de iOS ChatStorage.sqlite."""
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE ZWACHATSESSION (
            Z_PK INTEGER PRIMARY KEY,
            ZCONTACTJID TEXT,
            ZPARTNERNAME TEXT,
            ZSESSIONTYPE INTEGER,
            ZMESSAGECOUNTER INTEGER
        );
    """)
    cursor.execute("""
        CREATE TABLE ZWAMESSAGE (
            Z_PK INTEGER PRIMARY KEY,
            ZCHATSESSION INTEGER,
            ZFROMJID TEXT,
            ZTOJID TEXT,
            ZISFROMME INTEGER,
            ZMESSAGEDATE REAL,
            ZMESSAGETYPE INTEGER,
            ZTEXT TEXT,
            ZMEDIAITEM INTEGER
        );
    """)
    cursor.execute("""
        CREATE TABLE ZWAMEDIAITEM (
            Z_PK INTEGER PRIMARY KEY,
            ZMEDIALOCALPATH TEXT,
            ZFILESIZE INTEGER,
            ZLATITUDE REAL,
            ZLONGITUDE REAL
        );
    """)

    cursor.execute("""
        INSERT INTO ZWACHATSESSION VALUES (1, '123456789@s.whatsapp.net', 'Alice Smith', 0, 1);
    """)
    # Cocoa timestamp: 694224000 (~2023-01-01)
    cursor.execute("""
        INSERT INTO ZWAMESSAGE VALUES (
            501, 1, '123456789@s.whatsapp.net', 'me', 0, 694224000.0, 0, 'Evidencia iOS recibida', NULL
        );
    """)

    conn.commit()
    conn.close()


def test_whatsapp_android_modern_extraction(tmp_path: Path) -> None:
    db_file = tmp_path / "msgstore.db"
    create_mock_android_modern_db(db_file)

    extractor = WhatsAppAndroidExtractor(db_file)
    conversations = extractor.extract()

    assert len(conversations) == 1
    conv = conversations[0]
    assert conv.id == "5511999990001@s.whatsapp.net"
    assert conv.title == "Contacto 1"
    assert len(conv.messages) == 2

    m1 = conv.messages[0]
    assert m1.text == "Hola, ¿tienes la información?"
    assert not m1.is_from_me
    assert m1.message_type == MessageType.TEXT

    m2 = conv.messages[1]
    assert m2.is_from_me
    assert m2.message_type == MessageType.LOCATION
    assert m2.latitude == -23.55052
    assert m2.longitude == -46.633308


def test_whatsapp_ios_extraction(tmp_path: Path) -> None:
    db_file = tmp_path / "ChatStorage.sqlite"
    create_mock_ios_db(db_file)

    extractor = WhatsAppIOSExtractor(db_file)
    conversations = extractor.extract()

    assert len(conversations) == 1
    conv = conversations[0]
    assert conv.title == "Alice Smith"
    assert len(conv.messages) == 1
    assert conv.messages[0].text == "Evidencia iOS recibida"
    assert conv.messages[0].timestamp is not None


def test_whatsapp_parser_pipeline_integration(tmp_path: Path) -> None:
    db_file = tmp_path / "msgstore.db"
    create_mock_android_modern_db(db_file)

    parent_item = Item(
        id=1,
        name="msgstore.db",
        path="/data/data/com.whatsapp/databases/msgstore.db",
    )

    parser = WhatsAppParser()
    assert parser.can_parse(parent_item)

    with open(db_file, "rb") as fp:
        items = parser.parse(parent_item, fp)

    # Debe generar 1 ítem conversación + 2 ítems mensajes = 3 ítems
    assert len(items) == 3

    conv_item = items[0]
    assert conv_item.media_type == "application/x-iped-chat-conversation"
    assert "Comunicação/Chat" in conv_item.categories
    assert conv_item.get_extra_attribute(ExtraProperties.CONVERSATION_NAME) == "Contacto 1"

    msg1_item = items[1]
    assert msg1_item.media_type == "application/x-iped-chat-message"
    assert msg1_item.content == "Hola, ¿tienes la información?"
    assert msg1_item.get_extra_attribute(ExtraProperties.COMMUNICATION_DIRECTION) == "Incoming"

    msg2_item = items[2]
    assert msg2_item.get_extra_attribute(ExtraProperties.GEO_LATITUDE) == -23.55052
    assert msg2_item.get_extra_attribute(ExtraProperties.COMMUNICATION_DIRECTION) == "Outgoing"


def test_android_only_whatsapp_parser_ignores_ios_database() -> None:
    parser = WhatsAppParser(android_only=True)
    item = Item(id=1, name="ChatStorage.sqlite", path="/private/ChatStorage.sqlite")

    assert not parser.can_parse(item)
