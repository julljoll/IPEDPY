"""
Pruebas unitarias para el parser de Telegram.
"""

import sqlite3
from pathlib import Path

from ipedpy.core.item import Item
from ipedpy.parsers.mobile.telegram.android import TelegramAndroidExtractor
from ipedpy.parsers.mobile.telegram.parser import TelegramParser


def create_mock_telegram_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE users (
            uid INTEGER PRIMARY KEY,
            name TEXT
        );
    """)
    cursor.execute("""
        CREATE TABLE chats (
            uid INTEGER PRIMARY KEY,
            name TEXT
        );
    """)
    cursor.execute("""
        CREATE TABLE messages (
            mid INTEGER PRIMARY KEY,
            uid INTEGER,
            date INTEGER,
            data TEXT,
            send_state INTEGER,
            read_state INTEGER
        );
    """)

    cursor.execute("INSERT INTO users VALUES (999, 'Pavel Durov');")
    cursor.execute("INSERT INTO chats VALUES (888, 'Canal Privado Forense');")
    cursor.execute(
        "INSERT INTO messages VALUES (1, 888, 1672531199, 'Mensaje de Telegram en grupo', 1, 1);"
    )
    cursor.execute(
        "INSERT INTO messages VALUES (2, 999, 1672531250, 'Mensaje directo con Pavel', 0, 1);"
    )

    conn.commit()
    conn.close()


def test_telegram_extractor(tmp_path: Path) -> None:
    db_file = tmp_path / "cache4.db"
    create_mock_telegram_db(db_file)

    extractor = TelegramAndroidExtractor(db_file)
    conversations = extractor.extract()

    assert len(conversations) == 2
    titles = [c.title for c in conversations]
    assert "Canal Privado Forense" in titles
    assert "Pavel Durov" in titles


def test_telegram_parser_integration(tmp_path: Path) -> None:
    db_file = tmp_path / "cache4.db"
    create_mock_telegram_db(db_file)

    item = Item(id=5, name="cache4.db", path="/data/data/org.telegram.messenger/cache4.db")
    parser = TelegramParser()
    assert parser.can_parse(item)

    with open(db_file, "rb") as fp:
        items = parser.parse(item, fp)

    # 2 chats + 2 mensajes = 4 items
    assert len(items) == 4
    chat_items = [i for i in items if i.media_type == "application/x-iped-chat-conversation"]
    msg_items = [i for i in items if i.media_type == "application/x-iped-chat-message"]

    assert len(chat_items) == 2
    assert len(msg_items) == 2
    assert any("Mensaje directo con Pavel" in (m.content or "") for m in msg_items)
