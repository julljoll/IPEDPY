"""
Pruebas unitarias para extractores de artefactos nativos de Android e iOS (Llamadas, SMS, Contactos).
"""

import sqlite3
from pathlib import Path

from ipedpy.parsers.mobile.android.calls import AndroidCallLogExtractor
from ipedpy.parsers.mobile.android.sms import AndroidSmsExtractor
from ipedpy.parsers.mobile.ios.sms import IOSSmsExtractor
from ipedpy.parsers.mobile.models import CallType


def test_android_calls_extraction(tmp_path: Path) -> None:
    db_file = tmp_path / "calllog.db"
    conn = sqlite3.connect(str(db_file))
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE calls (
            _id INTEGER PRIMARY KEY,
            number TEXT,
            date INTEGER,
            duration INTEGER,
            type INTEGER,
            name TEXT
        );
    """)
    cur.execute("INSERT INTO calls VALUES (1, '+15551234', 1672531199000, 120, 1, 'Bob');")
    conn.commit()
    conn.close()

    extractor = AndroidCallLogExtractor(db_file)
    calls = extractor.extract()

    assert len(calls) == 1
    assert calls[0].phone_number == "+15551234"
    assert calls[0].contact_name == "Bob"
    assert calls[0].duration_seconds == 120
    assert calls[0].call_type == CallType.INCOMING


def test_android_sms_extraction(tmp_path: Path) -> None:
    db_file = tmp_path / "mmssms.db"
    conn = sqlite3.connect(str(db_file))
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE sms (
            _id INTEGER PRIMARY KEY,
            thread_id INTEGER,
            address TEXT,
            date INTEGER,
            date_sent INTEGER,
            read INTEGER,
            type INTEGER,
            body TEXT
        );
    """)
    cur.execute(
        "INSERT INTO sms VALUES (10, 5, '+19998888', 1672531199000, 1672531199000, 1, 1, 'Código OTP: 987654');"
    )
    conn.commit()
    conn.close()

    extractor = AndroidSmsExtractor(db_file)
    messages = extractor.extract()

    assert len(messages) == 1
    assert messages[0].text == "Código OTP: 987654"
    assert messages[0].sender == "+19998888"
    assert not messages[0].is_from_me


def test_ios_sms_extraction(tmp_path: Path) -> None:
    db_file = tmp_path / "sms.db"
    conn = sqlite3.connect(str(db_file))
    cur = conn.cursor()
    cur.execute("CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);")
    cur.execute("""
        CREATE TABLE message (
            ROWID INTEGER PRIMARY KEY,
            text TEXT,
            handle_id INTEGER,
            service TEXT,
            date INTEGER,
            is_from_me INTEGER,
            is_read INTEGER,
            item_type INTEGER
        );
    """)
    cur.execute("INSERT INTO handle VALUES (1, '+14155552671');")
    # Date in Cocoa nanoseconds
    cur.execute(
        "INSERT INTO message VALUES (1, 'iMessage de prueba', 1, 'iMessage', 694224000000000000, 1, 1, 0);"
    )
    conn.commit()
    conn.close()

    extractor = IOSSmsExtractor(db_file)
    messages = extractor.extract()

    assert len(messages) == 1
    assert messages[0].text == "iMessage de prueba"
    assert messages[0].is_from_me
    assert messages[0].timestamp is not None
