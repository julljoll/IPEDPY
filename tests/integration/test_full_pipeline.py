"""End-to-End Integration Test for ForensicPipeline and CLI commands."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from typer.testing import CliRunner

from ipedpy.cli.main import app
from ipedpy.core.case import CaseInfo
from ipedpy.core.item import Item
from ipedpy.datasource.folder import FolderDataSource
from ipedpy.engine.pipeline import ForensicPipeline
from ipedpy.integrity.argon_kdf import FAST_TEST_PARAMS
from ipedpy.parsers.mobile.whatsapp.parser import WhatsAppParser


def _create_synthetic_mobile_evidence_folder(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)

    # 1. Base de datos WhatsApp msgstore.db con enlace sospechoso MVT (Pegasus IoC)
    wa_db = root / "msgstore.db"
    conn = sqlite3.connect(wa_db)
    cur = conn.cursor()
    cur.execute("CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);")
    cur.execute("CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);")
    cur.execute(
        """
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY,
            chat_row_id INTEGER,
            from_me INTEGER,
            key_id TEXT,
            sender_jid_row_id INTEGER,
            timestamp INTEGER,
            text_data TEXT,
            message_type INTEGER
        );
        """
    )
    cur.execute("INSERT INTO jid VALUES (1, '573109998877@s.whatsapp.net');")
    cur.execute("INSERT INTO chat VALUES (1, 1, 'Contacto Investigado');")
    cur.execute(
        """
        INSERT INTO message VALUES (
            1, 1, 0, 'KEY01', 1, 1715000000000,
            'Revisa este enlace urgente https://infonewsalerts.cc/verify-token', 0
        );
        """
    )
    conn.commit()
    conn.close()

    # 2. Volcado Android dumpsys notification con mensaje efímero borrado
    notif_dump = root / "dumpsys_notification.txt"
    notif_dump.write_text(
        """
      NotificationRecord(0x01: pkg=org.telegram.messenger user=UserHandle{0} id=10
        uid=10155
        extras={
          android.title=String (Operador Clave)
          android.text=String (Borra el historial inmediatamente)
        }
        postTime=1715000100000
        mUpdateTimeMs=1715000100000
        """,
        encoding="utf-8",
    )

    # 3. Bloque binario con imagen JPEG incrustada para recuperación por Data Carving
    raw_chunk = root / "cache_blob.bin"
    raw_chunk.write_bytes(
        b"\x00" * 64
        + b"\xff\xd8\xff\xe0\x00\x10JFIF_EMBEDDED_EVIDENCE_IMAGE\xff\xd9"
        + b"\x00" * 64
    )


def test_full_forensic_pipeline_and_cli_execution(tmp_path: Path) -> None:
    evidence_dir = tmp_path / "mobile_dump"
    output_dir = tmp_path / "case_output"
    _create_synthetic_mobile_evidence_folder(evidence_dir)

    case_info = CaseInfo(
        case_number="CASE-2026-INT-99",
        investigator="Ing. Forense Jull",
        description="Caso Integral Android + WhatsApp + MVT + Carving",
        output_dir=output_dir,
    )

    pipeline = ForensicPipeline(
        case_info=case_info,
        passphrase="Strong-Judicial-Passphrase-2026",
        argon_params=FAST_TEST_PARAMS,
    )
    res = pipeline.run(FolderDataSource(evidence_dir))

    # Verificar que se procesaron los archivos raíz + sub-ítems de WhatsApp, Notificación y Carved JPEG
    assert len(res.processed_items) >= 6
    assert res.threat_alerts_count >= 1
    assert res.html_report_path.is_file()
    assert res.json_report_path.is_file()
    assert res.csv_report_path.is_file()
    assert res.index_db_path.is_file()
    assert res.custody_log_path.is_file()

    # Verificar integridad de la cadena de custodia Argon2id + HMAC-SHA256
    assert pipeline.custody_log.verify_chain() is True
    assert len(pipeline.custody_log.entries) == 3

    # Verificar dictamen HTML contiene las secciones clave y SHA-256
    html_text = res.html_report_path.read_text(encoding="utf-8")
    assert "CASE-2026-INT-99" in html_text
    assert "573109998877@s.whatsapp.net" in html_text
    assert "ALERTA_AMENAZA" in html_text

    # Probar búsqueda desde el CLI 'ipedpy search'
    runner = CliRunner()
    search_res = runner.invoke(app, ["search", str(output_dir), "verify"])
    assert search_res.exit_code == 0
    assert "Msg_1" in search_res.stdout


def test_large_android_raw_image_is_carved_without_desktop_parsers(tmp_path: Path) -> None:
    image_path = tmp_path / "userdata.img"
    image_size = 26 * 1024 * 1024
    photo = b"\xff\xd8\xff\xe0\x00\x10ANDROID_PHOTO\xff\xd9"
    photo_offset = image_size - len(photo) - 32

    with image_path.open("wb") as image_file:
        image_file.truncate(image_size)
        image_file.seek(photo_offset)
        image_file.write(photo)

    output_dir = tmp_path / "raw_image_case"
    pipeline = ForensicPipeline(
        case_info=CaseInfo(
            case_number="ANDROID-RAW-01",
            investigator="Examiner",
            description="Android raw image",
            output_dir=output_dir,
        ),
        passphrase="Test-Passphrase-2026",
        argon_params=FAST_TEST_PARAMS,
    )

    parser_names = {parser.name for parser in pipeline.parsers}
    assert parser_names == {"AndroidSystemParser", "TelegramParser", "UfedParser", "WhatsAppParser"}
    android_whatsapp_parser = next(
        parser for parser in pipeline.parsers if isinstance(parser, WhatsAppParser)
    )
    assert not android_whatsapp_parser.can_parse(
        Item(id=2, name="ChatStorage.sqlite", path="/private/ChatStorage.sqlite")
    )

    result = pipeline.run(FolderDataSource(image_path))
    carved_photos = [item for item in result.processed_items if item.ext == "jpg"]
    assert len(carved_photos) == 1
    assert carved_photos[0].file_offset == photo_offset
    assert carved_photos[0].hash_sha256 is not None
    assert result.html_report_path.is_file()
