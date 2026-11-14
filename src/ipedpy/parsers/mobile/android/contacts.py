"""
Parser forense para la libreta de contactos de Android (contacts2.db).
"""

import sqlite3
from pathlib import Path

from ipedpy.parsers.mobile.models import ContactRecord


class AndroidContactsExtractor:
    """Extrae contactos consolidados de contacts2.db."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[ContactRecord]:
        contacts: dict[int, ContactRecord] = {}
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            # En Android contacts2.db, la tabla 'data' contiene los campos vinculados con 'raw_contacts'
            query = """
                SELECT
                    d.raw_contact_id, d.mimetype_id, d.data1, d.data2, d.data3,
                    rc.display_name
                FROM data d
                JOIN raw_contacts rc ON d.raw_contact_id = rc._id
            """
            cursor.execute(query)
            for row in cursor.fetchall():
                cid = row["raw_contact_id"]
                name = row["display_name"] or f"Contact_{cid}"

                if cid not in contacts:
                    contacts[cid] = ContactRecord(
                        id=str(cid),
                        service="android_contacts",
                        name=name,
                        phone_numbers=[],
                        emails=[],
                    )

                data_val = row["data1"]
                if data_val:
                    # Si contiene @ es correo, si tiene dígitos y +, es teléfono
                    if "@" in str(data_val):
                        if data_val not in contacts[cid].emails:
                            contacts[cid].emails.append(str(data_val))
                    elif any(c.isdigit() for c in str(data_val)):
                        if data_val not in contacts[cid].phone_numbers:
                            contacts[cid].phone_numbers.append(str(data_val))
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()
        return list(contacts.values())
