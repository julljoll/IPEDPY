"""
Parser forense para la libreta de direcciones de iOS (AddressBook.sqlitedb).
"""

import sqlite3
from pathlib import Path

from ipedpy.parsers.mobile.models import ContactRecord


class IOSContactsExtractor:
    """Extrae contactos desde AddressBook.sqlitedb de iOS."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def extract(self) -> list[ContactRecord]:
        contacts: dict[int, ContactRecord] = {}
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            # 1. Obtener personas
            cursor.execute("""
                SELECT ROWID, First, Last, Organization
                FROM ABPerson
            """)
            for row in cursor.fetchall():
                pid = row["ROWID"]
                first = row["First"] or ""
                last = row["Last"] or ""
                name = f"{first} {last}".strip() or f"Contact_{pid}"
                contacts[pid] = ContactRecord(
                    id=str(pid),
                    service="ios_contacts",
                    name=name,
                    organization=row["Organization"],
                    phone_numbers=[],
                    emails=[],
                )

            # 2. Obtener teléfonos y correos desde ABMultiValue
            # property 3 = Phone, property 4 = Email
            try:
                cursor.execute("""
                    SELECT record_id, property, value
                    FROM ABMultiValue
                """)
                for row in cursor.fetchall():
                    rid = row["record_id"]
                    if rid in contacts and row["value"]:
                        val_str = str(row["value"]).strip()
                        prop = row["property"]
                        if prop == 3:  # Teléfono
                            if val_str not in contacts[rid].phone_numbers:
                                contacts[rid].phone_numbers.append(val_str)
                        elif prop == 4:  # Email
                            if val_str not in contacts[rid].emails:
                                contacts[rid].emails.append(val_str)
            except sqlite3.OperationalError:
                pass
        except sqlite3.OperationalError:
            pass
        finally:
            conn.close()
        return list(contacts.values())
