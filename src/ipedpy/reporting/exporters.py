"""
Exportadores Forenses Estructurados en JSON (ISO/IEC 27050) y CSV Tabular.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from ipedpy.core.case import CaseInfo
from ipedpy.core.item import Item


class ForensicExporters:
    """Exporta la totalidad de ítems y metadatos procesados en formatos abiertos."""

    @staticmethod
    def export_json(items: list[Item], case_info: CaseInfo, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "case": {
                "case_number": case_info.case_number,
                "investigator": case_info.investigator,
                "agency": case_info.agency,
                "description": case_info.description,
                "created_at": case_info.created_at.isoformat(),
            },
            "total_items": len(items),
            "items": [
                {
                    "id": it.id,
                    "parent_ids": it.parent_ids,
                    "name": it.name,
                    "path": it.path,
                    "size": it.size,
                    "sha256": it.hash_sha256,
                    "md5": it.hash_md5,
                    "sha1": it.hash_sha1,
                    "categories": sorted(it.categories),
                    "labels": it.labels,
                    "deleted": it.deleted,
                    "carved": it.carved,
                    "subitem": it.subitem,
                    "created": it.created.isoformat() if it.created else None,
                    "content": it.content,
                    "extra_attributes": it.extra_attributes,
                }
                for it in items
            ],
        }
        output_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        return output_path

    @staticmethod
    def export_csv(items: list[Item], output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "id",
            "parent_ids",
            "name",
            "path",
            "size",
            "sha256",
            "md5",
            "categories",
            "labels",
            "deleted",
            "carved",
            "created",
            "content_preview",
        ]
        with open(output_path, "w", newline="", encoding="utf-8") as fp:
            writer = csv.DictWriter(fp, fieldnames=fieldnames)
            writer.writeheader()
            for it in items:
                writer.writerow(
                    {
                        "id": it.id,
                        "parent_ids": ";".join(str(p) for p in it.parent_ids),
                        "name": it.name,
                        "path": it.path,
                        "size": it.size,
                        "sha256": it.hash_sha256 or "",
                        "md5": it.hash_md5 or "",
                        "categories": ";".join(sorted(it.categories)),
                        "labels": ";".join(it.labels),
                        "deleted": it.deleted,
                        "carved": it.carved,
                        "created": it.created.isoformat() if it.created else "",
                        "content_preview": (it.content or "")[:200].replace("\n", " "),
                    }
                )
        return output_path
