"""
Motor Orquestador y Pipeline Forense de Extremo a Extremo (ipedpy.engine.pipeline).
Integra ingesta DataSource, MultiHasher (SHA-256), KnownHashDatabase (NSRL/VIC),
Suite de Parsers Móviles (WhatsApp, Telegram, UFED, Sistema Android 4-16+),
SignatureCarver, ThreatIntelligenceScanner (MVT), Indexación FTS5,
Cadena de Custodia (Argon2id + HMAC-SHA256) y Dictámenes HTML/JSON/CSV.
"""

from __future__ import annotations

import hashlib
import io
import mmap
from dataclasses import dataclass
from pathlib import Path

from ipedpy.carvers.raw_carver import SignatureCarver
from ipedpy.core.case import CaseData, CaseInfo
from ipedpy.core.datasource import DataSource
from ipedpy.core.item import Item
from ipedpy.hashing.hash_db import KnownHashDatabase
from ipedpy.hashing.hasher import MultiHasher
from ipedpy.index.search_engine import ForensicSearchIndex
from ipedpy.integrity.argon_kdf import DEFAULT_ARGON2_PARAMS, Argon2Parameters
from ipedpy.integrity.chained_log import ChainedCustodyLog
from ipedpy.parsers.base import BaseParser
from ipedpy.parsers.mobile.android.parser import AndroidSystemParser
from ipedpy.parsers.mobile.telegram.parser import TelegramParser
from ipedpy.parsers.mobile.threat_intel import ThreatIntelligenceScanner
from ipedpy.parsers.mobile.ufed.parser import UfedParser
from ipedpy.parsers.mobile.whatsapp.parser import WhatsAppParser
from ipedpy.reporting.exporters import ForensicExporters
from ipedpy.reporting.html_report import HtmlReportGenerator


@dataclass(frozen=True)
class PipelineExecutionResult:
    """Resultado consolidado de una ejecución completa del pipeline forense."""

    case_data: CaseData
    processed_items: list[Item]
    index_db_path: Path
    custody_log_path: Path
    html_report_path: Path
    json_report_path: Path
    csv_report_path: Path
    threat_alerts_count: int


class ForensicPipeline:
    """
    Orquestador central de procesamiento de evidencia digital en IPEDPY.
    """

    def __init__(
        self,
        case_info: CaseInfo,
        passphrase: str,
        argon_params: Argon2Parameters = DEFAULT_ARGON2_PARAMS,
        hash_db: KnownHashDatabase | None = None,
        enable_carving: bool = True,
    ) -> None:
        self.case_info = case_info
        self.output_dir = case_info.output_dir.resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.case_data = CaseData(case_info=case_info)
        self.custody_log_path = self.output_dir / "custody.jsonl"
        self.custody_log = ChainedCustodyLog(
            log_path=self.custody_log_path,
            passphrase=passphrase,
            params=argon_params,
        )
        self.index_db_path = self.output_dir / "index.sqlite"
        self.search_index = ForensicSearchIndex(self.index_db_path)

        self.hash_db = hash_db
        self.enable_carving = enable_carving
        self.carver = SignatureCarver()
        self.threat_scanner = ThreatIntelligenceScanner()

        self.parsers: list[BaseParser] = [
            WhatsAppParser(android_only=True),
            TelegramParser(),
            UfedParser(),
            AndroidSystemParser(),
        ]

    def run(self, datasource: DataSource) -> PipelineExecutionResult:
        """Ejecuta el flujo completo de identificación, análisis, indexación y dictamen."""
        actor = self.case_info.investigator or "IPEDPY_Engine"
        self.custody_log.append(
            "PIPELINE_STARTED",
            actor,
            {
                "case_number": self.case_info.case_number,
                "source_path": str(datasource.source_path),
            },
        )

        all_items: list[Item] = []
        threat_alerts = 0

        datasource.open()
        try:
            for root_item in datasource.iterate_items():
                with datasource.open_stream(root_item) as stream:
                    # 1. Cálculo de hashes SHA-256 / SHA-1 / MD5 en una sola pasada
                    MultiHasher.apply_to_item(root_item, stream)

                    # 2. Cotejo en base de datos de hashes conocidos (NSRL / VIC)
                    if self.hash_db is not None:
                        self.hash_db.check_and_annotate_item(root_item)

                    # 3. Ejecución de Parsers Móviles y de Sistema
                    generated_subitems: list[Item] = []
                    for parser in self.parsers:
                        stream.seek(0)
                        if parser.can_parse(root_item, stream):
                            stream.seek(0)
                            parsed_children = parser.parse(root_item, stream)
                            generated_subitems.extend(parsed_children)

                    # 4. Ejecución de Data Carving si procede
                    if self.enable_carving and root_item.size > 0:
                        stream.seek(0)
                        try:
                            stream_handle = stream.fileno()
                        except (AttributeError, io.UnsupportedOperation):
                            for carved_item, _ in self.carver.carve_bytes(
                                root_item, stream.read(), include_payload=False
                            ):
                                generated_subitems.append(carved_item)
                        else:
                            with mmap.mmap(
                                stream_handle, 0, access=mmap.ACCESS_READ
                            ) as raw_image:
                                for carved_item, _ in self.carver.carve_bytes(
                                    root_item, raw_image, include_payload=False
                                ):
                                    generated_subitems.append(carved_item)

                if generated_subitems:
                    root_item.has_children = True

                # 5. Escaneo de Inteligencia de Amenazas / Spyware (MVT) e Indexación
                for current in [root_item, *generated_subitems]:
                    hits = self.threat_scanner.scan_and_annotate_item(current)
                    if hits:
                        threat_alerts += len(hits)

                    if not current.categories:
                        current.add_category("Outros Arquivos")

                    for cat in current.categories:
                        self.case_data.record_category_hit(cat)

                    self.search_index.index_item(current)
                    all_items.append(current)

                self.case_data.total_processed_items = len(all_items)
                self.case_data.total_bytes_processed += root_item.size
        finally:
            datasource.close()

        self.custody_log.append(
            "ITEMS_PROCESSED",
            actor,
            {
                "total_items_and_subitems": len(all_items),
                "total_bytes": self.case_data.total_bytes_processed,
                "threat_alerts_detected": threat_alerts,
            },
        )

        # 6. Generación de Reportes (JSON, CSV, HTML Interactivo)
        json_path = ForensicExporters.export_json(
            all_items, self.case_info, self.output_dir / "items.json"
        )
        csv_path = ForensicExporters.export_csv(all_items, self.output_dir / "items.csv")
        html_path = HtmlReportGenerator.generate(
            case_data=self.case_data,
            items=all_items,
            custody_entries=self.custody_log.entries,
            output_html_path=self.output_dir / "report.html",
        )

        # 7. Sellar hashes SHA-256 de los propios dictámenes en la cadena de custodia
        html_sha256 = hashlib.sha256(html_path.read_bytes()).hexdigest()
        json_sha256 = hashlib.sha256(json_path.read_bytes()).hexdigest()
        self.custody_log.append(
            "REPORTS_SEALED",
            actor,
            {
                "report_html_sha256": html_sha256,
                "items_json_sha256": json_sha256,
            },
        )

        self.search_index.close()

        return PipelineExecutionResult(
            case_data=self.case_data,
            processed_items=all_items,
            index_db_path=self.index_db_path,
            custody_log_path=self.custody_log_path,
            html_report_path=html_path,
            json_report_path=json_path,
            csv_report_path=csv_path,
            threat_alerts_count=threat_alerts,
        )
