"""CLI for forensic analysis of Android phone images and extracted evidence."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from ipedpy.core.case import CaseInfo
from ipedpy.core.datasource import DataSource
from ipedpy.datasource.archive import ArchiveDataSource
from ipedpy.datasource.folder import FolderDataSource
from ipedpy.engine.pipeline import ForensicPipeline
from ipedpy.index.search_engine import ForensicSearchIndex

ANDROID_RAW_IMAGE_SUFFIXES = {".dd", ".img", ".raw"}
ANDROID_ARCHIVE_SUFFIXES = {".ab", ".gz", ".tar", ".tgz", ".ufdr", ".zip"}

app = typer.Typer(
    name="ipedpy",
    help="IPEDPY — análisis forense de imágenes y extracciones de teléfonos Android.",
    add_completion=False,
)
console = Console(width=140)


def create_android_datasource(
    source_path: Path, ab_password: str | None = None
) -> DataSource:
    """Select a read-only source for Android raw images, exports, or backups."""
    if source_path.is_dir():
        return FolderDataSource(source_path)
    if source_path.suffix.lower() in ANDROID_RAW_IMAGE_SUFFIXES:
        return FolderDataSource(source_path)
    if source_path.suffix.lower() in ANDROID_ARCHIVE_SUFFIXES:
        return ArchiveDataSource(source_path, ab_password=ab_password)

    supported = ", ".join(sorted(ANDROID_RAW_IMAGE_SUFFIXES | ANDROID_ARCHIVE_SUFFIXES))
    raise ValueError(
        f"Formato de evidencia Android no soportado: {source_path.suffix or '(sin extensión)'}. "
        f"Use un directorio extraído o un archivo con extensión: {supported}."
    )


@app.command("analyze")
def cmd_analyze(
    source_path: Annotated[
        Path,
        typer.Argument(
            exists=True,
            readable=True,
            help="Imagen RAW/DD de Android, extracción de archivos o contenedor Android",
        ),
    ],
    output_dir: Annotated[
        Path,
        typer.Argument(help="Directorio de salida del caso analizado"),
    ],
    case_number: Annotated[
        str,
        typer.Option("--case-number", "-c", help="Número de expediente judicial"),
    ] = "CASE-ANDROID-001",
    examiner: Annotated[
        str,
        typer.Option("--examiner", "-e", help="Nombre del perito responsable"),
    ] = "Forensic Examiner",
    passphrase: Annotated[
        str,
        typer.Option(
            prompt=True,
            hide_input=True,
            help="Frase de paso para proteger la cadena de custodia",
        ),
    ] = ...,
    ab_password: Annotated[
        str | None,
        typer.Option("--ab-password", help="Contraseña para un backup Android .ab cifrado"),
    ] = None,
) -> None:
    """Analiza una imagen o extracción forense de un teléfono Android."""
    try:
        datasource = create_android_datasource(source_path, ab_password=ab_password)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="'source_path'") from exc

    case_info = CaseInfo(
        case_number=case_number,
        investigator=examiner,
        description=f"Análisis forense Android de {source_path.name}",
        output_dir=output_dir,
    )
    result = ForensicPipeline(case_info=case_info, passphrase=passphrase).run(datasource)

    table = Table(title=f"Análisis Forense Android — Caso {case_number}")
    table.add_column("Métrica / Entregable", style="cyan")
    table.add_column("Resultado", style="bold green", no_wrap=True)
    table.add_row("Ítems y subítems analizados", str(len(result.processed_items)))
    table.add_row("Alertas de amenazas", str(result.threat_alerts_count))
    table.add_row("Dictamen HTML", str(result.html_report_path))
    table.add_row("Exportación JSON", str(result.json_report_path))
    table.add_row("Exportación CSV", str(result.csv_report_path))
    table.add_row("Índice de búsqueda", str(result.index_db_path))
    table.add_row("Cadena de custodia", str(result.custody_log_path))
    console.print(table)


@app.command("search")
def cmd_search(
    case_dir: Annotated[
        Path,
        typer.Argument(exists=True, help="Directorio del caso que contiene index.sqlite"),
    ],
    query: Annotated[
        str,
        typer.Argument(help="Consulta de texto completo FTS5 o término booleano"),
    ],
) -> None:
    """Busca artefactos Android en el índice de un caso procesado."""
    db_path = case_dir / "index.sqlite" if case_dir.is_dir() else case_dir
    idx = ForensicSearchIndex(db_path)
    try:
        hits = idx.search(query)
    finally:
        idx.close()

    table = Table(title=f"Resultados para '{query}' ({len(hits)} coincidencias)")
    table.add_column("ID", style="cyan", justify="right")
    table.add_column("Nombre", style="bold green")
    table.add_column("Categorías", style="magenta")
    table.add_column("SHA-256", style="yellow", no_wrap=True)
    table.add_column("Extracto", style="white")

    for hit in hits:
        table.add_row(
            str(hit.item_id),
            hit.name,
            ", ".join(hit.categories),
            (hit.sha256 or "—")[:16] + ("…" if hit.sha256 else ""),
            hit.snippet[:80],
        )
    console.print(table)


if __name__ == "__main__":
    app()
