"""
CLI Forense Empresarial de IPEDPY (Windows 10/11 & Linux).
Especializado en extracción y análisis de dispositivos Android (API 14 a 36+),
criptografía Argon2id (RFC 9106), verificación SHA-256 (NIST FIPS 180-4)
y cumplimiento normativo FCCO / SHA256.US (Fases F0 a F5 + Unidad Virtual .VHDX Z:\\).
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from ipedpy.android.ab_unpacker import AndroidBackupUnpacker
from ipedpy.android.adb_engine import AdbForensicEngine
from ipedpy.android.live_extractor import LiveAndroidExtractor
from ipedpy.android.version_matrix import AndroidVersionMatrix
from ipedpy.core.case import CaseInfo
from ipedpy.core.datasource import DataSource
from ipedpy.datasource.archive import ArchiveDataSource
from ipedpy.datasource.folder import FolderDataSource
from ipedpy.datasource.raw_ntfs import RawNtfsDataSource
from ipedpy.engine.pipeline import ForensicPipeline
from ipedpy.hashing.hasher import MultiHasher
from ipedpy.index.search_engine import ForensicSearchIndex
from ipedpy.integrity.argon_kdf import ArgonVault
from ipedpy.windows.vhdx_manager import (
    sanitize_work_directory_nist800_88,
    validate_imei_luhn,
    verify_prcc_genesis_sha256,
)

app = typer.Typer(
    name="ipedpy",
    help="IPEDPY - Suite Forense Móvil en Python (Argon2id + SHA-256 + Android Universal 4.0 a 16+ + .VHDX Z:\\)",
    add_completion=False,
)
console = Console(width=140)


@app.command("android-matrix")
def cmd_android_matrix(
    sdk: Annotated[
        int | None,
        typer.Option("--sdk", help="Filtrar por un nivel de API específico (ej. 34)"),
    ] = None,
) -> None:
    """Muestra la matriz de capacidades de extracción y análisis para todas las versiones de Android."""
    table = Table(title="Matriz Forense Universal de Android (API 14 a API 36+)")
    table.add_column("API", style="cyan", justify="right")
    table.add_column("Versión", style="bold green")
    table.add_column("Cifrado Nativo", style="yellow")
    table.add_column("UsageStats", style="magenta")
    table.add_column("Estrategia Primaria", style="white")

    sdks = [sdk] if sdk is not None else sorted(AndroidVersionMatrix.CODENAMES.keys())
    for s in sdks:
        prof = AndroidVersionMatrix.resolve_profile(s)
        table.add_row(
            str(prof.sdk_int),
            f"Android {prof.version_name} ({prof.codename})",
            prof.encryption_scheme.value,
            prof.usagestats_format.value,
            prof.recommended_strategies[0],
        )

    console.print(table)


@app.command("hash")
def cmd_hash(
    file_path: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, help="Archivo de evidencia a verificar"),
    ],
) -> None:
    """Calcula SHA-256 (primario NIST), SHA-1 y MD5 en un único pase de lectura."""
    with open(file_path, "rb") as fp:
        res = MultiHasher.hash_stream(fp)

    table = Table(title=f"Certificación Criptográfica: {file_path.name}")
    table.add_column("Propiedad / Algoritmo", style="cyan")
    table.add_column("Valor Forense", style="bold green", no_wrap=True)
    table.add_row("Tamaño (Bytes)", str(res.size_bytes))
    table.add_row("SHA-256 (Primario US/NIST)", res.sha256)
    table.add_row("SHA-1", res.sha1)
    table.add_row("MD5 (Legado)", res.md5)
    console.print(table)


@app.command("verify-prcc")
def cmd_verify_prcc(
    file_path: Annotated[
        Path,
        typer.Argument(
            exists=True, readable=True, help="Archivo de evidencia recibida en laboratorio"
        ),
    ],
    expected_sha256: Annotated[
        str,
        typer.Argument(help="Hash Génesis SHA-256 (64 caracteres) registrado en la Planilla PRCC"),
    ],
) -> None:
    """[Fase F1/F2 FCCO] Verifica concordancia bit a bit entre el Hash Génesis de la PRCC y el archivo."""
    res = verify_prcc_genesis_sha256(file_path, expected_sha256)

    table = Table(title="Verificación de Integridad PRCC (COPP Art. 187 / ISO/IEC 27037)")
    table.add_column("Campo Pericial", style="cyan")
    table.add_column("Valor", style="white", no_wrap=True)
    table.add_row("Evidencia", res.evidence_path)
    table.add_row("Hash Génesis Esperado (PRCC)", res.expected_genesis_sha256)
    table.add_row("Hash Calculado en Laboratorio", res.calculated_sha256)
    table.add_row(
        "Estado Etapa F3 (Análisis)",
        "[bold green]DESBLOQUEADA (100% ÍNTEGRA)[/bold green]"
        if res.verified_match
        else "[bold red]BLOQUEADA (DISCREPANCIA CRÍTICA)[/bold red]",
    )
    console.print(table)

    if not res.verified_match:
        console.print(f"[bold red]{res.compliance_message}[/bold red]")
        raise typer.Exit(code=2)
    console.print(f"[bold green]{res.compliance_message}[/bold green]")


@app.command("validate-imei")
def cmd_validate_imei(
    imei: Annotated[
        str,
        typer.Argument(help="Número IMEI de 15 dígitos del dispositivo móvil"),
    ],
) -> None:
    """[Fase F1 FCCO] Valida matemáticamente un número IMEI (15 dígitos) mediante el algoritmo de Luhn."""
    is_valid = validate_imei_luhn(imei)
    if is_valid:
        console.print(
            f"[bold green][OK] IMEI VÁLIDO (Algoritmo Luhn superado):[/bold green] {imei}"
        )
    else:
        console.print(
            f"[bold red][ERROR] IMEI INVÁLIDO (Fallo de verificación Luhn / 15 dígitos):[/bold red] {imei}"
        )
        raise typer.Exit(code=1)


@app.command("enforce-airplane")
def cmd_enforce_airplane(
    output_dir: Annotated[
        Path,
        typer.Argument(
            help="Directorio donde guardar la captura PNG de Modo Avión y el Acta JSON F1"
        ),
    ],
    serial: Annotated[
        str | None,
        typer.Option("--serial", "-s", help="Serial ADB del dispositivo (opcional)"),
    ] = None,
    auto_enable: Annotated[
        bool,
        typer.Option(
            "--auto-enable/--verify-only",
            help="Activar automáticamente Modo Avión + apagar Wi-Fi/Datos si estaba desactivado",
        ),
    ] = True,
    expand_settings: Annotated[
        bool,
        typer.Option(
            "--expand-settings",
            help="Desplegar panel de ajustes rápidos antes del screenshot para mostrar icono de avión",
        ),
    ] = False,
) -> None:
    """[Fase F1 FCCO] Verifica o activa automáticamente el Modo Avión al conectar por USB y toma screenshot PNG en RAM con SHA-256."""
    engine = AdbForensicEngine()
    audit = engine.verify_or_enable_airplane_mode(
        output_dir=output_dir,
        serial=serial,
        auto_enable=auto_enable,
        capture_screenshot_proof=True,
        expand_quick_settings=expand_settings,
    )

    table = Table(
        title="Auditoría de Aislamiento Radioeléctrico (Fase F1 — Modo Avión + Screenshot)"
    )
    table.add_column("Parámetro Forense", style="cyan")
    table.add_column("Resultado Certificado", style="bold green", no_wrap=True)
    table.add_row("Dispositivo (Serial)", audit.serial)
    table.add_row("Modo Avión Activo", "SÍ (AISLADO)" if audit.airplane_mode_enabled else "NO")
    table.add_row(
        "Activado Automáticamente por IPEDPY",
        "SÍ (cmd connectivity / settings)"
        if audit.auto_activated_by_examiner
        else "No requerido (ya estaba activo)",
    )
    table.add_row("Captura de Pantalla (RAM)", audit.screenshot_path or "—")
    table.add_row("SHA-256 del Screenshot PNG", audit.screenshot_sha256 or "—")
    table.add_row("SHA-256 de Jerarquía UI XML", audit.ui_hierarchy_xml_sha256 or "—")
    table.add_row("Dictamen Fase F1", audit.compliance_status)
    console.print(table)


@app.command("extract-usb")
def cmd_extract_usb(
    output_tar: Annotated[
        Path,
        typer.Argument(
            help="Ruta del contenedor .tar de salida (ej. Z:\\evidencias_f1_f2\\Extraccion_USB.tar)"
        ),
    ],
    case_number: Annotated[
        str,
        typer.Option("--case-number", "-c", help="Número de expediente judicial"),
    ] = "CASE-2026-001",
    serial: Annotated[
        str | None,
        typer.Option("--serial", "-s", help="Serial ADB del dispositivo (opcional)"),
    ] = None,
    scroll_frames: Annotated[
        int,
        typer.Option(
            "--scroll-frames",
            help="Cantidad de capturas secuenciales con Auto-Scroll en RAM (0 = solo captura F1 inicial)",
        ),
    ] = 0,
) -> None:
    """[Fase F1 FCCO] Ejecuta la extracción USB en vivo Todo-en-Uno (Modo Avión + IMEI + Content Providers + Dumpsys + Auto-Scroll) hacia un .tar sellado."""
    extractor = LiveAndroidExtractor()
    report = extractor.extract_live_usb_to_tar(
        output_tar_path=output_tar,
        case_id=case_number,
        serial=serial,
        auto_airplane_mode=True,
        scroll_frames=scroll_frames,
    )

    table = Table(title=f"Extracción Forense USB en Vivo (Fase F1) — Caso {case_number}")
    table.add_column("Métrica / Certificación", style="cyan")
    table.add_column("Valor Pericial", style="bold green", no_wrap=True)
    table.add_row(
        "Dispositivo",
        f"{report.device_identity.manufacturer} {report.device_identity.model} (Android {report.device_identity.android_version}, SDK {report.device_identity.sdk_int})",
    )
    table.add_row(
        "IMEI Slot 1 (Luhn)",
        f"{report.imei_slot_1 or 'N/A'} ({'VÁLIDO' if report.imei_slot_1_luhn_valid else 'N/A'})",
    )
    table.add_row(
        "IMEI Slot 2 (Luhn)",
        f"{report.imei_slot_2 or 'N/A'} ({'VÁLIDO' if report.imei_slot_2_luhn_valid else 'N/A'})",
    )
    table.add_row(
        "Modo Avión (Aislamiento RF)",
        "ACTIVO Y CERTIFICADO" if report.airplane_audit.airplane_mode_enabled else "INACTIVO",
    )
    table.add_row("Pantallas Auto-Scroll Capturadas", str(report.scrolling_frames_captured))
    table.add_row("Contenedor POSIX PAX TAR", str(report.tar_summary.tar_path))
    table.add_row("HASH GÉNESIS SHA-256 (PRCC)", report.tar_summary.container_sha256)
    console.print(table)


@app.command("sanitize-f5")
def cmd_sanitize_f5(
    work_dir: Annotated[
        Path,
        typer.Argument(
            help="Directorio de copia de trabajo a sanitizar (Zeroization NIST SP 800-88)"
        ),
    ],
    cert_output: Annotated[
        Path,
        typer.Argument(help="Ruta de salida para el Certificado/Acta JSON de Sanitización"),
    ],
    case_number: Annotated[
        str,
        typer.Option("--case-number", "-c", help="Número de expediente judicial"),
    ] = "CASE-2026-001",
    examiner: Annotated[
        str,
        typer.Option("--examiner", "-e", help="Nombre del perito responsable"),
    ] = "Forensic Examiner",
) -> None:
    """[Fase F5 FCCO] Sanitiza con ceros (NIST SP 800-88 Rev. 1) una carpeta de trabajo y emite certificado firmado."""
    cert = sanitize_work_directory_nist800_88(
        target_dir=work_dir,
        case_number=case_number,
        examiner=examiner,
        cert_output_path=cert_output,
    )
    console.print(
        f"[bold green][OK] Sanitización NIST SP 800-88 completada ({cert.files_zeroized_count} archivos purgados).[/bold green]"
    )
    console.print(f"[cyan]Certificado SHA-256:[/cyan] {cert.certificate_sha256}")


@app.command("unpack-ab")
def cmd_unpack_ab(
    ab_file: Annotated[
        Path,
        typer.Argument(exists=True, help="Archivo .ab de Android Backup"),
    ],
    output_tar: Annotated[
        Path,
        typer.Argument(help="Ruta de salida para el contenedor .tar"),
    ],
    password: Annotated[
        str | None,
        typer.Option("--password", "-p", help="Contraseña si el .ab está cifrado con AES-256"),
    ] = None,
) -> None:
    """Desempaqueta un respaldo .ab de Android nativamente en Python (sin Java ni abe.jar)."""
    sha256_hex, header = AndroidBackupUnpacker.unpack_file(ab_file, output_tar, password=password)
    console.print(
        f"[bold green][OK] Backup Android v{header.version} desempaquetado con éxito:[/bold green] {output_tar}"
    )
    console.print(f"[cyan]SHA-256 del contenedor TAR:[/cyan] {sha256_hex}")


@app.command("seal-vault")
def cmd_seal_vault(
    input_file: Annotated[
        Path,
        typer.Argument(exists=True, help="Archivo de evidencia a sellar"),
    ],
    output_vault: Annotated[
        Path,
        typer.Argument(help="Archivo de salida .ipedv"),
    ],
    case_id: Annotated[
        str,
        typer.Option("--case-id", "-c", help="Identificador único del expediente judicial"),
    ],
    passphrase: Annotated[
        str,
        typer.Option("--passphrase", "-k", help="Frase de paso del perito para Argon2id"),
    ],
) -> None:
    """Sella y cifra un archivo de evidencia con Argon2id (RFC 9106) y AES-256-GCM."""
    raw_bytes = input_file.read_bytes()
    sealed = ArgonVault.seal_evidence(raw_bytes, passphrase=passphrase, case_id=case_id)
    output_vault.write_bytes(sealed)
    console.print(
        f"[bold green][OK] Bóveda Argon2id + AES-256-GCM creada:[/bold green] {output_vault}"
    )


@app.command("process")
def cmd_process(
    source_path: Annotated[
        Path,
        typer.Argument(exists=True, help="Carpeta o contenedor forense (.tar, .zip, .ufdr, .ab)"),
    ],
    output_dir: Annotated[
        Path,
        typer.Argument(help="Directorio de salida del caso procesado"),
    ],
    case_number: Annotated[
        str,
        typer.Option("--case-number", "-c", help="Número de expediente judicial"),
    ] = "CASE-2026-001",
    examiner: Annotated[
        str,
        typer.Option("--examiner", "-e", help="Nombre del perito forense"),
    ] = "Forensic Examiner",
    passphrase: Annotated[
        str,
        typer.Option(
            "--passphrase",
            "-k",
            help="Frase de paso para firmar la cadena de custodia con Argon2id",
        ),
    ] = "IPEDPY-Default-Custody-Key",
    ab_password: Annotated[
        str | None,
        typer.Option("--ab-password", help="Contraseña opcional si la fuente es un .ab cifrado"),
    ] = None,
) -> None:
    """Ejecuta el pipeline forense completo sobre una carpeta o imagen (.tar/.zip/.ufdr/.ab)."""
    case_info = CaseInfo(
        case_number=case_number,
        investigator=examiner,
        description=f"Procesamiento Forense de {source_path.name}",
        output_dir=output_dir,
    )
    datasource: DataSource
    if source_path.is_dir():
        datasource = FolderDataSource(source_path)
    elif source_path.suffix.lower() in (".dd", ".raw", ".img"):
        datasource = RawNtfsDataSource(source_path)
    else:
        datasource = ArchiveDataSource(source_path, ab_password=ab_password)

    pipeline = ForensicPipeline(case_info=case_info, passphrase=passphrase)
    result = pipeline.run(datasource)

    table = Table(title=f"Resumen de Procesamiento Forense — Caso {case_number}")
    table.add_column("Métrica / Entregable", style="cyan")
    table.add_column("Resultado", style="bold green", no_wrap=True)
    table.add_row("Ítems y Sub-ítems Procesados", str(len(result.processed_items)))
    table.add_row("Alertas Spyware / MVT", str(result.threat_alerts_count))
    table.add_row("Dictamen HTML Interactivo", str(result.html_report_path))
    table.add_row("Exportación JSON (ISO 27050)", str(result.json_report_path))
    table.add_row("Exportación CSV", str(result.csv_report_path))
    table.add_row("Índice de Búsqueda FTS5", str(result.index_db_path))
    table.add_row("Cadena de Custodia Argon2id", str(result.custody_log_path))
    console.print(table)


@app.command("search")
def cmd_search(
    case_dir: Annotated[
        Path,
        typer.Argument(exists=True, help="Directorio del caso procesado que contiene index.sqlite"),
    ],
    query: Annotated[
        str,
        typer.Argument(help="Consulta de texto completo FTS5 o término booleano"),
    ],
) -> None:
    """Realiza búsquedas de texto completo (FTS5) sobre el índice de un caso procesado."""
    db_path = case_dir / "index.sqlite" if case_dir.is_dir() else case_dir
    idx = ForensicSearchIndex(db_path)
    try:
        hits = idx.search(query)
    finally:
        idx.close()

    table = Table(title=f"Resultados de Búsqueda FTS5 para '{query}' ({len(hits)} coincidencias)")
    table.add_column("ID", style="cyan", justify="right")
    table.add_column("Nombre", style="bold green")
    table.add_column("Categorías", style="magenta")
    table.add_column("SHA-256", style="yellow", no_wrap=True)
    table.add_column("Extracto", style="white")

    for h in hits:
        table.add_row(
            str(h.item_id),
            h.name,
            ", ".join(h.categories),
            (h.sha256 or "—")[:16] + ("…" if h.sha256 else ""),
            h.snippet[:80],
        )
    console.print(table)


if __name__ == "__main__":
    app()
