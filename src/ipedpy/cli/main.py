"""
CLI Forense Empresarial de IPEDPY (Windows 10/11 & Linux).
Especializado en extracción y análisis de dispositivos Android (API 14 a 36+),
criptografía Argon2id (RFC 9106) y verificación SHA-256 (NIST FIPS 180-4).
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from ipedpy.android.ab_unpacker import AndroidBackupUnpacker
from ipedpy.android.version_matrix import AndroidVersionMatrix
from ipedpy.hashing.hasher import MultiHasher
from ipedpy.integrity.argon_kdf import ArgonVault

app = typer.Typer(
    name="ipedpy",
    help="IPEDPY - Suite Forense Móvil en Python (Argon2id + SHA-256 + Android Universal 4.0 a 16+)",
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
        f"[bold green]✔ Backup Android v{header.version} desempaquetado con éxito:[/bold green] {output_tar}"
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
        f"[bold green]✔ Bóveda Argon2id + AES-256-GCM creada:[/bold green] {output_vault}"
    )


if __name__ == "__main__":
    app()
