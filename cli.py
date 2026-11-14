#!/usr/bin/env python3
"""
SHA256.US — IPEDPY LAB FORENSE & COMPLIANCE OFFICER (Fases F0 a F5)
Consola Interactiva Cyber-Legal de Adquisición, Análisis Móvil Android (4.0 a 16+)
y Gestión de Unidad Virtual Forense Windows (.VHDX -> Z:\\).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path

# Activar soporte de colores ANSI y UTF-8 en terminales de Windows
if sys.platform == "win32":
    os.system("color")
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8")
        except Exception:
            pass

# Asegurar que src/ esté en sys.path cuando se invoca cli.py directamente
ROOT_DIR = Path(__file__).parent.resolve()
SRC_DIR = ROOT_DIR / "src"
if SRC_DIR.exists() and str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ipedpy.android.adb_engine import AdbForensicEngine  # noqa: E402
from ipedpy.android.live_extractor import LiveAndroidExtractor  # noqa: E402
from ipedpy.core.case import CaseInfo  # noqa: E402
from ipedpy.core.datasource import DataSource  # noqa: E402
from ipedpy.datasource.archive import ArchiveDataSource  # noqa: E402
from ipedpy.datasource.folder import FolderDataSource  # noqa: E402
from ipedpy.engine.pipeline import ForensicPipeline  # noqa: E402
from ipedpy.hashing.hasher import MultiHasher  # noqa: E402
from ipedpy.index.search_engine import ForensicSearchIndex  # noqa: E402
from ipedpy.windows.vhdx_manager import (  # noqa: E402
    ForensicDriveLayout,
    sanitize_work_directory_nist800_88,
    validate_imei_luhn,
    verify_prcc_genesis_sha256,
)

# Paleta de colores oficial Cyber-Legal Blueprint (SHA256.US / FCCO)
VERDE = "\033[38;2;0;255;65m"  # #00FF41 - Verde Terminal
AMARILLO = "\033[38;2;254;207;6m"  # #FECF06 - Amarillo Oro
LIMA = "\033[38;2;157;255;0m"  # #9DFF00 - Lima/Chartreuse Neón
ROJO = "\033[38;2;255;69;0m"  # #FF4500 - Alerta Crítica
CYAN = "\033[38;2;0;210;255m"  # #00D2FF - Azul Ciber
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

OK_ICON = "[OK]"
ERR_ICON = "[ERROR]"
WARN_ICON = "[AVISO]"

BANNER = f"""{AMARILLO}{BOLD}
   _____ _    _    /\\   ___  _____  _____     _   _  _____
  / ____| |  | |  /  \\ |__ \\| ____|/ ____|   | | | |/ ____|
 | (___ | |__| | / /\\ \\   ) | |__ | (___  .  | | | | (___
  \\___ \\|  __  |/ ____ \\ / /|___ \\|___ \\     | | | |\\___ \\
  ____) | |  | / /    \\ \\/ /_ ___| |___) | . | |_| |____) |
 |_____/|_|  |_/_/    \\_\\____|____/_____/     \\___/|_____/
{VERDE}        SHA256.US — IPEDPY LAB FORENSE MOVIL v0.2.0
{LIMA}   Argon2id (RFC 9106) · Android 4.0–16+ · Unidad Virtual .VHDX (Z:\\){RESET}
"""


def get_active_forensic_layout() -> ForensicDriveLayout:
    """Devuelve el layout en Z:\\ si está montado en Windows, o forensic_drive_z local."""
    z_drive = Path("Z:/")
    if platform.system().lower() == "windows" and z_drive.exists():
        layout = ForensicDriveLayout.for_root(z_drive)
    else:
        layout = ForensicDriveLayout.for_root(ROOT_DIR / "forensic_drive_z")
    layout.ensure_directories()
    return layout


def check_environment() -> None:
    """Diagnóstico completo del entorno pericial y la unidad virtual Z:\\."""
    print(f"\n{AMARILLO}{BOLD}=== DIAGNÓSTICO DEL LABORATORIO FORENSE (F0 / F1) ==={RESET}\n")

    # 1. Python
    py_ver = sys.version.split()[0]
    print(f"{VERDE}{OK_ICON} Intérprete Python:{RESET} v{py_ver} ({sys.executable})")

    # 2. Unidad Virtual Z:\ (.vhdx / subst)
    z_exists = Path("Z:/").exists() if sys.platform == "win32" else False
    layout = get_active_forensic_layout()
    if z_exists:
        print(f"{VERDE}{OK_ICON} Unidad Virtual Forense (Z:\\):{RESET} MONTADA Y ACTIVA")
    else:
        print(
            f"{AMARILLO}{WARN_ICON} Unidad Virtual Z:\\:{RESET} Usando contenedor local en {layout.drive_root}"
        )

    # 3. Motor ADB
    adb_bin = AdbForensicEngine.locate_adb_binary()
    if adb_bin.is_file() or shutil.which(str(adb_bin)):
        print(f"{VERDE}{OK_ICON} Motor Google ADB:{RESET} {adb_bin}")
    else:
        print(
            f"{AMARILLO}{WARN_ICON} Motor ADB:{RESET} No detectado aún (ejecute install_windows.bat)"
        )

    # 4. Estructura Canónica F1–F5
    print(f"{CYAN}  ├─ Bandeja F1/F2 (Evidencias):{RESET} {layout.evidencias_f1_f2}")
    print(f"{CYAN}  ├─ Bandeja F3 (Casos Activos):{RESET} {layout.casos_f3}")
    print(f"{CYAN}  ├─ Bandeja F4 (Dictámenes)   :{RESET} {layout.dictamenes_f4}")
    print(f"{CYAN}  └─ Bandeja F5 (Sanitización) :{RESET} {layout.sanitizacion_f5}\n")


def action_validate_imei() -> None:
    """[Fase F1] Validación matemática de IMEI de 15 dígitos mediante Algoritmo de Luhn."""
    imei = input(
        f"\n{LIMA}Ingrese el número IMEI (15 dígitos) del dispositivo móvil: {RESET}"
    ).strip()
    if validate_imei_luhn(imei):
        print(
            f"\n{VERDE}{BOLD}{OK_ICON} IMEI VÁLIDO (Algoritmo de Luhn superado): {imei}{RESET}"
            f"\n{DIM}Apto para asentar en el Acta de Obtención por Consignación y Planilla PRCC.{RESET}"
        )
    else:
        print(
            f"\n{ROJO}{BOLD}{ERR_ICON} ALERTA: IMEI INVÁLIDO ({imei}).{RESET}"
            f"\n{ROJO}Verifique los 15 dígitos marcando *#06# o revisando la bandeja SIM.{RESET}"
        )


def action_verify_prcc_hash() -> None:
    """[Fase F1/F2] Cálculo de Hash Génesis SHA-256 (64 chars) y cotejo bloqueante para la PRCC."""
    raw_path = (
        input(f"\n{LIMA}Ruta del archivo o contenedor de evidencia: {RESET}").strip().strip('"')
    )
    ev_path = Path(raw_path)
    if not ev_path.is_file():
        print(f"{ROJO}{ERR_ICON} El archivo no existe: {ev_path}{RESET}")
        return

    expected = input(
        f"{LIMA}Hash Génesis SHA-256 de la PRCC (deje vacío si apenas va a generar el Hash Génesis inicial): {RESET}"
    ).strip()

    if not expected:
        with open(ev_path, "rb") as fp:
            res = MultiHasher.hash_stream(fp)
        print(f"\n{AMARILLO}{BOLD}=== CERTIFICADO DE HASH GÉNESIS (FASE F1 - PRCC) ==={RESET}")
        print(f" {CYAN}Archivo :{RESET} {ev_path.name} ({res.size_bytes} bytes)")
        print(f" {VERDE}{BOLD}SHA-256 :{RESET} {VERDE}{res.sha256}{RESET}")
        print(f" {CYAN}SHA-1   :{RESET} {res.sha1}")
        print(f" {CYAN}MD5     :{RESET} {res.md5}")
        return

    try:
        vres = verify_prcc_genesis_sha256(ev_path, expected)
    except ValueError as e:
        print(f"{ROJO}{ERR_ICON} Error de formato: {e}{RESET}")
        return

    print(
        f"\n{AMARILLO}{BOLD}=== AUDITORÍA DE RECEPCIÓN EN LABORATORIO (FASE F2 - PRCC) ==={RESET}"
    )
    print(f" {CYAN}Hash Esperado (PRCC) :{RESET} {vres.expected_genesis_sha256}")
    print(f" {CYAN}Hash Calculado (Lab) :{RESET} {vres.calculated_sha256}")
    if vres.verified_match:
        print(f"\n{VERDE}{BOLD}{OK_ICON} {vres.compliance_message}{RESET}")
    else:
        print(f"\n{ROJO}{BOLD}{ERR_ICON} {vres.compliance_message}{RESET}")


def action_process_case() -> None:
    """[Fase F3/F4] Procesa una evidencia móvil en copia de trabajo y abre report.html."""
    layout = get_active_forensic_layout()
    raw_src = (
        input(f"\n{LIMA}Ruta de la evidencia origen (Carpeta, .tar, .zip, .ufdr o .ab): {RESET}")
        .strip()
        .strip('"')
    )
    src_path = Path(raw_src)
    if not src_path.exists():
        print(f"{ROJO}{ERR_ICON} La ruta especificada no existe: {src_path}{RESET}")
        return

    case_num = (
        input(f"{LIMA}Número de Expediente / Actuación [MP-2026-0001]: {RESET}").strip()
        or "MP-2026-0001"
    )
    examiner = (
        input(f"{LIMA}Nombre del Perito Forense [Perito Forense]: {RESET}").strip()
        or "Perito Forense"
    )
    passphrase = (
        input(
            f"{LIMA}Frase de paso Argon2id para sellar Cadena de Custodia [Clave-Lab-2026]: {RESET}"
        ).strip()
        or "Clave-Lab-2026"
    )

    out_dir = layout.casos_f3 / case_num
    case_info = CaseInfo(
        case_number=case_num,
        investigator=examiner,
        description=f"Peritaje Técnico-Científico de {src_path.name}",
        output_dir=out_dir,
    )

    datasource: DataSource = (
        FolderDataSource(src_path) if src_path.is_dir() else ArchiveDataSource(src_path)
    )
    print(f"\n{VERDE}[>>] Ejecutando Pipeline Forense IPEDPY en {out_dir}...{RESET}")
    pipeline = ForensicPipeline(case_info=case_info, passphrase=passphrase)
    result = pipeline.run(datasource)

    # Copiar dictamen HTML también a la bandeja canónica F4
    f4_report = layout.dictamenes_f4 / f"Dictamen_{case_num}.html"
    shutil.copy2(result.html_report_path, f4_report)

    print(f"\n{VERDE}{BOLD}{OK_ICON} PERITAJE COMPLETADO CON ÉXITO{RESET}")
    print(f" {CYAN}Ítems y Sub-ítems analizados :{RESET} {len(result.processed_items)}")
    print(f" {CYAN}Alertas Spyware / MVT        :{RESET} {result.threat_alerts_count}")
    print(f" {CYAN}Dictamen Interactivo (F4)    :{RESET} {result.html_report_path}")
    print(f" {CYAN}Cadena Custodia Argon2id     :{RESET} {result.custody_log_path}")

    try:
        webbrowser.open(result.html_report_path.as_uri())
    except Exception:
        pass


def action_search_fts5() -> None:
    """[Fase F3] Buscador instantáneo SQLite FTS5 sobre un caso procesado."""
    layout = get_active_forensic_layout()
    case_num = (
        input(f"\n{LIMA}Número de Expediente en {layout.casos_f3} [MP-2026-0001]: {RESET}").strip()
        or "MP-2026-0001"
    )
    db_path = layout.casos_f3 / case_num / "index.sqlite"
    if not db_path.is_file():
        print(f"{ROJO}{ERR_ICON} No se encontró el índice FTS5 en: {db_path}{RESET}")
        return

    query = input(
        f"{LIMA}Consulta FTS5 (ej. 'transferencia AND offshore' o número): {RESET}"
    ).strip()
    if not query:
        return

    idx = ForensicSearchIndex(db_path)
    try:
        hits = idx.search(query)
    finally:
        idx.close()

    print(f"\n{AMARILLO}{BOLD}=== RESULTADOS FTS5 ({len(hits)} coincidencias) ==={RESET}")
    for h in hits:
        print(
            f" {VERDE}[ID {h.item_id}]{RESET} {BOLD}{h.name}{RESET} "
            f"| Categorías: {', '.join(h.categories)} | SHA-256: {(h.sha256 or '—')[:16]}…"
        )
        if h.snippet:
            print(f"    {DIM}{h.snippet}{RESET}")


def action_sanitize_f5() -> None:
    """[Fase F5] Sanitización certificada NIST SP 800-88 Rev. 1 de copia de trabajo."""
    layout = get_active_forensic_layout()
    case_num = input(
        f"\n{LIMA}Número de Expediente cuya copia de trabajo en F3 desea sanitizar: {RESET}"
    ).strip()
    if not case_num:
        return
    target_dir = layout.casos_f3 / case_num
    if not target_dir.exists():
        print(f"{ROJO}{ERR_ICON} No existe el directorio de trabajo: {target_dir}{RESET}")
        return

    examiner = (
        input(f"{LIMA}Nombre del Perito Responsable [Perito Forense]: {RESET}").strip()
        or "Perito Forense"
    )
    cert_path = layout.sanitizacion_f5 / f"Acta_Sanitizacion_{case_num}.json"
    cert = sanitize_work_directory_nist800_88(
        target_dir=target_dir,
        case_number=case_num,
        examiner=examiner,
        cert_output_path=cert_path,
    )
    print(
        f"\n{VERDE}{BOLD}{OK_ICON} SANITIZACIÓN NIST SP 800-88 COMPLETADA ({cert.files_zeroized_count} archivos sobreescritos con ceros).{RESET}"
    )
    print(f" {CYAN}Acta JSON de Sanitización :{RESET} {cert_path}")
    print(f" {CYAN}Hash SHA-256 del Acta     :{RESET} {cert.certificate_sha256}")


def action_mount_vhdx() -> None:
    """Monta la unidad virtual Z:\\ (.vhdx o subst) en Windows."""
    if sys.platform != "win32":
        print(
            f"{AMARILLO}{WARN_ICON} El montaje de unidades .vhdx (Z:\\) es exclusivo de Windows.{RESET}"
        )
        return
    script = ROOT_DIR / "scripts" / "windows" / "mount_forensic_vhdx.ps1"
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        check=False,
    )


def action_enforce_airplane_mode() -> None:
    """[Fase F1] Verifica o activa automáticamente el Modo Avión vía USB y toma Screenshot SHA-256 en RAM."""
    layout = get_active_forensic_layout()
    serial_in = input(
        f"\n{LIMA}Serial ADB del dispositivo (deje vacío para usar el teléfono conectado por USB): {RESET}"
    ).strip()
    serial = serial_in or None
    engine = AdbForensicEngine()
    try:
        audit = engine.verify_or_enable_airplane_mode(
            output_dir=layout.evidencias_f1_f2,
            serial=serial,
            auto_enable=True,
            capture_screenshot_proof=True,
            expand_quick_settings=True,
        )
        print(
            f"\n{VERDE}{BOLD}{OK_ICON} {audit.compliance_status}{RESET}"
            f"\n {CYAN}Modo Avión Activo          :{RESET} {'SÍ' if audit.airplane_mode_enabled else 'NO'}"
            f"\n {CYAN}Auto-Activado por Software :{RESET} {'SÍ' if audit.auto_activated_by_examiner else 'No requerido (ya estaba activo)'}"
            f"\n {CYAN}Captura PNG (RAM -> F1)    :{RESET} {audit.screenshot_path}"
            f"\n {CYAN}SHA-256 del Screenshot PNG :{RESET} {audit.screenshot_sha256}"
        )
    except Exception as e:
        print(f"\n{ROJO}{ERR_ICON} No se pudo auditar el dispositivo vía ADB: {e}{RESET}")


def action_extract_usb_live() -> None:
    """[Fase F1] Extracción USB en Vivo Todo-en-Uno (.TAR + Auto-Scroll + Hash Génesis SHA-256)."""
    layout = get_active_forensic_layout()
    case_num = (
        input(f"\n{LIMA}Número de Expediente / Actuación [MP-2026-0001]: {RESET}").strip()
        or "MP-2026-0001"
    )
    serial_in = input(
        f"{LIMA}Serial ADB del dispositivo (deje vacío para usar el teléfono conectado): {RESET}"
    ).strip()
    scroll_in = input(
        f"{LIMA}Cantidad de pantallas con Auto-Scroll en RAM a capturar [0 = solo captura F1]: {RESET}"
    ).strip()
    try:
        scroll_frames = int(scroll_in) if scroll_in else 0
    except ValueError:
        scroll_frames = 0

    out_tar = layout.evidencias_f1_f2 / f"Extraccion_USB_{case_num}.tar"
    extractor = LiveAndroidExtractor()
    try:
        report = extractor.extract_live_usb_to_tar(
            output_tar_path=out_tar,
            case_id=case_num,
            serial=serial_in or None,
            auto_airplane_mode=True,
            scroll_frames=scroll_frames,
        )
        print(
            f"\n{VERDE}{BOLD}{OK_ICON} EXTRACCIÓN USB EN VIVO FINALIZADA CON ÉXITO (FASE F1){RESET}"
            f"\n {CYAN}Dispositivo                :{RESET} {report.device_identity.manufacturer} {report.device_identity.model} (Android {report.device_identity.android_version})"
            f"\n {CYAN}IMEI 1 / IMEI 2            :{RESET} {report.imei_slot_1 or 'N/A'} / {report.imei_slot_2 or 'N/A'}"
            f"\n {CYAN}Aislamiento Modo Avión     :{RESET} {'ACTIVO' if report.airplane_audit.airplane_mode_enabled else 'INACTIVO'}"
            f"\n {CYAN}Capturas Auto-Scroll (RAM) :{RESET} {report.scrolling_frames_captured}"
            f"\n {CYAN}Contenedor Forense (.TAR)  :{RESET} {report.tar_summary.tar_path}"
            f"\n {VERDE}{BOLD}HASH GÉNESIS SHA-256 (PRCC):{RESET} {VERDE}{report.tar_summary.container_sha256}{RESET}"
        )
    except Exception as e:
        print(f"\n{ROJO}{ERR_ICON} Error durante la extracción USB en vivo: {e}{RESET}")


def interactive_menu() -> None:
    """Menú interactivo guiado por las 6 Fases Canónicas ISO / MUCC-2017 (F0 a F5)."""
    while True:
        print(f"\n{AMARILLO}{BOLD}=== CONSOLA PERICIAL GUIADA (CICLO ISO F0 - F5) ==={RESET}")
        print(
            f" {VERDE}1.{RESET} [Fase F0/F1] Diagnóstico del Laboratorio, Unidad Z:\\ y Motor ADB"
        )
        print(
            f" {VERDE}2.{RESET} [Fase F1]    Validar IMEI del Teléfono (Algoritmo Matemático de Luhn)"
        )
        print(
            f" {VERDE}3.{RESET} [Fase F1/F2] Calcular / Verificar Hash Génesis SHA-256 (64 chars) para PRCC"
        )
        print(
            f" {VERDE}4.{RESET} [Fase F3/F4] Procesar Evidencia Móvil Completa + Abrir Dictamen HTML"
        )
        print(
            f" {VERDE}5.{RESET} [Fase F3]    Buscador Forense Instantáneo FTS5 (Chats, Contactos, Spyware)"
        )
        print(
            f" {VERDE}6.{RESET} [Fase F5]    Sanitizar Copia de Trabajo (NIST SP 800-88 Zeroization)"
        )
        print(
            f" {VERDE}7.{RESET} [Unidad Z:\\] Montar / Verificar Unidad Virtual Forense (.VHDX -> Z:\\)"
        )
        print(
            f" {VERDE}8.{RESET} [Fase F1]    Verificar / Activar Modo Avión Automático + Screenshot SHA-256"
        )
        print(
            f" {VERDE}9.{RESET} [Fase F1]    Extracción USB en Vivo Todo-en-Uno (.TAR + Auto-Scroll + Hash Génesis)"
        )
        print(f" {AMARILLO}0.{RESET} Salir del Laboratorio")

        try:
            choice = input(f"\n{LIMA}Selecciona una operación pericial [0-9]: {RESET}").strip()
            if choice == "1":
                check_environment()
            elif choice == "2":
                action_validate_imei()
            elif choice == "3":
                action_verify_prcc_hash()
            elif choice == "4":
                action_process_case()
            elif choice == "5":
                action_search_fts5()
            elif choice == "6":
                action_sanitize_f5()
            elif choice == "7":
                action_mount_vhdx()
            elif choice == "8":
                action_enforce_airplane_mode()
            elif choice == "9":
                action_extract_usb_live()
            elif choice in ("0", "q", "exit", "salir"):
                print(f"\n{VERDE}¡Sesión pericial finalizada con éxito!{RESET}\n")
                break
            else:
                print(f"{ROJO}Opción no válida. Selecciona un número entre 0 y 9.{RESET}")
        except (KeyboardInterrupt, EOFError):
            print(f"\n\n{VERDE}¡Sesión pericial finalizada!{RESET}\n")
            break


def main() -> None:
    print(BANNER)
    check_environment()
    interactive_menu()


if __name__ == "__main__":
    main()
