<#
.SYNOPSIS
    Constructor del Contenedor de Disco Duro Virtual Forense Windows (IPEDPY_Forensic_Lab.vhdx -> Z:\).
.DESCRIPTION
    Crea un archivo de unidad virtual nativa de Windows (.vhdx) con tabla GPT y sistema NTFS,
    pre-aprovisionado con la jerarquía canónica SHA256.US / FCCO:
      - Z:\bin\iped\            (Motor IPEDPY + Entorno Python .venv precompilado)
      - Z:\bin\platform-tools\  (adb.exe y fastboot.exe oficiales de Google)
      - Z:\evidencias_f1_f2\    (Bandeja de recepción e ingesta con Hash Génesis PRCC)
      - Z:\casos_f3\            (Copias de trabajo pericial e índices SQLite FTS5)
      - Z:\dictamenes_f4\       (Reportes interactivos report.html y JSON ISO/IEC 27050)
      - Z:\sanitizacion_f5\     (Certificados de sanitización NIST SP 800-88 Rev. 1)
    Finalmente desmonta el .vhdx y genera su sidecar criptográfico .vhdx.sha256.
#>

param(
    [string]$OutputVhdxPath = "",
    [int]$SizeMB = 4096,
    [string]$DriveLetter = "Z"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $OutputVhdxPath) {
    $DistDir = Join-Path $ProjectRoot "dist"
    if (-not (Test-Path $DistDir)) {
        New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
    }
    $OutputVhdxPath = Join-Path $DistDir "IPEDPY_Forensic_Lab.vhdx"
}

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  CONSTRUCTOR DE UNIDAD VIRTUAL FORENSE .VHDX (SHA256.US / IPEDPY)   " -ForegroundColor Green
Write-Host "=====================================================================" -ForegroundColor Cyan

# 1. Asegurar que el entorno local de IPEDPY esté instalado antes de empaquetarlo en el .vhdx
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Host "[1/4] Construyendo primero el entorno forense local..." -ForegroundColor Yellow
    & (Join-Path $ProjectRoot "install_windows.ps1")
}

# 2. Eliminar .vhdx previo si existe
if (Test-Path $OutputVhdxPath) {
    Remove-Item -Path $OutputVhdxPath -Force
}

# 3. Crear, inicializar en GPT y formatear el volumen .vhdx en la unidad Z:\ mediante DiskPart
Write-Host "[2/4] Creando disco virtual $OutputVhdxPath ($SizeMB MB -> ${DriveLetter}:\)..." -ForegroundColor Yellow
$DiskpartScript = Join-Path $env:TEMP "ipedpy_create_vhdx.txt"
@"
create vdisk file="$OutputVhdxPath" maximum=$SizeMB type=expandable
select vdisk file="$OutputVhdxPath"
attach vdisk
convert gpt
create partition primary
format fs=ntfs label="SHA256_US_LAB" quick
assign letter=$DriveLetter
exit
"@ | Set-Content -Path $DiskpartScript -Encoding ASCII

diskpart /s $DiskpartScript | Out-Null
Remove-Item -Path $DiskpartScript -Force -ErrorAction SilentlyContinue

$TargetDrive = "${DriveLetter}:\"
if (-not (Test-Path $TargetDrive)) {
    throw "No se pudo montar la unidad virtual $TargetDrive. Ejecute PowerShell como Administrador para crear archivos .vhdx."
}

# 4. Aprovisionar estructura canónica F0-F5 (SHA256.US / FCCO) dentro de Z:\
Write-Host "[3/4] Copiando motor IPEDPY, ADB y estructura canónica F0-F5 a $TargetDrive..." -ForegroundColor Yellow
$Dirs = @(
    "bin\iped",
    "bin\platform-tools",
    "evidencias_f1_f2",
    "casos_f3",
    "dictamenes_f4",
    "sanitizacion_f5"
)
foreach ($d in $Dirs) {
    New-Item -ItemType Directory -Path (Join-Path $TargetDrive $d) -Force | Out-Null
}

# Copiar código fuente, lanzadores y entorno .venv a Z:\bin\iped
$DestIped = Join-Path $TargetDrive "bin\iped"
Copy-Item -Path (Join-Path $ProjectRoot "src") -Destination $DestIped -Recurse -Force
Copy-Item -Path (Join-Path $ProjectRoot "pyproject.toml") -Destination $DestIped -Force
Copy-Item -Path (Join-Path $ProjectRoot "README.md") -Destination $DestIped -Force
Copy-Item -Path (Join-Path $ProjectRoot "cli.py") -Destination $DestIped -Force
Copy-Item -Path (Join-Path $ProjectRoot "cli.bat") -Destination $TargetDrive -Force
Copy-Item -Path (Join-Path $ProjectRoot "ipedpy.bat") -Destination $DestIped -Force

if (Test-Path (Join-Path $ProjectRoot ".venv")) {
    Copy-Item -Path (Join-Path $ProjectRoot ".venv") -Destination $DestIped -Recurse -Force
}

$LocalPlatformTools = Join-Path $env:LOCALAPPDATA "IPEDPY\platform-tools"
if (Test-Path $LocalPlatformTools) {
    Copy-Item -Path "$LocalPlatformTools\*" -Destination (Join-Path $TargetDrive "bin\platform-tools") -Recurse -Force
}

# 5. Desmontar limpiamente el .vhdx y certificar su SHA-256
Write-Host "[4/4] Desmontando unidad .vhdx y calculando firma SHA-256..." -ForegroundColor Yellow
$DetachScript = Join-Path $env:TEMP "ipedpy_detach_vhdx.txt"
@"
select vdisk file="$OutputVhdxPath"
detach vdisk
exit
"@ | Set-Content -Path $DetachScript -Encoding ASCII

diskpart /s $DetachScript | Out-Null
Remove-Item -Path $DetachScript -Force -ErrorAction SilentlyContinue

$VhdxHash = (Get-FileHash -Path $OutputVhdxPath -Algorithm SHA256).Hash.ToLower()
$SidecarPath = "$OutputVhdxPath.sha256"
"$VhdxHash  $(Split-Path -Leaf $OutputVhdxPath)" | Set-Content -Path $SidecarPath -Encoding UTF8

Write-Host "`n=====================================================================" -ForegroundColor Cyan
Write-Host "  CONTENEDOR .VHDX CREADO Y CERTIFICADO CON EXITO                    " -ForegroundColor Green
Write-Host "  Archivo VHDX : $OutputVhdxPath" -ForegroundColor White
Write-Host "  SHA-256      : $VhdxHash" -ForegroundColor Yellow
Write-Host "  Sidecar      : $SidecarPath" -ForegroundColor Gray
Write-Host "=====================================================================" -ForegroundColor Cyan
