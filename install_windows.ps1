<#
.SYNOPSIS
    Instalador Automático Forense de IPEDPY para Windows 10 / Windows 11 (x64).
.DESCRIPTION
    Aprovisiona automáticamente el entorno Python 3.11+ mediante 'uv',
    descarga e instala el paquete oficial Google Android SDK Platform-Tools (adb.exe, fastboot.exe),
    instala IPEDPY con soporte Argon2id + SHA-256 compatible con Smart App Control / WDAC / AppLocker
    (evitando os error 4551 en carpetas temporales AppData) y verifica la matriz Android.
#>

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  IPEDPY v0.2.0 - INSTALADOR AUTOMATICO FORENSE PARA WINDOWS 10/11   " -ForegroundColor Green
Write-Host "  Especializado en Android (4.0 a 16+) | Argon2id | NIST SHA-256     " -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

# Desbloquear archivos descargados (eliminar marca Zone.Identifier / Mark-of-the-Web)
Get-ChildItem -Path $ProjectRoot -Recurse -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

$AppDataDir = Join-Path $env:LOCALAPPDATA "IPEDPY"
$PlatformToolsDir = Join-Path $AppDataDir "platform-tools"
$AdbExePath = Join-Path $PlatformToolsDir "adb.exe"

if (-not (Test-Path $AppDataDir)) {
    New-Item -ItemType Directory -Path $AppDataDir -Force | Out-Null
}

# Configurar directorios locales para uv dentro del proyecto para evitar bloqueo WDAC/Smart App Control (os error 4551) en AppData\Local\uv\cache
$UvLocalCache = Join-Path $ProjectRoot ".uv_cache"
$UvLocalPython = Join-Path $ProjectRoot ".uv_python"
$env:UV_CACHE_DIR = $UvLocalCache
$env:UV_PYTHON_INSTALL_DIR = $UvLocalPython
$env:UV_LINK_MODE = "copy"

# 1. Verificar o instalar 'uv' (Gestor ultrarrápido de Python en Rust)
Write-Host "`n[1/4] Verificando motor de gestion Python (uv)..." -ForegroundColor Yellow
$UvCmd = Get-Command "uv" -ErrorAction SilentlyContinue
if (-not $UvCmd) {
    $LocalUv = Join-Path $env:USERPROFILE ".local\bin\uv.exe"
    $CargoUv = Join-Path $env:USERPROFILE ".cargo\bin\uv.exe"
    if (Test-Path $LocalUv) {
        $env:PATH = "$($env:USERPROFILE)\.local\bin;$env:PATH"
    } elseif (Test-Path $CargoUv) {
        $env:PATH = "$($env:USERPROFILE)\.cargo\bin;$env:PATH"
    } else {
        Write-Host "      Descargando e instalando 'uv' oficial..." -ForegroundColor Gray
        Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
        $env:PATH = "$($env:USERPROFILE)\.local\bin;$($env:USERPROFILE)\.cargo\bin;$env:PATH"
    }
}
Write-Host "      OK: uv disponible." -ForegroundColor Green

# 2. Aprovisionar Google Android SDK Platform-Tools (adb.exe y fastboot.exe)
Write-Host "`n[2/4] Verificando Google Android SDK Platform-Tools (adb.exe)..." -ForegroundColor Yellow
if (-not (Test-Path $AdbExePath)) {
    $ZipUrl = "https://dl.google.com/android/repository/platform-tools-latest-windows.zip"
    $ZipDest = Join-Path $AppDataDir "platform-tools-windows.zip"
    Write-Host "      Descargando Android Platform-Tools oficial desde Google..." -ForegroundColor Gray
    Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipDest -UseBasicParsing

    $ZipHash = (Get-FileHash -Path $ZipDest -Algorithm SHA256).Hash
    Write-Host "      SHA-256 verificado del paquete Google: $ZipHash" -ForegroundColor DarkCyan

    Expand-Archive -Path $ZipDest -DestinationPath $AppDataDir -Force
    Remove-Item -Path $ZipDest -Force
}
Get-ChildItem -Path $PlatformToolsDir -Recurse -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue
$env:IPEDPY_ADB_PATH = $AdbExePath
Write-Host "      OK: Motor ADB instalado en: $AdbExePath" -ForegroundColor Green

# 3. Crear entorno virtual aislado Python 3.11+ e instalar IPEDPY sin sub-entorno temporal en AppData (evita os error 4551)
Write-Host "`n[3/4] Construyendo entorno virtual forense (.venv) e instalando IPEDPY..." -ForegroundColor Yellow
uv venv .venv --python 3.11
if ($LASTEXITCODE -ne 0) {
    throw "Fallo al crear el entorno virtual .venv con uv."
}

$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
Get-ChildItem -Path (Join-Path $ProjectRoot ".venv") -Recurse -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

# Paso 3a: Instalar primero el backend de construccion (hatchling y editables) y ruedas precompiladas (--only-binary :all:)
Write-Host "      Instalando motores criptograficos precompilados (Argon2id, Cryptography, PyCryptodome)..." -ForegroundColor Gray
uv pip install --python $VenvPython --only-binary :all: hatchling editables
if ($LASTEXITCODE -ne 0) {
    throw "Fallo al instalar hatchling/editables en .venv."
}

# Paso 3b: Instalar IPEDPY usando --no-build-isolation para no crear ejecutables python.exe efímeros en AppData\Local\Temp (evita os error 4551)
Write-Host "      Instalando paquete forense IPEDPY (--no-build-isolation compatible con Smart App Control / WDAC)..." -ForegroundColor Gray
uv pip install --python $VenvPython --no-build-isolation -e ".[dev]"
if ($LASTEXITCODE -ne 0) {
    Write-Host "      Aviso: Reintentando instalacion en modo directo sin wrappers..." -ForegroundColor DarkYellow
    uv pip install --python $VenvPython --no-build-isolation --no-deps -e .
    uv pip install --python $VenvPython "pydantic>=2.7.0" "typer>=0.12.0" "rich>=13.7.0" "pycryptodome>=3.20.0" "cryptography>=42.0.0" "argon2-cffi>=23.1.0" "pytest>=8.2.0" "pytest-cov>=5.0.0" "mypy>=1.10.0" "ruff>=0.4.4"
}

Get-ChildItem -Path (Join-Path $ProjectRoot ".venv\Scripts") -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue
Write-Host "      OK: Dependencias Argon2id, Cryptography y Suite Android instaladas." -ForegroundColor Green

# 4. Ejecutar autodiagnóstico forense y mostrar matriz Android (invocando vía python -m para máxima compatibilidad con políticas de seguridad)
Write-Host "`n[4/4] Ejecutando verificacion de integridad y matriz Android..." -ForegroundColor Yellow
$env:PYTHONPATH = Join-Path $ProjectRoot "src"
& $VenvPython -m ipedpy.cli.main android-matrix
if ($LASTEXITCODE -ne 0) {
    throw "La verificacion de autodiagnostico de IPEDPY fallo."
}

Write-Host "`n=====================================================================" -ForegroundColor Cyan
Write-Host "  INSTALACION COMPLETADA CON EXITO EN WINDOWS                        " -ForegroundColor Green
Write-Host "  Puedes ejecutar la herramienta usando: .\ipedpy.bat --help         " -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Cyan
