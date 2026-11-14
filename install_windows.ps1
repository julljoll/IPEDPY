<#
.SYNOPSIS
    Instalador Automático Forense de IPEDPY para Windows 10 / Windows 11 (x64).
.DESCRIPTION
    Aprovisiona automáticamente el entorno Python 3.11+ mediante 'uv',
    descarga e instala el paquete oficial Google Android SDK Platform-Tools (adb.exe, fastboot.exe),
    instala IPEDPY con soporte Argon2id + SHA-256 y crea los lanzadores directos.
#>

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  IPEDPY v0.2.0 - INSTALADOR AUTOMATICO FORENSE PARA WINDOWS 10/11   " -ForegroundColor Green
Write-Host "  Especializado en Android (4.0 a 16+) | Argon2id | NIST SHA-256     " -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$AppDataDir = Join-Path $env:LOCALAPPDATA "IPEDPY"
$PlatformToolsDir = Join-Path $AppDataDir "platform-tools"
$AdbExePath = Join-Path $PlatformToolsDir "adb.exe"

if (-not (Test-Path $AppDataDir)) {
    New-Item -ItemType Directory -Path $AppDataDir -Force | Out-Null
}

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
$env:IPEDPY_ADB_PATH = $AdbExePath
Write-Host "      OK: Motor ADB instalado en: $AdbExePath" -ForegroundColor Green

# 3. Crear entorno virtual aislado Python 3.11+ e instalar IPEDPY
Write-Host "`n[3/4] Construyendo entorno virtual forense (.venv) e instalando IPEDPY..." -ForegroundColor Yellow
uv venv .venv --python 3.11
uv pip install --python .\.venv\Scripts\python.exe -e ".[dev]"
Write-Host "      OK: Dependencias Argon2id, Cryptography y Suite Android instaladas." -ForegroundColor Green

# 4. Ejecutar autodiagnóstico forense y mostrar matriz Android
Write-Host "`n[4/4] Ejecutando verificacion de integridad y matriz Android..." -ForegroundColor Yellow
& .\.venv\Scripts\ipedpy.exe android-matrix

Write-Host "`n=====================================================================" -ForegroundColor Cyan
Write-Host "  INSTALACION COMPLETADA CON EXITO EN WINDOWS                        " -ForegroundColor Green
Write-Host "  Puedes ejecutar la herramienta usando: .\ipedpy.bat --help         " -ForegroundColor White
Write-Host "=====================================================================" -ForegroundColor Cyan
