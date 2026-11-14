<#
.SYNOPSIS
    Montador Inteligente de Unidad Virtual Forense Z:\ (.VHDX o mapeo directo en espacio de usuario).
.DESCRIPTION
    1. Si existe IPEDPY_Forensic_Lab.vhdx y se cuenta con privilegios para montar VHDX,
       lo monta en Z:\ (soportando modo -ReadOnly como Bloqueador de Escritura Lógico para Fase F2).
    2. Si se ejecuta sin privilegios de Administrador o directamente desde el repositorio clonado,
       crea la jerarquía canónica en .\forensic_drive_z\ y la monta instantáneamente en Z:\ mediante 'subst Z:'.
#>

param(
    [string]$VhdxPath = "",
    [string]$DriveLetter = "Z",
    [switch]$ReadOnly,
    [switch]$Unmount
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TargetDrive = "${DriveLetter}:"

if ($Unmount) {
    Write-Host "Desmontando unidad virtual forense $TargetDrive..." -ForegroundColor Yellow
    subst $TargetDrive /D 2>$null
    if ($VhdxPath -and (Test-Path $VhdxPath)) {
        $DetachScript = Join-Path $env:TEMP "ipedpy_unmount_vhdx.txt"
        @"
select vdisk file="$VhdxPath"
detach vdisk
exit
"@ | Set-Content -Path $DetachScript -Encoding ASCII
        diskpart /s $DetachScript | Out-Null
        Remove-Item -Path $DetachScript -Force -ErrorAction SilentlyContinue
    }
    Write-Host "OK: Unidad $TargetDrive desmontada." -ForegroundColor Green
    exit 0
}

# Si ya está montada Z:\, verificar estructura
if (Test-Path "$TargetDrive\") {
    Write-Host "OK: Unidad virtual forense $TargetDrive\ ya se encuentra activa." -ForegroundColor Green
    exit 0
}

if (-not $VhdxPath) {
    $Candidate1 = Join-Path $ProjectRoot "IPEDPY_Forensic_Lab.vhdx"
    $Candidate2 = Join-Path $ProjectRoot "dist\IPEDPY_Forensic_Lab.vhdx"
    if (Test-Path $Candidate1) { $VhdxPath = $Candidate1 }
    elseif (Test-Path $Candidate2) { $VhdxPath = $Candidate2 }
}

$MountedVhdx = $false
if ($VhdxPath -and (Test-Path $VhdxPath)) {
    $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($IsAdmin) {
        $AttachMode = if ($ReadOnly) { "attach vdisk readonly" } else { "attach vdisk" }
        Write-Host "Montando contenedor forense .VHDX ($VhdxPath) en $TargetDrive\ ($AttachMode)..." -ForegroundColor Cyan
        $MountScript = Join-Path $env:TEMP "ipedpy_mount_vhdx.txt"
        @"
select vdisk file="$VhdxPath"
$AttachMode
select partition 1
assign letter=$DriveLetter
exit
"@ | Set-Content -Path $MountScript -Encoding ASCII
        diskpart /s $MountScript | Out-Null
        Remove-Item -Path $MountScript -Force -ErrorAction SilentlyContinue
        if (Test-Path "$TargetDrive\") {
            $MountedVhdx = $true
            Write-Host "OK: Disco Virtual .VHDX montado exitosamente en $TargetDrive\" -ForegroundColor Green
        }
    }
}

if (-not $MountedVhdx) {
    # Modo de alta compatibilidad en espacio de usuario (sin requerir Administrador)
    $LocalZRoot = Join-Path $ProjectRoot "forensic_drive_z"
    $Dirs = @(
        "bin\iped",
        "bin\platform-tools",
        "evidencias_f1_f2",
        "casos_f3",
        "dictamenes_f4",
        "sanitizacion_f5"
    )
    foreach ($d in $Dirs) {
        New-Item -ItemType Directory -Path (Join-Path $LocalZRoot $d) -Force | Out-Null
    }

    $LocalPlatformTools = Join-Path $env:LOCALAPPDATA "IPEDPY\platform-tools"
    $ZPlatformTools = Join-Path $LocalZRoot "bin\platform-tools"
    if ((Test-Path $LocalPlatformTools) -and -not (Test-Path (Join-Path $ZPlatformTools "adb.exe"))) {
        Copy-Item -Path "$LocalPlatformTools\*" -Destination $ZPlatformTools -Recurse -Force -ErrorAction SilentlyContinue
    }

    subst $TargetDrive $LocalZRoot | Out-Null
    Write-Host "OK: Unidad virtual forense montada en $TargetDrive\ -> $LocalZRoot" -ForegroundColor Green
}
