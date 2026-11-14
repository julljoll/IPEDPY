@echo off
REM ============================================================================
REM IPEDPY - Lanzador de Instalacion Automatica One-Click para Windows 10 / 11
REM ============================================================================
SETLOCAL EnableDelayedExpansion
cd /d "%~dp0"

echo Iniciando instalador automatico forense de IPEDPY para Windows...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_windows.ps1"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Ocurrio un problema durante la instalacion. Revise los mensajes anteriores.
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo Presione cualquier tecla para finalizar...
pause >nul
