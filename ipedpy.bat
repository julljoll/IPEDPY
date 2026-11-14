@echo off
REM ============================================================================
REM IPEDPY - Lanzador Directo en Windows (Compatible con Smart App Control/WDAC)
REM ============================================================================
SETLOCAL
SET "PROJECT_ROOT=%~dp0"
SET "ADB_CANDIDATE=%LOCALAPPDATA%\IPEDPY\platform-tools\adb.exe"

IF EXIST "%ADB_CANDIDATE%" (
    SET "IPEDPY_ADB_PATH=%ADB_CANDIDATE%"
)

IF NOT EXIST "%PROJECT_ROOT%.venv\Scripts\python.exe" (
    echo [AVISO] Entorno virtual no encontrado. Ejecutando instalacion automatica primero...
    call "%PROJECT_ROOT%install_windows.bat"
)

SET "PYTHONPATH=%PROJECT_ROOT%src"
"%PROJECT_ROOT%.venv\Scripts\python.exe" -m ipedpy.cli.main %*
