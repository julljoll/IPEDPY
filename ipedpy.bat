@echo off
REM ============================================================================
REM IPEDPY - Lanzador Directo en Windows (Con ADB Oficial Aprovisionado)
REM ============================================================================
SETLOCAL
SET "PROJECT_ROOT=%~dp0"
SET "ADB_CANDIDATE=%LOCALAPPDATA%\IPEDPY\platform-tools\adb.exe"

IF EXIST "%ADB_CANDIDATE%" (
    SET "IPEDPY_ADB_PATH=%ADB_CANDIDATE%"
)

IF NOT EXIST "%PROJECT_ROOT%.venv\Scripts\ipedpy.exe" (
    echo [AVISO] Entorno virtual no encontrado. Ejecutando instalacion automatica primero...
    call "%PROJECT_ROOT%install_windows.bat"
)

"%PROJECT_ROOT%.venv\Scripts\ipedpy.exe" %*
