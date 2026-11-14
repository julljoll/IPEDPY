@echo off
TITLE SHA256.US — IPEDPY LAB FORENSE (UNIDAD VIRTUAL Z:\)
SETLOCAL
SET "PROJECT_ROOT=%~dp0"
SET "PYTHONPATH=%PROJECT_ROOT%src"

REM Montar automaticamente la Unidad Virtual Forense Z:\ (.vhdx o subst) si aun no esta activa
IF NOT EXIST "Z:\" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%scripts\windows\mount_forensic_vhdx.ps1"
)

IF EXIST "%PROJECT_ROOT%.venv\Scripts\python.exe" (
    "%PROJECT_ROOT%.venv\Scripts\python.exe" "%PROJECT_ROOT%cli.py" %*
    goto end
)

echo [AVISO] Entorno forense (.venv) no detectado. Ejecutando instalador automatico primero...
call "%PROJECT_ROOT%install_windows.bat"
"%PROJECT_ROOT%.venv\Scripts\python.exe" "%PROJECT_ROOT%cli.py" %*

:end
