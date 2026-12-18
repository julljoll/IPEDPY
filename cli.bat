@echo off
TITLE IPEDPY — ANALISIS FORENSE ANDROID
SETLOCAL
SET "PROJECT_ROOT=%~dp0"
SET "PYTHONPATH=%PROJECT_ROOT%src"

IF EXIST "%PROJECT_ROOT%.venv\Scripts\python.exe" (
    "%PROJECT_ROOT%.venv\Scripts\python.exe" "%PROJECT_ROOT%cli.py" %*
    goto end
)

echo [AVISO] Entorno forense (.venv) no detectado. Ejecutando instalador automatico primero...
call "%PROJECT_ROOT%install_windows.bat"
"%PROJECT_ROOT%.venv\Scripts\python.exe" "%PROJECT_ROOT%cli.py" %*

:end
