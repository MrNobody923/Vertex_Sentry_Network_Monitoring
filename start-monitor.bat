@echo off
setlocal
cd /d "%~dp0"
title Vertex Sentry

set "PYTHON_EXE=.venv\Scripts\python.exe"
set "PULSE_ENABLE_DNS_FORWARDING=1"
REM Let other office PCs open the dashboard at http://192.168.2.81:3000 (sign-in still required).
set "PULSE_BIND_HOST=0.0.0.0"
set "PULSE_ALLOWED_HOSTS=192.168.2.81,DESKTOP-AEOSVL6"
REM Office access is HTTPS only (https://192.168.2.81:3443). Plain HTTP on port 3000 then stays on this PC.
REM Create the certificate once with scripts\make-tls-cert.bat
if exist "data\tls\vertex.crt" if exist "data\tls\vertex.key" (
    set "PULSE_TLS_CERT=data\tls\vertex.crt"
    set "PULSE_TLS_KEY=data\tls\vertex.key"
    set "PULSE_TLS_PORT=3443"
    set "PULSE_HTTPS=1"
)
if exist "%PYTHON_EXE%" goto dependencies

where py >nul 2>nul
if not errorlevel 1 (
    py -3 -m venv .venv
) else (
    python -m venv .venv
)
if errorlevel 1 (
    echo Could not create the project environment. Install Python 3.10 or newer.
    goto failed
)

:dependencies
"%PYTHON_EXE%" -c "import django, uvicorn, websockets; assert (5, 2, 19) <= django.VERSION[:3] < (5, 3)" >nul 2>nul
if errorlevel 1 (
    "%PYTHON_EXE%" -m pip install -r requirements.txt
    if errorlevel 1 goto failed
)

REM Ensure Django auth tables exist and at least one staff administrator account is set up
"%PYTHON_EXE%" manage.py migrate --noinput
if errorlevel 1 goto failed
"%PYTHON_EXE%" -c "import os, django; os.environ.setdefault('DJANGO_SETTINGS_MODULE','pulse_monitor.django_settings'); django.setup(); from django.contrib.auth.models import User; raise SystemExit(0 if User.objects.filter(is_staff=True, is_active=True).exists() else 1)" >nul 2>nul
if errorlevel 1 (
    echo =======================================================
    echo   First-Time Setup: Create your Vertex Sentry Admin Login
    echo =======================================================
    "%PYTHON_EXE%" manage.py createsuperuser
    if errorlevel 1 goto failed
)

REM Pre-flight syntax verification so accidental partial edits are caught immediately
"%PYTHON_EXE%" -m compileall -q server.py host_game_sensor.py pulse_monitor
if errorlevel 1 (
    echo [ERROR] Python syntax check failed. Revert any unsaved editor changes and try again.
    goto failed
)

echo Starting Vertex Sentry...
echo Keep this window open while monitoring. Press Ctrl+C to stop the server.
"%PYTHON_EXE%" server.py
if errorlevel 1 goto failed
exit /b 0

:failed
pause
exit /b 1
