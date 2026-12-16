@echo off
REM Creates the self-signed HTTPS certificate the dashboard uses for office access.
REM Usage: scripts\make-tls-cert.bat [ip] [hostname]   (defaults: 192.168.2.81 DESKTOP-AEOSVL6)
setlocal
cd /d "%~dp0.."
set "IP=%~1"
if "%IP%"=="" set "IP=192.168.2.81"
set "HOST=%~2"
if "%HOST%"=="" set "HOST=DESKTOP-AEOSVL6"
set "OPENSSL=C:\Program Files\Git\usr\bin\openssl.exe"
if not exist "%OPENSSL%" (
    echo OpenSSL not found at "%OPENSSL%". Install Git for Windows or edit this script.
    exit /b 1
)
if not exist data\tls mkdir data\tls
"%OPENSSL%" req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 ^
  -keyout data\tls\vertex.key -out data\tls\vertex.crt ^
  -subj "/CN=Vertex Sentry" ^
  -addext "subjectAltName=DNS:%HOST%,DNS:localhost,IP:%IP%,IP:127.0.0.1" ^
  -addext "extendedKeyUsage=serverAuth"
if errorlevel 1 exit /b 1
REM Only the current Windows user (and administrators) may read the private key.
icacls data\tls\vertex.key /inheritance:r /grant:r "%USERNAME%:F" "Administrators:F" >nul
echo Created data\tls\vertex.crt and vertex.key
echo Give vertex.crt to staff PCs (install as a Trusted Root) to remove the browser warning.
