@echo off
title Vertex Sentry — Reserve Static IP (192.168.2.81)
:: Auto-elevate to Administrator if needed so netsh can apply the static IP cleanly
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges to lock Wi-Fi IP 192.168.2.81...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ==============================================================
echo   Locking Wi-Fi Adapter to Static IP 192.168.2.81 (/22)
echo   Adapter : Wi-Fi (MAC: FC-70-2E-2E-89-DF)
echo   IP      : 192.168.2.81
echo   Mask    : 255.255.252.0
echo   Gateway : 192.168.0.1
echo   DNS     : 1.1.1.1, 8.8.8.8
echo ==============================================================
echo.

netsh interface ipv4 set address name="Wi-Fi" static 192.168.2.81 255.255.252.0 192.168.0.1 1
if %errorLevel% neq 0 (
    echo [ERROR] Could not set static IP on Wi-Fi adapter.
    pause
    exit /b 1
)

netsh interface ipv4 set dnsservers name="Wi-Fi" static 1.1.1.1 primary validate=no
netsh interface ipv4 add dnsservers name="Wi-Fi" 8.8.8.8 index=2 validate=no

echo.
echo [SUCCESS] Wi-Fi IP is now statically locked to 192.168.2.81!
ipconfig | findstr /C:"Wireless LAN adapter Wi-Fi" /C:"IPv4 Address" /C:"Subnet Mask" /C:"Default Gateway"
echo.
pause
