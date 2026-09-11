@echo off
chcp 65001 >nul 2>&1
title EDR Service Installer

echo ============================================
echo   EDR Agent Windows Service Installer
echo ============================================
echo.
echo This script will:
echo   1. Download EDR files from host server
echo   2. Install EDR as a Windows service
echo   3. Start the service (auto-start, LocalSystem)
echo.
echo IMPORTANT: This script must be run as Administrator!
echo.
pause

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_edr_service.ps1"

echo.
echo Press any key to exit...
pause >nul
