@echo off
rem Double-click to start pacp: HTTPS controller + demo agent + sample users.
rem The console opens in your browser, already signed in as the admin.
rem Data (database, keys, certificate) is kept in the pacp-data folder next to this file.
rem Close this window or press Ctrl+C to stop.
title SessionGrant
cd /d "%~dp0"
if not exist pacp.exe (
  echo pacp.exe is missing. Unzip the whole pacp-windows-amd64.zip, then run this file again.
  pause
  exit /b 1
)
echo.
echo  ==================================================================
echo   NOTE: on Windows, blocking is SIMULATED.
echo   SessionGrant decides who may reach what, but no network traffic is blocked.
echo   Real blocking needs Linux (or WSL2) with WireGuard and nftables.
echo  ==================================================================
echo.
pacp.exe up -dir pacp-data %*
echo.
echo SessionGrant stopped. Press any key to close this window.
pause >nul
