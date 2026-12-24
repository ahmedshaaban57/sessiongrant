@echo off
rem One-click start from a source checkout on Windows.
rem Uses bin\pacp.exe if it is there, builds it if Go is installed,
rem otherwise points you to the ready-made zip (no Go needed).
title SessionGrant
cd /d "%~dp0"
if exist pacp.exe (set PACP=pacp.exe) else (set PACP=bin\pacp.exe)
if not exist "%PACP%" (
  where go >nul 2>nul
  if errorlevel 1 (
    echo pacp.exe was not found and Go is not installed.
    echo Download pacp-windows-amd64.zip from the GitHub release, unzip it and double-click START_PACP.bat inside.
    pause
    exit /b 1
  )
  echo Building pacp.exe with Go, this takes about a minute the first time...
  go build -o bin\pacp.exe .\cmd\pacp || (pause & exit /b 1)
)
echo.
echo  ==================================================================
echo   NOTE: on Windows, blocking is SIMULATED.
echo   SessionGrant decides who may reach what, but no network traffic is blocked.
echo   Real blocking needs Linux (or WSL2) with WireGuard and nftables.
echo  ==================================================================
echo.
"%PACP%" up -dir pacp-data %*
echo.
echo SessionGrant stopped. Press any key to close this window.
pause >nul
