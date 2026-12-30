@echo off
setlocal
title Red Team Control Center
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start-windows.ps1" %*
if errorlevel 1 (
    echo.
    echo Startup did not complete. Read the message above.
)
echo.
pause
