@echo off
setlocal
title Red Team Scanner Toolkit
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_toolkit.ps1" %*
if errorlevel 1 (
    echo.
    echo Startup did not complete. Read the error above.
    echo For a first installation, run this launcher with -Build.
) else (
    start "" "http://localhost:15173"
)
echo.
pause
