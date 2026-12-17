@echo off
setlocal
set "runtime=%LOCALAPPDATA%\Programs\SecureWork Team\runtime\python.exe"
if not exist "%runtime%" (
    echo This tool needs the installed SecureWork Team app.
    pause
    exit /b 1
)
echo Close SecureWork Team and stop its server with Ctrl+C before changing the address.
"%runtime%" -I -B "%~dp0scripts\change_team_ipv4.py"
pause
