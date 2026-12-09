@echo off
rem Runs VunScan commands from any folder, always with this folder's code, config.toml and database.
rem Examples (as an administrator):  C:\VunScan\vunscan user reset-password admin    C:\VunScan\vunscan check
setlocal
set "PYTHONPATH=%~dp0."
"%~dp0.venv\Scripts\python.exe" -m vunscan %*
exit /b %ERRORLEVEL%
