@echo off
rem Runs VunScan commands from any folder, always with this folder's code, config.toml and database.
rem Examples (as an administrator):  C:\VunScan\vunscan user reset-password admin    C:\VunScan\vunscan check
setlocal
set "PYTHONPATH=%~dp0."
rem -P: never import from the current folder, where a stray "vunscan" folder would run instead.
"%~dp0.venv\Scripts\python.exe" -P -m vunscan %*
exit /b %ERRORLEVEL%
