@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
python "%SCRIPT_DIR%license-to-chill\scripts\licheck.py" %*
exit /b %ERRORLEVEL%
