@echo off
cd /d "%~dp0"
echo Starting CookiePulse Studio (Cookie Consent Auditor 2.0)...
"%~dp0venv\Scripts\python.exe" app_server.py
pause
