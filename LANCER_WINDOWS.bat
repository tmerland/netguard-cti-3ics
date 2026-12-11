@echo off
setlocal
cd /d "%~dp0"

echo Demarrage de NetGuard CTI (Projet 3ICS)...
where py >nul 2>&1
if %errorlevel%==0 (
  py -3 server.py --open
  goto :end
)

where python >nul 2>&1
if %errorlevel%==0 (
  python server.py --open
  goto :end
)

where python3 >nul 2>&1
if %errorlevel%==0 (
  python3 server.py --open
  goto :end
)

echo Erreur : Python 3 est introuvable dans le PATH.
echo Installez Python 3.10+ depuis https://www.python.org/downloads/
:end
if %errorlevel% neq 0 pause
