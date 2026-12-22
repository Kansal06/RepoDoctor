@echo off
title RepoDoctor
cd /d "%~dp0"
rem Its own copies of the programs come first. This changes nothing outside this window.
set "PATH=%~dp0programs\git\cmd;%~dp0programs\node;%~dp0programs\gitleaks;%~dp0programs\osv;%~dp0programs\uv;%PATH%"
set "PYTHONHOME="
set "PYTHONPATH="
".venv\Scripts\python.exe" -m repodoctor --open
if errorlevel 1 pause
