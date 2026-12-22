@echo off
title Install RepoDoctor
if not exist "%~dp0app\setup.ps1" (
  echo.
  echo   Please unpack the ZIP file first: right-click it and choose "Extract All".
  echo   Then start "Install RepoDoctor" from the new folder.
  echo.
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0app\setup.ps1"
echo.
pause
