@echo off
rem Sonda de AuditorIA: doble clic. Pide permisos de administrador y abre el asistente paso a paso.
rem Solo lee: no instala nada ni cambia ninguna configuracion.
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sonda.ps1" -Asistente
echo.
pause
