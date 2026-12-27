@echo off
chcp 65001 >nul
title Keizo - servidor local
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo No se encontro el entorno de Python en .venv
  echo Abre una terminal en esta carpeta y ejecuta:  python -m venv .venv  y luego  .venv\Scripts\pip install -r requirements.txt
  pause
  exit /b 1
)

echo.
echo   Keizo esta encendido en:  http://127.0.0.1:8000
echo.
echo   Deja esta ventana abierta mientras lo usas.
echo   Para apagarlo, cierra esta ventana.
echo.

rem Abre el navegador cuando el servidor ya este listo.
start "" /b cmd /c "timeout /t 3 /nobreak >nul & start "" http://127.0.0.1:8000"

".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

echo.
echo El servidor se detuvo. Si dice que el puerto 8000 esta ocupado, Keizo ya estaba abierto en otra ventana.
pause
