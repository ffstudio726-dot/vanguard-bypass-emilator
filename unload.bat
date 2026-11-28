@echo off
setlocal

set SYS_NAME=vgk_driver

echo [unload] Stopping driver...
sc stop %SYS_NAME%

timeout /t 1 /nobreak >nul

echo [unload] Removing service...
sc delete %SYS_NAME%

echo [unload] Done.
endlocal
