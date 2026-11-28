@echo off
setlocal

set SYS_NAME=vgk_driver
set SYS_PATH=%~dp0..\driver\x64\Release\vgk_driver.sys

echo [load] Registering driver service...
sc create %SYS_NAME% type= kernel start= demand error= normal binPath= "%SYS_PATH%" DisplayName= "VGK Driver"

echo [load] Starting driver...
sc start %SYS_NAME%

if %ERRORLEVEL% == 0 (
    echo [load] Driver loaded successfully.
) else (
    echo [load] Failed to start driver. Check Event Viewer for details.
    echo [load] IRQL errors: attach WinDbg kernel debugger before loading.
)

endlocal
