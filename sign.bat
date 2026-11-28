@echo off
setlocal

set SYS_PATH=..\driver\x64\Release\vgk_driver.sys
set CERT_NAME=VgkTestCert
set PFX_PATH=vgk_test.pfx
set PFX_PASS=vgktest

echo [sign] Creating self-signed certificate...
makecert -n "CN=%CERT_NAME%" -r -sv vgk_test.pvk vgk_test.cer
pvk2pfx -pvk vgk_test.pvk -spc vgk_test.cer -pfx %PFX_PATH% -po %PFX_PASS%

echo [sign] Importing certificate to TrustedPublisher and Root stores...
certutil -addstore "TrustedPublisher" vgk_test.cer
certutil -addstore "Root" vgk_test.cer

echo [sign] Signing driver...
signtool sign /fd SHA256 /p7 . /p7co 1.3.6.1.4.1.311.10.3.6 /p7ce DetachedSignedData ^
    /f %PFX_PATH% /p %PFX_PASS% /v %SYS_PATH%

echo [sign] Done. Run load.bat as Administrator.
endlocal
