@echo off
rem ---------------------------------------------------------------------------
rem  PicusRapor.exe olusturur. Musteride Python kurulumu gerekmez.
rem
rem    build_exe.bat           -> dist\PicusRapor.exe        (tek dosya)
rem    build_exe.bat onedir    -> dist\PicusRapor\PicusRapor.exe (klasor)
rem
rem  Tek dosya exe bazi AV/EDR urunlerinde supheli bulunabilir; oyle olursa
rem  "onedir" ile klasor halinde uretin.
rem  Build icin bu makinede Python 3.9+ gerekir; ayri bir .build-venv kullanilir.
rem ---------------------------------------------------------------------------
setlocal
cd /d "%~dp0"

set MODE=--onefile
if /i "%~1"=="onedir" set MODE=--onedir

where python >nul 2>nul || (echo Python bulunamadi. https://www.python.org/downloads/ & goto :err)

if not exist ".build-venv\Scripts\python.exe" (
    echo Build ortami hazirlaniyor...
    python -m venv .build-venv || goto :err
)
set PY=.build-venv\Scripts\python.exe
"%PY%" -m pip install --disable-pip-version-check -q -r requirements.txt pyinstaller || goto :err

"%PY%" -m PyInstaller --noconfirm --clean %MODE% --windowed --name PicusRapor ^
    --hidden-import picus_gui --hidden-import picus_payload_export ^
    picus_edr_ioc.py || goto :err

echo.
if /i "%MODE%"=="--onedir" (
    echo Hazir: dist\PicusRapor\PicusRapor.exe  ^(klasorun tamami kopyalanmali^)
) else (
    echo Hazir: dist\PicusRapor.exe
)
echo .env, sertifika ^(.pem/.crt/.cer^) ve picus_ayarlar.json exe'nin yanina konur.
exit /b 0

:err
echo.
echo Build basarisiz.
exit /b 1
