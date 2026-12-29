@echo off
rem build_exe.bat         -> dist\PicusRapor.exe
rem build_exe.bat onedir  -> dist\PicusRapor\  (klasor)
setlocal
cd /d "%~dp0"

set MODE=--onefile
if /i "%~1"=="onedir" set MODE=--onedir

set PY=.build-venv\Scripts\python.exe
if not exist "%PY%" python -m venv .build-venv || goto :err
"%PY%" -m pip install --disable-pip-version-check -q -r requirements.txt pyinstaller || goto :err
"%PY%" -m PyInstaller --noconfirm --clean %MODE% --windowed --name PicusRapor --add-data "picus_report\nicea.png;picus_report" picus_edr_ioc.py || goto :err

echo Hazir: dist klasoru. .env ve sertifika dosyalari exe'nin yanina konur.
exit /b 0

:err
echo Build basarisiz.
exit /b 1
