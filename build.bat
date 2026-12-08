@echo off
cd /d "%~dp0"
if not exist "venv\Scripts\activate.bat" (
    python -m venv venv
)
call venv\Scripts\activate.bat
pip install -r requirements.txt
pyinstaller --noconfirm --onedir --windowed --collect-all pymorphy3_dicts_ru --collect-all customtkinter --name OSINT_USB gui_app.py
if exist "config.json" copy /Y "config.json" "dist\OSINT_USB\" >nul
if exist "vygruzka_kadr.xlsx" copy /Y "vygruzka_kadr.xlsx" "dist\OSINT_USB\" >nul
if exist "vygruzka_kadr_shablon.xlsx" copy /Y "vygruzka_kadr_shablon.xlsx" "dist\OSINT_USB\" >nul
if exist "dictionaries" xcopy /E /I /Y "dictionaries" "dist\OSINT_USB\dictionaries" >nul
echo DONE! Ready: dist\OSINT_USB\OSINT_USB.exe
pause
