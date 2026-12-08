@echo off
cd /d "%~dp0"
if not exist "venv\Scripts\activate.bat" (
    python -m venv venv
)
call venv\Scripts\activate.bat
pip install -r requirements.txt
pyinstaller --noconfirm --onedir --windowed --collect-all pymorphy3_dicts_ru --collect-all customtkinter --name StaffMonitor gui_app.py
if exist "config.json" copy /Y "config.json" "dist\StaffMonitor\" >nul
if exist "vygruzka_kadr.xlsx" copy /Y "vygruzka_kadr.xlsx" "dist\StaffMonitor\" >nul
if exist "vygruzka_kadr_shablon.xlsx" copy /Y "vygruzka_kadr_shablon.xlsx" "dist\StaffMonitor\" >nul
if exist "dictionaries" xcopy /E /I /Y "dictionaries" "dist\StaffMonitor\dictionaries" >nul
echo DONE! Ready: dist\StaffMonitor\StaffMonitor.exe
pause
