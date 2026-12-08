@echo off
cd /d "%~dp0"
if not exist "venv\Scripts\activate.bat" (
    echo [ERROR] Virtual environment venv not found! Run build.bat first.
    pause
    exit /b 1
)
call venv\Scripts\activate.bat
start "" pythonw gui_app.py
