@echo off
rem Builds dist\NOC-Log-Analyzer.exe (single file, no console window).
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv 2>nul || python -m venv .venv
    if errorlevel 1 (
        echo Python 3.10 or later is required. Install it from https://www.python.org/downloads/
        pause
        exit /b 1
    )
)

".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt pyinstaller
if errorlevel 1 goto :fail

".venv\Scripts\python.exe" -m unittest discover -s tests -t .
if errorlevel 1 goto :fail

".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --windowed --name NOC-Log-Analyzer app.py
if errorlevel 1 goto :fail

echo.
echo Done: dist\NOC-Log-Analyzer.exe
pause
exit /b 0

:fail
echo.
echo Build failed. See the messages above.
pause
exit /b 1
