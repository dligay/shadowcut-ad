@echo off
rem One-click start: opens the launcher window, then this console closes.
cd /d "%~dp0"
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m launcher.window
    exit /b 0
)
echo Virtual environment .venv not found. Create it once with:
echo   python -m venv .venv
echo   .venv\Scripts\python.exe -m pip install -r requirements.txt
pause
exit /b 1
