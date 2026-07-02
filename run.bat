@echo off
REM ============================================================
REM  BugSniper SOC launcher (single file)
REM
REM   * Double-click            -> LIMITED mode
REM   * Right-click ->
REM     "Run as administrator"  -> FULL ADMIN mode
REM       (Security log / logon events, firewall block,
REM        killing protected processes)
REM
REM  First run creates a virtual environment and installs deps.
REM ============================================================
setlocal
REM Always run from the folder this script lives in. When launched via
REM "Run as administrator" Windows starts in System32, so this is required.
cd /d "%~dp0"

REM Detect whether we were launched elevated (for the banner only — the app
REM itself re-checks at runtime). net session only succeeds when elevated.
net session >nul 2>&1
if %errorlevel% equ 0 (
    set "MODE=ADMIN  (full active-response + Security log)"
) else (
    set "MODE=LIMITED  (right-click -> Run as administrator for full access)"
)

echo ============================================================
echo   BugSniper SOC
echo   Mode: %MODE%
echo ============================================================

if not exist ".venv\" (
    echo [*] First run - creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo [!] Could not create the venv. Is Python 3.11+ installed and on PATH?
        pause
        exit /b 1
    )
    call ".venv\Scripts\activate.bat"
    echo [*] Installing dependencies...
    python -m pip install --upgrade pip >nul
    python -m pip install -r requirements.txt
) else (
    call ".venv\Scripts\activate.bat"
)

echo [*] Starting BugSniper SOC on http://127.0.0.1:8800 ...
python run.py

echo.
echo [*] BugSniper SOC has stopped.
pause
endlocal
