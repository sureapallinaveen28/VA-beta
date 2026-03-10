@echo off
REM Launcher script for Vulnerability Scanner on Windows

echo Starting Vulnerability Scanner...
echo.

REM Try to find Python
python --version >nul 2>&1
if errorlevel 1 (
    py --version >nul 2>&1
    if errorlevel 1 (
        echo ERROR: Python not found. Please install Python 3.9 or later.
        pause
        exit /b 1
    )
    set PYTHON=py
) else (
    set PYTHON=python
)

REM Run the scanner
%PYTHON% run_scanner.py %*

pause

