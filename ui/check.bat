@echo off
REM Malwise - Prerequisites Check Script
REM This verifies everything is set up correctly before running

cls
echo.
echo ============================================
echo  MALWISE - Prerequisites Check
echo ============================================
echo.

setlocal enabledelayedexpansion

set ERRORS=0

REM Check Python
echo [1/4] Checking Python installation...
where python >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo   ❌ Python not found in PATH
    echo      Fix: Install Python 3.8+ from python.org
    set /a ERRORS+=1
) else (
    python --version
    echo   ✓ Python is available
)
echo.

REM Check Node/npm
echo [2/4] Checking Node.js and npm...
where npm >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo   ❌ npm not found in PATH
    echo      Fix: Install Node.js from nodejs.org
    set /a ERRORS+=1
) else (
    npm --version
    echo   ✓ npm is available
)
echo.

REM Check backend folder
echo [3/4] Checking backend folder...
if exist "..\src\malwise\core\final_pipeline.py" (
    echo   ✓ Backend folder found: ..\src\malwise
) else (
    echo   ❌ Backend folder not found
    echo      Current directory: %cd%
    echo      Expected: c:\Users\hadis\Malwise\ui
    echo      Reason: Run this from the 'ui' folder
    set /a ERRORS+=1
)
echo.

REM Check Node modules
echo [4/4] Checking dependencies...
if exist "node_modules" (
    echo   ✓ Main dependencies installed
) else (
    echo   ⚠ Main dependencies not installed
    echo     Will install automatically on first run
)

if exist "ui\node_modules" (
    echo   ✓ React dependencies installed
) else (
    echo   ⚠ React dependencies not installed
    echo     Will install automatically on first run
)
echo.

REM Summary
echo ============================================
if %ERRORS% EQU 0 (
    echo ✅ All prerequisites OK
    echo.
    echo You can now run:
    echo   - .\start.ps1 (PowerShell)
    echo   - start.bat (Command Prompt)
    echo   - npm run dev (Manual)
) else (
    echo ❌ %ERRORS% issue(s) found
    echo.
    echo Please fix the above errors and try again
)
echo ============================================
echo.

pause
