@echo off
REM Malwise - One-Command Startup Script
REM This script installs ALL dependencies and starts the app

echo.
echo ============================================
echo    MALWISE - Malware Detection System
echo ============================================
echo.

REM Check if we're in the right directory
if not exist "main.js" (
    echo Error: Please run this script from the ui folder
    echo.
    pause
    exit /b 1
)

REM Get the parent directory (Malwise root)
for %%I in (..) do set MALWISE_ROOT=%%~fI

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo Error: Python is not installed or not in PATH
    echo Please install Python 3.8+ from https://www.python.org/
    echo Make sure to check "Add Python to PATH" during installation
    echo.
    pause
    exit /b 1
)

REM Check and install Python dependencies
cd "%MALWISE_ROOT%"
python -c "from malwise.core.final_pipeline import MalwisePipeline" >nul 2>&1
if errorlevel 1 (
    echo Installing Python dependencies...
    pip install -e .
    if errorlevel 1 (
        echo Error: Failed to install Python dependencies
        echo.
        pause
        exit /b 1
    )
)

cd "%MALWISE_ROOT%\ui"

REM Check if Node modules are installed
if not exist "node_modules" (
    echo Installing Node dependencies...
    call npm install
    if errorlevel 1 (
        echo Error: Failed to install Node dependencies
        echo.
        pause
        exit /b 1
    )
)

REM Check if React UI has dependencies
if not exist "ui\node_modules" (
    echo Installing React UI dependencies...
    cd ui
    call npm install
    cd ..
    if errorlevel 1 (
        echo Error: Failed to install React dependencies
        echo.
        pause
        exit /b 1
    )
)

echo.
echo ✓ All dependencies installed
echo.
echo Starting Malwise...
echo   - Backend API on http://localhost:8000
echo   - React dev server on http://localhost:3000
echo   - Electron app will open automatically
echo.
echo Press Ctrl+C to stop the application
echo.

REM Start the app with automatic backend
call npm run dev

pause
