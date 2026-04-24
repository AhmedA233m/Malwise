@echo off
REM Malwise - One-Command Startup Script
REM This script starts both the frontend and backend automatically

echo.
echo ============================================
echo    MALWISE - Malware Detection System
echo ============================================
echo.
echo Starting Malwise with automatic backend...
echo.

REM Check if we're in the right directory
if not exist "main.js" (
    echo Error: Please run this script from the ui folder
    echo Current directory: %cd%
    echo Expected: c:\Users\hadis\Malwise\ui
    pause
    exit /b 1
)

REM Check if Node modules are installed
if not exist "node_modules" (
    echo Installing dependencies...
    call npm install
    if errorlevel 1 (
        echo Error: Failed to install dependencies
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
        pause
        exit /b 1
    )
)

echo.
echo ✓ All dependencies ready
echo.
echo Starting application...
echo   - React dev server on http://localhost:3000
echo   - Backend API on http://localhost:8000
echo   - Electron app will open automatically
echo.
echo Press Ctrl+C to stop the application
echo.

REM Start the app with automatic backend
call npm run dev

pause
