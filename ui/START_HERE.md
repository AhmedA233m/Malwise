# Malwise Quick Launch

The **backend runs automatically** when you start the Electron frontend. No manual setup needed!

## One-Command Start (Recommended)

### Option 1: Using PowerShell (Easiest)
```powershell
# From: <malwise-root>/ui
.\start.ps1
```

### Option 2: Using Command Prompt
```cmd
# From: <malwise-root>/ui
start.bat
```

### Option 3: Manual npm
```powershell
cd <malwise-root>/ui
npm run dev
```

## What Happens Automatically

When you run the app, the Electron main process will:

1. ✅ **Detect the backend** location automatically
2. ✅ **Start the FastAPI server** on port 8000
3. ✅ **Health check** to ensure server is running
4. ✅ **Open the app** after backend is ready
5. ✅ **Clean up** when you close the app

## Console Output

You'll see messages like:

```
🚀 Malwise - Starting Application
==================================================
⏳ Starting backend API server...
🔍 Backend root: <malwise-root>
🐍 Python command: <path-to-python>
✅ API server started successfully on port 8000
📡 Backend is ready for analysis
📱 Opening Electron window...
==================================================
```

## System Requirements

- ✅ Python 3.8+ installed
- ✅ Backend dependencies installed (see INTEGRATION_SETUP.md)
- ✅ Node.js 16+ (for npm)
- ✅ Port 8000 available (for FastAPI backend)
- ✅ Port 3000 available (for React dev server)

## First Time Setup

```powershell
# Install dependencies once
cd <malwise-root>/ui
npm install

# Then navigate to ui folder and install React dependencies
cd ui
npm install
cd ..

# Now run: .\start.ps1
```

## Environment Variables (Optional)

For custom setup, set these before running:

```powershell
$env:MALWISE_BACKEND_ROOT = "<malwise-root>"  # Path to your Malwise directory
$env:MALWISE_PYTHON = "<path-to-python>"  # Path to Python executable

# Then run:
npm run dev
```

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "Backend not found" | Verify Malwise folder structure exists and `MALWISE_BACKEND_ROOT` is set correctly |
| "Port already in use" | Another app is using port 8000. Check with `netstat -an \| findstr :8000` |
| "Python not found" | Install Python 3.8+ or set `MALWISE_PYTHON` environment variable |
| "API server failed to start" | Check console output for specific Python errors |
| Dependencies not installed | Run `npm install` in both `ui/` and `ui/ui/` folders |

## What's Running

```
Electron App (Main Process)
  ↓
  ├─ FastAPI Backend (Port 8000) ← Starts automatically
  ├─ React Dev Server (Port 3000) 
  └─ React Frontend (GUI)
```

**That's it! Just run `.\start.ps1` and you're done.** 🎯
