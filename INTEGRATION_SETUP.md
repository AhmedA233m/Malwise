# Malwise Integration Guide

## Welcome! 👋

This guide explains how the **Malwise Electron app** and **Python backend** work together to analyze malware files in real-time.

## The Big Picture

Think of Malwise like this:
- **React UI** = Your command center (where you pick files)
- **Electron** = The bridge between your computer and the app
- **FastAPI Backend** = The brain (analyzes files using ML models)
- **In-Memory Storage** = A temporary notebook (cleared when you close the app)

```
┌──────────────────────┐
│  You (the user)      │
└──────────┬───────────┘
           │ clicks "Scan"
           ▼
┌──────────────────────────────────────┐
│   Electron App (Your Desktop)        │
│   ├─ Scanner.js (file picker)        │
│   ├─ History.js (results list)       │
│   └─ main.js (auto-starts backend)   │
└──────────┬──────────────────────────┘
           │ uploads file (HTTP)
           ▼
┌──────────────────────────────────────┐
│   FastAPI Server (localhost:8000)    │
│   ├─ receives file                   │
│   ├─ analyzes it                     │
│   └─ returns results                 │
└──────────┬──────────────────────────┘
           │ calls backend pipeline
           ▼
┌──────────────────────────────────────┐
│   Malwise Analysis Engine            │
│   ├─ Static Analysis                 │
│   ├─ Dynamic Analysis                │
│   ├─ ML Decision                     │
│   └─ AI Explanation                  │
└──────────────────────────────────────┘
```

## System Requirements

Pretty straightforward:
- **Windows 10/11** (or compatible OS)
- **Python 3.8+** (for the backend brain)
- **Node.js 16+** (for the React frontend)
- **8GB RAM** minimum (for analyzing complex files)

## Getting Started

### Step 1: Install Python Dependencies

One-time setup. Run this from the Malwise root folder:

```powershell
cd <malwise-root>  # Navigate to your Malwise project directory
pip install -e .
```

This installs the `malwise` package and all its dependencies (FastAPI, Uvicorn, NumPy, Pandas, etc.).

**Why do this?** Without this, Python won't know how to import the `malwise` modules when the backend starts.

**Note:** Replace `<malwise-root>` with your actual Malwise directory path

### Step 2: Install Frontend Dependencies

```powershell
cd <malwise-root>/ui  # Navigate to UI folder
npm install
```

This grabs all the JavaScript libraries React and Electron need.

### Step 3: Done! Just Run It

```powershell
cd <malwise-root>/ui  # Navigate to UI folder
npm run dev
```

That's it! The app will:
1. ✅ Auto-start the backend on port 8000
2. ✅ Launch the React dev server on port 3000
3. ✅ Open your Electron window
4. ✅ Be ready to analyze files!

No need to manually start the backend or React server. It all happens automatically.

## How It All Works (The Technical Details)

### The API Endpoints

The backend exposes these endpoints for the frontend to use:

#### **POST /analyze** - "Analyze this file!"
You upload a .exe file here. The backend analyzes it and returns a unique ID.

```json
// What you send:
POST http://localhost:8000/analyze
[file binary data]

// What you get back:
{
  "analysis_id": "a1b2c3d4",
  "status": "completed",
  "file_name": "example.exe",
  "file_size": 524288,
  "message": "Analysis completed. Get results at /result/a1b2c3d4"
}
```

#### **GET /result/{id}** - "Show me the results!"
Get the detailed analysis for a specific file.

```json
// What you get back:
{
  "analysis_id": "a1b2c3d4",
  "detection_result": {
    "final_prediction": "malware",      // benign or malware
    "confidence": 0.95,                  // how sure (0-1)
    "risk_level": "high",                // low, medium, high
    "file_size": 524288
  },
  "unified_explanation": {
    "summary": "This file shows signs of...",
    "top_factors": [                     // what triggered the detection
      {
        "name": "suspicious_import",
        "impact": 0.45,
        "reason": "Tries to hide itself"
      }
    ],
    "recommendations": [
      "Quarantine immediately"
    ]
  }
}
```

#### **GET /list-all** - "Show me all my scans!"
Get a list of all analyses from this session.

```json
{
  "total": 5,
  "analyses": [
    {
      "id": "a1b2c3d4",
      "file_name": "example.exe",
      "file_size": 524288,
      "prediction": "malware",
      "confidence": 0.95,
      "risk_level": "high"
    }
  ]
}
```

#### **DELETE /delete/{id}** - "Forget this scan!"
Remove a specific analysis from memory.

#### **POST /delete-batch** - "Forget multiple scans!"
Remove multiple analyses at once.

```json
{
  "analysis_ids": ["id1", "id2", "id3"]
}
```

#### **GET /health** - "Are you alive?"
Simple health check to make sure the backend is running.

### Data Storage: Memory Only ⚠️

**Important:** Results are stored in your computer's RAM during the session. They are **NOT** saved to disk automatically.

When you close the app → Results are cleared.

**Why?** Privacy! You have full control. If you want to keep results, you must explicitly **Export** them to JSON.

This means:
- ✅ No database files cluttering your system
- ✅ No automatic tracking of old scans
- ✅ Privacy-first design
- ⚠️ Results disappear when app closes (unless exported)

## What You Can Do With Malwise

### The Scanner Tab
This is where the magic happens! Here you can:
- **Pick a file** - Click "Browse" to select a .exe file from your computer
- **Watch it scan** - See a progress bar as the analysis runs
- **Get results** - See whether it's benign or malicious, with:
  - A confidence score (how sure we are)
  - Risk level (low/medium/high)
  - What made us think it's malware (top factors)
  - What you should do about it (recommendations)
- **Export results** - Save the analysis to a JSON file for your records

### The History Tab
See all the files you've scanned in this session. You can:
- **View all scans** - See the file name, size, verdict, and confidence
- **Select scans** - Click the checkboxes to pick which ones you care about
- **Export selected** - Save multiple analyses to a JSON file
- **Delete scans** - Remove them from your session
- **Refresh** - Manually reload the list from the backend

⚠️ **Remember:** This list only shows scans from the current session. When you close the app, the list is cleared (unless you exported it!)

### The Settings Tab
Currently just has a dark/light mode toggle. More features coming soon!

## Troubleshooting Guide

### "API server not available" or "Network Error"

**What it means:** The backend isn't running or isn't responding.

**How to fix:**
1. Check the console window - look for "✅ API server started successfully on port 8000"
2. If you see errors, make sure you ran `pip install -e .` first
3. Check if port 8000 is free: Open Command Prompt and run `netstat -an | findstr :8000`
4. If something else is using port 8000, close it or restart your computer

### "Cannot read properties of null" error

**What it means:** The app can't access your file system properly.

**How to fix:**
This should be fixed now, but if you see it:
1. Make sure you're running the latest version of the code
2. Restart the app

### "File upload fails"

**What it means:** The file didn't make it to the backend.

**How to fix:**
1. Make sure the file exists and you can open it
2. Make sure it's actually a .exe file
3. Try a smaller file first
4. Check that the temp_uploads folder exists: `<malwise-root>/temp_uploads`

### "My history disappeared!"

**What it means:** You closed the app.

**How to fix:**
Next time, **before closing the app**, export your results using the Export button! This saves them to a JSON file you can open later.

### Analysis takes forever

**What it means:** Either the file is huge or your computer is busy.

**How to fix:**
1. Try a smaller file first
2. Close other programs to free up RAM
3. Check your CPU usage - if it's maxed out, wait a bit
4. Some complex files genuinely take time to analyze

### Backend won't start

**What it means:** Python can't find the malwise modules.

**How to fix:**
Run this from the Malwise folder:
```powershell
cd <malwise-root>
pip install -e .
```

Then try again.

## Customizing Malwise

### Change the API Port

If port 8000 is busy, you can change it. Edit `src/malwise/server/api_server.py`:

```python
API_PORT = 8000  # Change this to whatever you want (e.g., 9000)
```

Then in `ui/main.js`, change the port in the API call:

```javascript
const API_PORT = 9000;  // Match the above
```

### Change Upload Directory

The backend temporarily stores files in `temp_uploads/` while analyzing. To change this, edit `src/malwise/server/api_server.py`:

```python
UPLOAD_DIR = PROJECT_ROOT / "temp_uploads"  # Change this path
```

### Debug Mode

To see detailed logs from the backend, edit `src/malwise/server/api_server.py` and look for:

```python
console.log("[INFO] ...", message)  # Backend logs here
```

For the frontend, press **F12** in the Electron app to open Developer Tools. The Console tab shows all frontend logs.

## Under the Hood: How Analysis Works

1. **You pick a file** → App reads it using the preload bridge
2. **App sends file to /analyze** → Backend receives it
3. **Backend saves it temporarily** → To `temp_uploads/` folder
4. **Backend analyzes** → Using static + dynamic + ML models
5. **Results stored in memory** → In Python dict `ANALYSIS_RESULTS`
6. **App fetches from /result/{id}** → Gets the analysis back
7. **Results displayed** → You see benign/malicious with confidence
8. **You decide** → Export to save, or it's gone when app closes

## Important Files & Folders

```
<malwise-root>/
├── setup.py                          ← Python package setup (KEEP THIS)
├── src/malwise/server/api_server.py  ← The backend brain
├── ui/main.js                        ← Auto-starts the backend
├── ui/preload.js                     ← Secure file access
├── ui/ui/src/components/
│   ├── Scanner.js                    ← File upload & analysis
│   └── History.js                    ← Results list
├── temp_uploads/                     ← Temporary files (safe to delete)
└── results/                          ← Old folder (safe to delete)
```

**What to keep:**
- ✅ `setup.py`
- ✅ `src/` folder
- ✅ `ui/` folder

**What to delete if space-constrained:**
- ❌ `results/` folder (no longer used)
- ❌ `test_api.py` file (debug only)
- ❌ `malwise_analysis.db` file (old database, no longer used)
- ❌ `temp_uploads/` when you're done analyzing (gets recreated automatically)

## Pro Tips 💡

### Tip 1: Export Early, Export Often
Don't lose your analysis results! Before closing the app, export anything important:
- Click the checkboxes in History
- Click "Export"
- Choose a location to save
- Done! You now have a permanent record

### Tip 2: Use Dark Mode for Late Night Analysis
Go to Settings → Toggle Dark Mode on. Your eyes will thank you.

### Tip 3: Check the Console If Something Goes Wrong
Press **F12** in the app → Click **Console** tab. You'll see detailed error messages that can help with troubleshooting.

### Tip 4: Test With a Small File First
Before analyzing your suspicious file, test with a known benign .exe (like a Windows system file). This verifies everything is working.

### Tip 5: Read the Recommendations
The app tells you what to do based on the risk level. Follow them!
- **High Risk** → Isolate/delete the file
- **Medium Risk** → Monitor it, don't run it
- **Low Risk** → Probably safe, but keep antivirus enabled

## Frequently Asked Questions

**Q: Where are my analysis results stored?**
A: In your computer's RAM during the session. Export them to JSON if you want to keep them.

**Q: Can I analyze files on a network drive?**
A: Yes, but make sure the file is fully copied locally first for best results.

**Q: How long does an analysis take?**
A: Usually 30 seconds to 5 minutes, depending on file size and complexity.

**Q: Can I analyze .dll or other file types?**
A: Currently optimized for .exe files. Other file types may work but aren't officially supported.

**Q: Is Malwise internet-connected?**
A: No, everything runs locally on your computer. Completely offline.

**Q: Can I use this on production servers?**
A: Not recommended without additional security/hardening. See the troubleshooting section for production tips.

## Getting More Help

If you get stuck:

1. **Check Troubleshooting Guide** above - most issues are covered
2. **Read the console logs** - Press F12 and check the Console tab
3. **Review the docs** - Check `docs/explainability/` for technical details
4. **Check file permissions** - Make sure you can read the files you're trying to analyze

## What's Next?

- Try analyzing some files!
- Test the export feature
- Share Malwise with colleagues
- Report any bugs or feature requests

---

**Happy analyzing! Stay safe out there. 🛡️**
- **Dependencies**: Verify all packages installed: `pip freeze`

## File Structure Reference

```
Malwise/
├── src/malwise/
│   ├── server/
│   │   └── api_server.py          # FastAPI server (entry point)
│   ├── core/
│   │   ├── final_pipeline.py      # Main analysis orchestrator
│   │   ├── decision_engine.py     # Verdict logic
│   │   └── report_generator.py    # Report formatting
│   ├── models/
│   │   ├── static_model/          # Static analysis ML model
│   │   └── dynamic_model/         # Dynamic analysis ML model
│   └── explainability/
│       ├── explainability_engine.py
│       └── malwise_explainability_bridge.py
├── ui/
│   ├── main.js                    # Electron entry point
│   ├── preload.js                 # IPC bridge
│   └── ui/
│       ├── public/electron.js     # Electron config
│       └── src/components/
│           ├── Scanner.js         # Analysis UI (API integration)
│           ├── History.js         # Results database (API integration)
│           └── Settings.js        # Preferences
├── malwise_analysis.db            # SQLite database (created at runtime)
└── temp_uploads/                  # Temporary file storage (created at runtime)
```

---

**Last Updated**: 2024-04-24  
**Integration Status**: ✅ Complete  
**Version**: 1.0.0
