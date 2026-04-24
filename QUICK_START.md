# Quick Start - Running Malwise

## Prerequisites

Before running, ensure Python packages are installed:
```powershell
cd <malwise-root>  # Navigate to your Malwise project directory
pip install -e .
```

This installs the `malwise` package and all its dependencies (FastAPI, Uvicorn, NumPy, Pandas, etc.).

**Note:** Replace `<malwise-root>` with the path to your Malwise directory (e.g., `C:\path\to\Malwise` or `~/Malwise`)

## Starting the Application

Simply run the Electron app - **everything starts automatically!**

```powershell
cd <malwise-root>/ui  # Navigate to UI folder
npm run dev
```

The app will automatically:
- ✅ Start the FastAPI backend on port 8000 (with health checks)
- ✅ Launch React dev server on port 3000
- ✅ Open Electron window with developer tools
- ✅ Connect UI to API for real malware analysis

**No need to start backend or React server manually!**

## Key Architecture

### Backend (src/malwise/server/api_server.py)
- ✅ FastAPI server with CORS enabled
- ✅ **In-memory result storage** (session-only, no persistence to disk)
- ✅ File upload and analysis pipeline integration
- ✅ Results cleared on server restart

### Frontend (Electron + React)

**Scanner.js**
- ✅ Native file dialog for .exe selection
- ✅ Real file upload to `/analyze` endpoint
- ✅ Progress tracking (10% → 100%)
- ✅ Displays verdict, confidence, risk level, factors, recommendations
- ✅ Export results to JSON (manual save only)
- ✅ Proper error handling with user-friendly messages

**History.js**
- ✅ **Session-only history** (stored in memory)
- ⚠️ **Results cleared when app closes** - export to save permanently
- ✅ Fetches all scans from in-memory storage
- ✅ Batch delete functionality
- ✅ Auto-refresh after operations

**Electron (ui/main.js)**
- ✅ Auto-starts FastAPI backend with health checks
- ✅ Spawns React dev server
- ✅ Properly manages process lifecycle
- ✅ Cleans up on app close

**Preload (ui/preload.js)**
- ✅ Secure file system access through preload bridge
- ✅ Exposes: `openFileDialog()`, `saveFileDialog()`, `readFileSync()`, `writeFileSync()`, `basename()`

## API Endpoints Available

```
POST   /analyze              - Upload file for analysis
GET    /result/{id}          - Get analysis result
GET    /list-all             - Get all analyses (for History)
DELETE /delete/{id}          - Delete single analysis
POST   /delete-batch         - Delete multiple analyses
GET    /health               - Health check
```

## Data Flow

```
User selects .exe file (via native file dialog)
    ↓
Scanner.js reads file and sends to /analyze
    ↓
Backend analyzes file (static + dynamic + explainability)
    ↓
Result stored in memory (ANALYSIS_RESULTS dict)
    ↓
Scanner.js fetches from /result/{id}
    ↓
Results displayed with explanation
    ↓
User sees in History tab (session-only)
    ↓
User can:
  • Export to JSON (manual save)
  • Delete from session
  • OR app closes → results cleared
```

**Important:** Results are NOT persistent. Export to save them!

## Features

✅ **Real-Time File Analysis**
- Upload .exe files via native file dialog
- Real malware detection (not mock data)
- Progress tracking with visual feedback
- Risk assessment and explanations

✅ **Result Display**
- Verdict (Benign/Malicious)
- Confidence score
- Risk level
- Top contributing factors
- AI recommendations

✅ **Session-Only History**
- All scans stored in memory during session
- ⚠️ **Cleared when app closes**
- Batch operations (delete, export)
- Manual export to JSON for permanent saving

✅ **Privacy-Focused**
- No results stored on disk (except manual exports)
- No database persistence
- Temp files cleaned up after analysis
- Full user control over data

✅ **Error Handling**
- Connection error detection
- Timeout handling
- User-friendly error messages

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "Cannot connect to API" | Check console for "✅ API server started successfully on port 8000" |
| Backend not starting | Ensure Python packages installed: `pip install -e .` |
| History doesn't load | Click "Refresh" button - data is in memory only |
| Results disappeared | They're session-only. Export to save permanently next time. |
| File upload fails | Check file exists and is a valid .exe file |
| Analysis timeout | Try a smaller file or check system resources |
| "Cannot read properties of null" | This is fixed - all file ops use preload bridge |

## Next Steps

1. Run `npm run dev` from `ui/` folder
2. Wait for "✅ API server started successfully" message
3. Test with a sample .exe file
4. Try the export feature to save results
5. Check console for debugging info

## Key Files

- **API Server:** `src/malwise/server/api_server.py` (in-memory storage)
- **Scanner UI:** `ui/ui/src/components/Scanner.js`
- **History UI:** `ui/ui/src/components/History.js`
- **Electron Main:** `ui/main.js` (auto-starts backend)
- **Preload Bridge:** `ui/preload.js` (secure file access)
- **Setup:** `setup.py` (required for `pip install -e .`)

## Important Notes

⚠️ **Session-Only Results**
- Results exist in memory only during app runtime
- They are cleared when the app closes
- To keep results, use the **Export** button to save to JSON

🔒 **Privacy**
- No results saved to disk automatically
- No SQLite database
- No tracking files in workspace
- Users have full control

📦 **Cleanup**
- You can safely delete: `results/` folder, `test_api.py`, `malwise_analysis.db`
- Keep: `temp_uploads/` (used during analysis), `setup.py` (required)

**Happy analyzing! 🎯**
