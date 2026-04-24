const { app, BrowserWindow, dialog, ipcMain } = require("electron");
const path = require("path");
const os = require("os");
const fs = require("fs");
const { spawn } = require("child_process");
const http = require("http");

// API Server Configuration
const API_PORT = 8000;
const API_STARTUP_TIMEOUT = 30000; // 30 seconds
let apiServerProcess = null;
let mainWindow = null;

function resolveBackendRoot() {
  // First check if we're running from within the Malwise backend itself
  const __dirname_backup = __dirname;
  
  // Check one level up (if ui is inside Malwise folder)
  const parentMalwise = path.join(__dirname_backup, "..", "..", "src", "malwise");
  if (fs.existsSync(path.join(parentMalwise, "core", "final_pipeline.py"))) {
    return path.dirname(parentMalwise);
  }

  const candidates = [
    process.env.MALWISE_BACKEND_ROOT,
    path.join(os.homedir(), "Downloads", "Malwise"),
    path.join(os.homedir(), "Malwise"),
    path.join(__dirname_backup, "..", "Malwise"),
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "src", "malwise", "core", "final_pipeline.py"))) {
      return candidate;
    }
  }

  return null;
}

function resolvePythonCommand(backendRoot) {
  // Try candidates in order - prioritize venv, then system Python
  const candidates = [
    process.env.MALWISE_PYTHON,
    path.join(backendRoot, "venv", "Scripts", "python.exe"),
    path.join(backendRoot, "venv", "bin", "python"),
    "python.exe",  // Windows system Python
    "python",      // Unix/Windows system Python
    "py",          // Windows py launcher
  ].filter(Boolean);

  // Try each candidate
  for (const command of candidates) {
    // Check full paths with fs.existsSync
    if (!command.includes(path.sep) && !command.includes("/")) {
      // This is a PATH-based command, skip fs check
      continue;
    }
    
    if (fs.existsSync(command)) {
      console.log("Found Python at:", command);
      return command;
    }
  }

  // If no full path found, try PATH commands
  const pathCommands = ["python.exe", "python", "py"];
  for (const command of pathCommands) {
    console.log("Trying Python command:", command);
    return command; // Return the first available PATH command to try
  }

  return "python";
}

function checkAPIHealth() {
  return new Promise((resolve) => {
    const request = http.get(`http://localhost:${API_PORT}/health`, (res) => {
      resolve(res.statusCode === 200);
    });
    request.on("error", () => resolve(false));
    request.setTimeout(5000, () => request.abort());
  });
}

async function startAPIServer() {
  const backendRoot = resolveBackendRoot();
  
  if (!backendRoot) {
    console.error("❌ Backend folder not found!");
    console.error("   Set MALWISE_BACKEND_ROOT or place backend at ~/Downloads/Malwise");
    return false;
  }

  console.log("🔍 Backend root:", backendRoot);
  
  const pythonCommand = resolvePythonCommand(backendRoot);
  console.log("🐍 Python command:", pythonCommand);

  return new Promise((resolve) => {
    try {
      // Start FastAPI server
      apiServerProcess = spawn(pythonCommand, ["-m", "uvicorn", "malwise.server.api_server:app", "--host", "0.0.0.0", "--port", String(API_PORT)], {
        cwd: backendRoot,
        stdio: ["ignore", "pipe", "pipe"],
        detached: false,
      });

      let startupTimeout;
      let healthCheckInterval;
      let isResolved = false;

      const cleanup = () => {
        clearTimeout(startupTimeout);
        clearInterval(healthCheckInterval);
      };

      // Timeout for startup
      startupTimeout = setTimeout(() => {
        if (!isResolved) {
          isResolved = true;
          cleanup();
          console.error("⏱️  API server startup timeout (30s exceeded)");
          resolve(false);
        }
      }, API_STARTUP_TIMEOUT);

      // Check API health periodically
      healthCheckInterval = setInterval(async () => {
        const isHealthy = await checkAPIHealth();
        if (isHealthy && !isResolved) {
          isResolved = true;
          cleanup();
          console.log("✅ API server started successfully on port", API_PORT);
          console.log("📡 Backend is ready for analysis");
          resolve(true);
        }
      }, 1000);

      // Handle process errors
      apiServerProcess.stderr.on("data", (data) => {
        const message = String(data).trim();
        if (message) {
          console.log("[Backend]", message);
        }
      });

      apiServerProcess.stdout.on("data", (data) => {
        const message = String(data).trim();
        if (message && message.includes("Uvicorn running")) {
          console.log("📡 [Backend]", message);
        }
      });

      apiServerProcess.on("error", (error) => {
        if (!isResolved) {
          isResolved = true;
          cleanup();
          console.error("Failed to start API server:", error.message);
          resolve(false);
        }
      });

      apiServerProcess.on("close", (code) => {
        if (!isResolved) {
          isResolved = true;
          cleanup();
          console.error("API server closed with code:", code);
          resolve(false);
        }
      });

    } catch (error) {
      console.error("Error starting API server:", error);
      resolve(false);
    }
  });
}

function stopAPIServer() {
  if (apiServerProcess) {
    try {
      process.kill(-apiServerProcess.pid); // Kill process group
    } catch (error) {
      console.warn("Error stopping API server:", error.message);
    }
    apiServerProcess = null;
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  // LOAD REACT DEV SERVER
  mainWindow.loadURL("http://localhost:3000");

  // OPEN DEVTOOLS FOR DEBUGGING
  mainWindow.webContents.openDevTools();

  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

app.on("before-quit", () => {
  console.log("🛑 Stopping API server...");
  stopAPIServer();
  console.log("✅ Malwise closed");
});

app.whenReady().then(async () => {
  console.log("");
  console.log("🚀 Malwise - Starting Application");
  console.log("═".repeat(50));
  
  // Start API server first
  console.log("⏳ Starting backend API server...");
  const apiStarted = await startAPIServer();
  
  if (!apiStarted) {
    console.warn("⚠️  Warning: API server failed to start");
    console.warn("   App may not function properly without backend");
    console.warn("   Make sure Python is installed and backend dependencies are met");
  } else {
    console.log("✅ Backend API is online and ready");
  }

  console.log("📱 Opening Electron window...");
  createWindow();
  console.log("═".repeat(50));
  console.log("");
});


// IPC Handlers
ipcMain.handle("open-file-dialog", async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: "Select executable file",
    properties: ["openFile"],
    filters: [
      { name: "Windows Executable", extensions: ["exe"] },
    ],
  });

  if (result.canceled || result.filePaths.length === 0) {
    return null;
  }

  return result.filePaths[0];
});

ipcMain.handle("save-file-dialog", async (event, fileName) => {
  const result = await dialog.showSaveDialog(mainWindow, {
    title: "Save file",
    defaultPath: fileName,
    filters: [
      { name: "JSON Files", extensions: ["json"] },
      { name: "All Files", extensions: ["*"] },
    ],
  });

  if (result.canceled) {
    return null;
  }

  return result.filePath;
});