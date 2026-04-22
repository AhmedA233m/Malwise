const { app, BrowserWindow, dialog, ipcMain } = require("electron");
const path = require("path");
const os = require("os");
const fs = require("fs");
const { spawn } = require("child_process");

function resolveBackendRoot() {
  const candidates = [
    process.env.MALWISE_BACKEND_ROOT,
    path.join(os.homedir(), "Downloads", "Malwise"),
    path.join(os.homedir(), "Malwise"),
    path.join(__dirname, "Malwise"),
  ].filter(Boolean);

  for (const candidate of candidates) {
    const finalPipelinePath = path.join(candidate, "core", "final_pipeline.py");
    if (fs.existsSync(finalPipelinePath)) {
      return candidate;
    }
  }

  return null;
}

function resolvePythonCommand(backendRoot) {
  const candidates = [
    process.env.MALWISE_PYTHON,
    path.join(backendRoot, "venv", "Scripts", "python.exe"),
    "python",
  ].filter(Boolean);

  for (const command of candidates) {
    if (command === "python" || command === "py") {
      return command;
    }
    if (fs.existsSync(command)) {
      return command;
    }
  }

  return "python";
}

function emitProgress(event, progress, stage, message) {
  event.sender.send("scan:progress", { progress, stage, message });
}

function parseAndEmitProgress(event, stdoutText, state) {
  const lines = stdoutText.split(/\r?\n/).filter(Boolean);

  for (const line of lines) {
    if (line.includes("[STEP 1]")) {
      state.progress = Math.max(state.progress, 20);
      emitProgress(event, state.progress, "static", "Running static analysis");
    }

    if (line.includes("[STATIC]")) {
      state.progress = Math.max(state.progress, 45);
      emitProgress(event, state.progress, "static", "Static analysis complete");
    }

    if (line.includes("Static uncertain")) {
      state.progress = Math.max(state.progress, 60);
      emitProgress(event, state.progress, "dynamic", "Static uncertain, starting dynamic analysis");
    }

    if (line.includes("Submitted to CAPE server")) {
      state.progress = Math.max(state.progress, 70);
      emitProgress(event, state.progress, "dynamic", "File submitted for dynamic analysis");
    }

    if (line.includes("still running")) {
      state.progress = Math.min(Math.max(state.progress + 3, 72), 88);
      emitProgress(event, state.progress, "dynamic", "Dynamic analysis in progress");
    }

    if (line.includes("[DYNAMIC]")) {
      state.progress = Math.max(state.progress, 90);
      emitProgress(event, state.progress, "dynamic", "Dynamic analysis complete");
    }

    if (line.includes("Static model confident")) {
      state.progress = Math.max(state.progress, 85);
      emitProgress(event, state.progress, "decision", "Static verdict confident");
    }

    if (line.includes("FINAL MALWARE ANALYSIS REPORT")) {
      state.progress = Math.max(state.progress, 96);
      emitProgress(event, state.progress, "decision", "Preparing final result");
    }
  }
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1400,
    height: 900,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  // LOAD REACT DEV SERVER
  win.loadURL("http://localhost:3000");

  // OPEN DEVTOOLS FOR DEBUGGING
  win.webContents.openDevTools();
}

app.whenReady().then(createWindow);

ipcMain.handle("file:pickExe", async () => {
  const result = await dialog.showOpenDialog({
    title: "Select executable file",
    properties: ["openFile"],
    filters: [
      { name: "Windows Executable", extensions: ["exe"] },
    ],
  });

  if (result.canceled || result.filePaths.length === 0) {
    return null;
  }

  const selectedPath = result.filePaths[0];
  const fileStats = fs.statSync(selectedPath);

  return {
    path: selectedPath,
    name: path.basename(selectedPath),
    size: fileStats.size,
  };
});

ipcMain.handle("scan:start", async (event, payload) => {
  const filePath = payload && payload.filePath;

  if (!filePath || !filePath.toLowerCase().endsWith(".exe")) {
    throw new Error("Please select a valid .exe file.");
  }

  const backendRoot = resolveBackendRoot();

  if (!backendRoot) {
    throw new Error(
      "Backend folder not found. Set MALWISE_BACKEND_ROOT or place backend at ~/Downloads/Malwise."
    );
  }

  const pythonCommand = resolvePythonCommand(backendRoot);
  emitProgress(event, 8, "setup", "Starting malware analysis pipeline");

  const pythonSnippet = [
    "import json, sys",
    "from core.final_pipeline import MalwisePipeline",
    "pipeline = MalwisePipeline()",
    "result = pipeline.analyze_file(sys.argv[1])",
    "safe = pipeline._sanitize_for_json(result)",
    "print('__MALWISE_JSON_START__')",
    "print(json.dumps(safe))",
    "print('__MALWISE_JSON_END__')",
  ].join("; ");

  return new Promise((resolve, reject) => {
    const processState = { progress: 8 };
    let stdoutBuffer = "";
    let stderrBuffer = "";

    const scanProcess = spawn(
      pythonCommand,
      ["-c", pythonSnippet, filePath],
      {
        cwd: backendRoot,
      }
    );

    scanProcess.stdout.on("data", (data) => {
      const text = String(data);
      stdoutBuffer += text;
      parseAndEmitProgress(event, text, processState);
    });

    scanProcess.stderr.on("data", (data) => {
      stderrBuffer += String(data);
    });

    scanProcess.on("error", (error) => {
      reject(new Error(`Failed to start scanner process: ${error.message}`));
    });

    scanProcess.on("close", (code) => {
      if (code !== 0) {
        reject(new Error(`Scanner process failed (code ${code}). ${stderrBuffer || "No stderr output."}`));
        return;
      }

      const match = stdoutBuffer.match(/__MALWISE_JSON_START__\s*([\s\S]*?)\s*__MALWISE_JSON_END__/);

      if (!match || !match[1]) {
        reject(new Error("Scan completed but no result JSON was captured."));
        return;
      }

      try {
        const parsed = JSON.parse(match[1]);
        emitProgress(event, 100, "done", "Scan completed");
        resolve(parsed);
      } catch (error) {
        reject(new Error(`Could not parse scanner output: ${error.message}`));
      }
    });
  });
});