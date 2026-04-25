const { app, BrowserWindow, dialog, ipcMain } = require("electron");
const path = require("path");

let mainWindow = null;

// Backend URL
// Change only this value when TryCloudflare gives a new URL.
const API_BASE_URL =
  process.env.MALWISE_API_BASE_URL ||
  "https://smilies-postage-magazines-differences.trycloudflare.com";

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  // React frontend running on Windows
  mainWindow.loadURL("http://localhost:3000");

  // Keep DevTools open while testing
  mainWindow.webContents.openDevTools();

  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

app.whenReady().then(() => {
  console.log("");
  console.log("🚀 Malwise - Starting Frontend");
  console.log("═".repeat(50));
  console.log("📡 Backend server:", API_BASE_URL);
  console.log("📱 Opening Electron window...");
  createWindow();
  console.log("═".repeat(50));
  console.log("");
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});

app.on("activate", () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow();
  }
});

// Open .exe file dialog
ipcMain.handle("open-file-dialog", async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: "Select executable file",
    properties: ["openFile"],
    filters: [{ name: "Windows Executable", extensions: ["exe"] }],
  });

  if (result.canceled || result.filePaths.length === 0) {
    return null;
  }

  return result.filePaths[0];
});

// Save JSON/result file dialog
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

// Give React frontend the backend URL
ipcMain.handle("get-api-base-url", async () => {
  return API_BASE_URL;
});