const { contextBridge, ipcRenderer } = require("electron");
const fs = require("fs");
const path = require("path");

contextBridge.exposeInMainWorld("malwiseApi", {
  // Backend URL
  getApiBaseUrl: () => ipcRenderer.invoke("get-api-base-url"),

  // File dialog handlers
  pickExeFile: () => ipcRenderer.invoke("open-file-dialog"),
  openFileDialog: () => ipcRenderer.invoke("open-file-dialog"),
  saveFileDialog: (fileName) => ipcRenderer.invoke("save-file-dialog", fileName),

  // File system access
  readFileSync: (filePath) => fs.readFileSync(filePath),
  writeFileSync: (filePath, data) => fs.writeFileSync(filePath, data),

  // Path utilities
  basename: (filePath) => path.basename(filePath),

  // Utility functions
  platform: process.platform,
});