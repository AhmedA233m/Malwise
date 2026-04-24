const { contextBridge, ipcRenderer } = require("electron");
const fs = require("fs");
const path = require("path");

contextBridge.exposeInMainWorld("malwiseApi", {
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

// Note: Scanner.js and History.js now use direct Axios calls to the API server
// instead of IPC-based communication for analysis operations.
// The IPC layer is now only used for file dialogs and system interactions.
