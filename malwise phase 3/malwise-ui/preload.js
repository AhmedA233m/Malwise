const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("malwiseApi", {
  pickExeFile: () => ipcRenderer.invoke("file:pickExe"),
  startScan: (filePath) => ipcRenderer.invoke("scan:start", { filePath }),
  onScanProgress: (callback) => {
    const listener = (_, payload) => callback(payload);
    ipcRenderer.on("scan:progress", listener);
    return () => ipcRenderer.removeListener("scan:progress", listener);
  },
});
