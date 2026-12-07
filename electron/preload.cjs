const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("hcc", {
  getMasterAuthStatus: (apiUrl) => ipcRenderer.invoke("auth:status", apiUrl),
  signInMaster: (apiUrl) => ipcRenderer.invoke("auth:sign-in", apiUrl),
  signOutMaster: () => ipcRenderer.invoke("auth:sign-out"),
  startMaster: (options) => ipcRenderer.invoke("master:start", options),
  stopMaster: () => ipcRenderer.invoke("master:stop"),
  sendToDevice: (deviceId, payload) =>
    ipcRenderer.invoke("master:send", { deviceId, payload }),
  onFleetUpdate: (callback) => {
    const listener = (_event, devices) => callback(devices);
    ipcRenderer.on("master:fleet", listener);
    return () => ipcRenderer.removeListener("master:fleet", listener);
  },
  onMasterMessage: (callback) => {
    const listener = (_event, message) => callback(message);
    ipcRenderer.on("master:message", listener);
    return () => ipcRenderer.removeListener("master:message", listener);
  },
  onMasterError: (callback) => {
    const listener = (_event, message) => callback(message);
    ipcRenderer.on("master:error", listener);
    return () => ipcRenderer.removeListener("master:error", listener);
  },
  listCaptureSources: () => ipcRenderer.invoke("screen:list-sources"),
  selectCaptureSource: (sourceId) =>
    ipcRenderer.invoke("screen:select-source", sourceId),
  getLaunchAtLogin: () => ipcRenderer.invoke("app:launch-at-login:get"),
  setLaunchAtLogin: (enabled) =>
    ipcRenderer.invoke("app:launch-at-login:set", enabled),
});
