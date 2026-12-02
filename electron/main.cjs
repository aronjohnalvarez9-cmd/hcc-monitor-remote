const {
  app,
  BrowserWindow,
  ipcMain,
  desktopCapturer,
  session,
} = require("electron");
const { createServer } = require("node:http");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { WebSocketServer, WebSocket } = require("ws");
const {
  isValidIdentity,
  isValidPairingCode,
  verifyProof,
} = require("./auth.cjs");

let mainWindow;
let httpServer;
let socketServer;
let devices = new Map();
let knownDevices = new Map();
let activePairingCode = "";
let selectedCaptureSourceId;
const failedAuthByAddress = new Map();

function publishFleet() {
  if (!mainWindow || mainWindow.isDestroyed()) return;
  const rows = Array.from(knownDevices.values()).map((known) => {
    const active = devices.get(known.id);
    return {
      ...known,
      connected: Boolean(active && active.socket.readyState === WebSocket.OPEN),
    };
  });
  mainWindow.webContents.send("master:fleet", rows);
}

function saveKnownDevices() {
  const file = path.join(app.getPath("userData"), "devices.json");
  fs.promises
    .writeFile(file, JSON.stringify(Array.from(knownDevices.values()), null, 2))
    .catch((error) => {
      mainWindow?.webContents.send("master:error", `Could not save lab computers: ${error.message}`);
    });
}

function loadKnownDevices() {
  const file = path.join(app.getPath("userData"), "devices.json");
  try {
    const rows = JSON.parse(fs.readFileSync(file, "utf8"));
    if (Array.isArray(rows)) {
      knownDevices = new Map(
        rows
          .filter((device) => device && typeof device.id === "string")
          .map((device) => [device.id, {
            id: device.id,
            name: device.name,
            ip: device.ip,
            lastSeen: device.lastSeen,
            latency: device.latency,
          }]),
      );
    }
  } catch (error) {
    if (error.code !== "ENOENT") {
      console.error("Could not load lab computer inventory:", error);
    }
  }
}

function startHeartbeat() {
  return setInterval(() => {
    const now = Date.now();
    for (const [id, device] of devices) {
      if (device.socket.readyState !== WebSocket.OPEN) continue;
      device.socket.send(JSON.stringify({ type: "ping", timestamp: now }));
      if (now - device.lastSeen > 15000) {
        device.socket.terminate();
        devices.delete(id);
        const known = knownDevices.get(id);
        if (known) known.lastSeen = now;
        saveKnownDevices();
      }
    }
    publishFleet();
  }, 3000);
}

let heartbeat;

async function startMaster({ pairingCode, port = 47821 }) {
  if (socketServer) return { ok: true, port };
  if (!isValidPairingCode(pairingCode)) {
    return { ok: false, error: "Pairing code must be 12 characters." };
  }
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    return { ok: false, error: "The master port must be between 1024 and 65535." };
  }

  activePairingCode = pairingCode;
  httpServer = createServer();
  socketServer = new WebSocketServer({ server: httpServer, maxPayload: 16 * 1024 });
  socketServer.on("connection", (socket, request) => {
    socket.isAuthenticated = false;
    const address = request.socket.remoteAddress || "unknown";
    const failed = failedAuthByAddress.get(address);
    if (failed && failed.blockedUntil > Date.now()) {
      socket.close(1008, "Too many pairing attempts");
      return;
    }
    const nonce = randomBytes(32).toString("base64url");
    socket.send(JSON.stringify({ type: "challenge", nonce }));
    const authTimeout = setTimeout(() => socket.close(1008, "Authentication timed out"), 10_000);
    socket.on("message", (raw) => {
      let message;
      try {
        message = JSON.parse(raw.toString());
      } catch {
        socket.close(1003, "Invalid message");
        return;
      }

      if (!socket.isAuthenticated) {
        if (
          message.type !== "authenticate" ||
          !isValidIdentity(message.id, message.name) ||
          !verifyProof(activePairingCode, nonce, message.id, message.name, message.proof)
        ) {
          const current = failedAuthByAddress.get(address);
          const attempts = current && current.resetAt > Date.now() ? current.attempts + 1 : 1;
          failedAuthByAddress.set(address, {
            attempts,
            resetAt: Date.now() + 60_000,
            blockedUntil: attempts >= 5 ? Date.now() + 60_000 : 0,
          });
          socket.close(1008, "Pairing rejected");
          return;
        }
        failedAuthByAddress.delete(address);
        clearTimeout(authTimeout);
        const old = devices.get(message.id);
        if (old && old.socket !== socket) old.socket.close(1000, "Device reconnected");
        socket.isAuthenticated = true;
        socket.deviceId = message.id;
        const knownDevice = {
          id: message.id,
          name: message.name,
          ip: request.socket.remoteAddress || "Local network",
          lastSeen: Date.now(),
          latency: null,
        };
        knownDevices.set(message.id, knownDevice);
        devices.set(message.id, { ...knownDevice, socket });
        saveKnownDevices();
        socket.send(JSON.stringify({ type: "welcome" }));
        publishFleet();
        return;
      }

      const device = devices.get(socket.deviceId);
      if (!device) return;
      if (message.type === "pong" && Number.isFinite(message.timestamp)) {
        device.latency = Math.max(0, Date.now() - message.timestamp);
        device.lastSeen = Date.now();
        const known = knownDevices.get(device.id);
        if (known) {
          known.latency = device.latency;
          known.lastSeen = device.lastSeen;
        }
        publishFleet();
        return;
      }
      if (message.type === "session-signal" && message.packet) {
        mainWindow?.webContents.send("master:message", {
          type: "session-signal",
          deviceId: socket.deviceId,
          packet: message.packet,
        });
      }
      if (message.type === "session-ended") {
        mainWindow?.webContents.send("master:message", {
          type: message.type,
          deviceId: socket.deviceId,
        });
      }
    });

    socket.on("close", () => {
      clearTimeout(authTimeout);
      if (socket.deviceId && devices.get(socket.deviceId)?.socket === socket) {
        devices.delete(socket.deviceId);
        const known = knownDevices.get(socket.deviceId);
        if (known) known.lastSeen = Date.now();
        saveKnownDevices();
        publishFleet();
      }
    });
  });

  try {
    await new Promise((resolve, reject) => {
      const onError = (error) => reject(error);
      httpServer.once("error", onError);
      httpServer.listen(port, "0.0.0.0", () => {
        httpServer.removeListener("error", onError);
        resolve();
      });
    });
  } catch (error) {
    socketServer.close();
    socketServer = undefined;
    httpServer = undefined;
    activePairingCode = "";
    return { ok: false, error: `Could not start the master service: ${error.message}` };
  }
  heartbeat = startHeartbeat();
  publishFleet();
  return { ok: true, port };
}

function stopMaster() {
  if (heartbeat) clearInterval(heartbeat);
  heartbeat = undefined;
  for (const device of devices.values()) {
    const known = knownDevices.get(device.id);
    if (known) known.lastSeen = Date.now();
    device.socket.close(1001, "Master stopped");
  }
  saveKnownDevices();
  devices.clear();
  if (socketServer) socketServer.close();
  if (httpServer) httpServer.close();
  socketServer = undefined;
  httpServer = undefined;
  activePairingCode = "";
  publishFleet();
  return { ok: true };
}

function makeWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 920,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: "#f5f7fb",
    title: "HCC Remote",
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  if (app.isPackaged) {
    mainWindow.loadFile(path.join(__dirname, "..", "dist", "index.html"));
  } else {
    mainWindow.loadURL("http://127.0.0.1:5173");
  }
}

ipcMain.handle("master:start", (_event, options) => startMaster(options));
ipcMain.handle("master:stop", () => stopMaster());
ipcMain.handle("master:send", (_event, { deviceId, payload }) => {
  const device = devices.get(deviceId);
  if (!device || device.socket.readyState !== WebSocket.OPEN) {
    return { ok: false, error: "This PC is no longer connected." };
  }
  device.socket.send(JSON.stringify(payload));
  return { ok: true };
});
ipcMain.handle("screen:list-sources", async () => {
  const sources = await desktopCapturer.getSources({
    types: ["screen"],
    thumbnailSize: { width: 1, height: 1 },
  });
  return sources.map(({ id, name }) => ({ id, name }));
});
ipcMain.handle("screen:select-source", (_event, sourceId) => {
  selectedCaptureSourceId = sourceId;
  return { ok: true };
});

app.whenReady().then(() => {
  loadKnownDevices();
  session.defaultSession.setDisplayMediaRequestHandler(
    async (_request, callback) => {
      try {
        const sources = await desktopCapturer.getSources({ types: ["screen"] });
        const source = sources.find((item) => item.id === selectedCaptureSourceId);
        selectedCaptureSourceId = undefined;
        callback(source ? { video: source } : {});
      } catch (error) {
        selectedCaptureSourceId = undefined;
        mainWindow?.webContents.send("master:error", `Could not start screen sharing: ${error.message}`);
        callback({});
      }
    },
  );
  makeWindow();
  publishFleet();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) makeWindow();
  });
});

app.on("window-all-closed", () => {
  stopMaster();
  if (process.platform !== "darwin") app.quit();
});

app.on("before-quit", () => stopMaster());
