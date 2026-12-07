const {
  app,
  BrowserWindow,
  ipcMain,
  desktopCapturer,
  session,
  safeStorage,
  shell,
} = require("electron");
const { createServer } = require("node:http");
const { createHash, randomBytes } = require("node:crypto");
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
let masterAuthSession;
let masterAuthDeviceId;
let masterAuthVerified = false;
let signInInProgress;
const failedAuthByAddress = new Map();

function hasActiveMasterAuth() {
  if (!masterAuthVerified || !masterAuthSession) return false;
  if (masterAuthSession.expiresAt <= Math.floor(Date.now() / 1000)) {
    masterAuthVerified = false;
    return false;
  }
  return true;
}

function authFile(name) {
  return path.join(app.getPath("userData"), name);
}

function readEncryptedValue(name) {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error("Secure local storage is unavailable on this computer.");
  }
  try {
    const stored = JSON.parse(fs.readFileSync(authFile(name), "utf8"));
    if (typeof stored.value !== "string") {
      throw new Error("The saved Master account data is invalid.");
    }
    return safeStorage.decryptString(Buffer.from(stored.value, "base64"));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new Error(`Could not read saved Master account data: ${error.message}`);
  }
}

function writeEncryptedValue(name, value) {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error("Secure local storage is unavailable on this computer.");
  }
  const encrypted = safeStorage.encryptString(value).toString("base64");
  fs.writeFileSync(authFile(name), JSON.stringify({ value: encrypted }), { mode: 0o600 });
}

function clearEncryptedValue(name) {
  try {
    fs.unlinkSync(authFile(name));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

function getMasterAuthDeviceId() {
  if (masterAuthDeviceId) return masterAuthDeviceId;
  const stored = readEncryptedValue("master-device.json");
  if (stored) {
    if (!/^[a-f0-9]{64}$/.test(stored)) {
      throw new Error("The saved Master PC identity is invalid.");
    }
    masterAuthDeviceId = stored;
    return stored;
  }
  masterAuthDeviceId = randomBytes(32).toString("hex");
  writeEncryptedValue("master-device.json", masterAuthDeviceId);
  return masterAuthDeviceId;
}

function readMasterAuthSession() {
  const stored = readEncryptedValue("master-session.json");
  if (!stored) return null;
  let value;
  try {
    value = JSON.parse(stored);
  } catch {
    throw new Error("The saved Master sign-in is invalid. Sign in again.");
  }
  if (
    typeof value.token !== "string" ||
    typeof value.email !== "string" ||
    typeof value.apiUrl !== "string" ||
    !Number.isFinite(value.expiresAt)
  ) {
    throw new Error("The saved Master sign-in is invalid. Sign in again.");
  }
  return value;
}

function normalizeAuthApiUrl(value) {
  if (typeof value !== "string" || value.length > 512) {
    throw new Error("Enter the HTTPS address of the Master authentication service.");
  }
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new Error("Enter a valid authentication service address.");
  }
  const localHost = ["127.0.0.1", "localhost"].includes(url.hostname);
  if (
    (url.protocol !== "https:" && !(url.protocol === "http:" && localHost)) ||
    url.username ||
    url.password ||
    (url.pathname !== "/" && url.pathname !== "") ||
    url.search ||
    url.hash
  ) {
    throw new Error("Use the authentication service's HTTPS origin (localhost is allowed for development).");
  }
  return url.origin;
}

async function authRequest(apiUrl, route, options = {}) {
  const response = await fetch(new URL(route, `${apiUrl}/`), {
    ...options,
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  let body;
  try {
    body = await response.json();
  } catch {
    throw new Error("The authentication service returned an invalid response.");
  }
  if (!response.ok) {
    const error = new Error(body.error || `Authentication service error (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return body;
}

function base64Url(value) {
  return value.toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function runGoogleSignIn(apiUrl, deviceId) {
  const config = await authRequest(apiUrl, "/v1/config");
  if (typeof config.clientId !== "string" || !config.clientId.endsWith(".apps.googleusercontent.com")) {
    throw new Error("The authentication service has an invalid Google OAuth configuration.");
  }

  const state = base64Url(randomBytes(32));
  const nonce = base64Url(randomBytes(32));
  const codeVerifier = base64Url(randomBytes(32));
  const codeChallenge = base64Url(createHash("sha256").update(codeVerifier).digest());
  let callbackResolve;
  let callbackReject;
  const callbackPromise = new Promise((resolve, reject) => {
    callbackResolve = resolve;
    callbackReject = reject;
  });
  let callbackReceived = false;
  const callbackServer = createServer((request, response) => {
    const callbackUrl = new URL(request.url, "http://127.0.0.1");
    if (request.method !== "GET" || callbackUrl.pathname !== "/oauth2callback") {
      response.writeHead(404).end("Not found");
      return;
    }
    if (callbackReceived) {
      response.writeHead(409).end("Sign-in callback already received.");
      return;
    }
    callbackReceived = true;
    const returnedState = callbackUrl.searchParams.get("state");
    const code = callbackUrl.searchParams.get("code");
    if (returnedState !== state || !code || code.length > 4096) {
      response.writeHead(400, { "content-type": "text/plain; charset=utf-8" })
        .end("Sign-in could not be verified. Return to HCC Remote and try again.");
      callbackReject(new Error("Google sign-in could not be verified. Please try again."));
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" })
      .end("<!doctype html><title>HCC Remote</title><p>Sign-in complete. You can return to HCC Remote.</p>");
    callbackResolve(code);
  });

  try {
    await new Promise((resolve, reject) => {
      callbackServer.once("error", reject);
      callbackServer.listen(0, "127.0.0.1", resolve);
    });
  } catch (error) {
    callbackServer.close();
    throw error;
  }
  const address = callbackServer.address();
  const redirectUri = `http://127.0.0.1:${address.port}/oauth2callback`;
  const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  authUrl.search = new URLSearchParams({
    client_id: config.clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email profile",
    state,
    nonce,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    prompt: "select_account",
  }).toString();

  const timeout = setTimeout(() => {
    callbackReject(new Error("Google sign-in timed out. Please try again."));
  }, 180_000);
  try {
    await shell.openExternal(authUrl.toString());
    const code = await callbackPromise;
    return await authRequest(apiUrl, "/v1/auth/complete", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code, codeVerifier, nonce, redirectUri, deviceId }),
    });
  } finally {
    clearTimeout(timeout);
    callbackServer.close();
  }
}

async function signInMaster(apiUrlValue) {
  const apiUrl = normalizeAuthApiUrl(apiUrlValue);
  const deviceId = getMasterAuthDeviceId();
  const result = await runGoogleSignIn(apiUrl, deviceId);
  const expiresAt = Number(result.expiresAt);
  if (
    typeof result.sessionToken !== "string" ||
    typeof result.email !== "string" ||
    !Number.isFinite(expiresAt)
  ) {
    throw new Error("The authentication service returned an invalid sign-in session.");
  }
  const saved = { token: result.sessionToken, email: result.email, expiresAt, apiUrl };
  writeEncryptedValue("master-session.json", JSON.stringify(saved));
  masterAuthSession = saved;
  masterAuthVerified = true;
  return { authenticated: true, email: saved.email, expiresAt: saved.expiresAt };
}

async function getMasterAuthStatus(apiUrlValue) {
  try {
    const apiUrl = normalizeAuthApiUrl(apiUrlValue);
    const saved = readMasterAuthSession();
    if (!saved) {
      masterAuthSession = undefined;
      masterAuthVerified = false;
      return { authenticated: false };
    }
    if (saved.apiUrl !== apiUrl) {
      masterAuthSession = undefined;
      masterAuthVerified = false;
      return {
        authenticated: false,
        error: "This saved account belongs to a different authentication service. Restore its service address or sign in again.",
      };
    }
    if (saved.expiresAt <= Math.floor(Date.now() / 1000)) {
      clearEncryptedValue("master-session.json");
      masterAuthSession = undefined;
      masterAuthVerified = false;
      return { authenticated: false };
    }
    const result = await authRequest(apiUrl, "/v1/session", {
      headers: { authorization: `Bearer ${saved.token}` },
    });
    if (result.authenticated !== true || result.email !== saved.email) {
      throw new Error("The authentication service returned an invalid session.");
    }
    masterAuthSession = saved;
    masterAuthVerified = true;
    return { authenticated: true, email: saved.email, expiresAt: saved.expiresAt };
  } catch (error) {
    masterAuthVerified = false;
    if (error.status === 401) {
      clearEncryptedValue("master-session.json");
      masterAuthSession = undefined;
      return { authenticated: false };
    }
    return { authenticated: false, error: error.message };
  }
}

async function signOutMaster() {
  let logoutError;
  let saved;
  try {
    saved = masterAuthSession || readMasterAuthSession();
  } catch (error) {
    logoutError = error;
  }
  if (saved) {
    try {
      await authRequest(saved.apiUrl, "/v1/logout", {
        method: "POST",
        headers: { authorization: `Bearer ${saved.token}` },
      });
    } catch (error) {
      logoutError = error;
    }
  }
  try {
    clearEncryptedValue("master-session.json");
  } catch (error) {
    logoutError = logoutError || error;
  }
  masterAuthSession = undefined;
  masterAuthVerified = false;
  stopMaster();
  return logoutError
    ? { ok: false, error: `Signed out on this PC, but the online session could not be revoked: ${logoutError.message}` }
    : { ok: true };
}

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
    if (!hasActiveMasterAuth()) {
      stopMaster();
      mainWindow?.webContents.send("master:error", "Master sign-in expired. Sign in again to continue.");
      return;
    }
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
  if (!hasActiveMasterAuth()) {
    return { ok: false, error: "Sign in with the authorized teacher Google account before starting the Master service." };
  }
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
    minWidth: 980,
    minHeight: 680,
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

ipcMain.handle("auth:sign-in", (_event, apiUrl) => {
  if (signInInProgress) return signInInProgress;
  signInInProgress = signInMaster(apiUrl).finally(() => {
    signInInProgress = undefined;
  });
  return signInInProgress;
});
ipcMain.handle("auth:status", (_event, apiUrl) => getMasterAuthStatus(apiUrl));
ipcMain.handle("auth:sign-out", () => signOutMaster());
ipcMain.handle("app:launch-at-login:get", () => {
  const supported = app.isPackaged && ["win32", "darwin"].includes(process.platform);
  return {
    supported,
    enabled: supported ? app.getLoginItemSettings().openAtLogin : false,
  };
});
ipcMain.handle("app:launch-at-login:set", (_event, enabled) => {
  if (typeof enabled !== "boolean") {
    return { ok: false, error: "Launch-at-sign-in setting must be on or off." };
  }
  if (!app.isPackaged || !["win32", "darwin"].includes(process.platform)) {
    return { ok: false, error: "Launch at sign-in is available in installed Windows and macOS apps." };
  }
  app.setLoginItemSettings({ openAtLogin: enabled, openAsHidden: false });
  const actual = app.getLoginItemSettings().openAtLogin;
  if (actual !== enabled) {
    return { ok: false, error: "The operating system did not apply the launch-at-sign-in setting." };
  }
  return { ok: true, enabled: actual };
});
ipcMain.handle("master:start", (_event, options) => startMaster(options));
ipcMain.handle("master:stop", () => stopMaster());
ipcMain.handle("master:send", (_event, { deviceId, payload }) => {
  if (!hasActiveMasterAuth()) {
    return { ok: false, error: "Sign in with the authorized teacher Google account to manage lab PCs." };
  }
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
