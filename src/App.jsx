import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Bell,
  Check,
  ChevronDown,
  CircleHelp,
  Clock3,
  Computer,
  Copy,
  Eye,
  Gauge,
  Laptop,
  LayoutDashboard,
  Link2,
  LogOut,
  LockKeyhole,
  Monitor,
  Network,
  Plus,
  Power,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Signal,
  Users,
  Wifi,
  X,
} from "lucide-react";

const STORAGE_KEY = "hcc-remote-device";
const PAIRING_KEY = "hcc-remote-pairing";
const AUTH_URL_KEY = "hcc-remote-auth-url";
const defaultDeviceId = () =>
  "pc-" + crypto.randomUUID().replace(/-/g, "").slice(0, 18);

function readSavedDevice() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY)) || {};
  } catch {
    return {};
  }
}

function App() {
  const saved = useMemo(readSavedDevice, []);
  const [mode, setMode] = useState(saved.role === "slave" ? "slave" : "master");
  const [masterOnline, setMasterOnline] = useState(false);
  const [pairingCode, setPairingCode] = useState(
    localStorage.getItem(PAIRING_KEY) || "",
  );
  const [fleet, setFleet] = useState([]);
  const [search, setSearch] = useState("");
  const [deviceName, setDeviceName] = useState(saved.name || "Lab PC 01");
  const [masterAddress, setMasterAddress] = useState(saved.masterAddress || "");
  const [joinCode, setJoinCode] = useState(saved.pairingCode || "");
  const [autoConnect, setAutoConnect] = useState(saved.autoConnect ?? true);
  const [agentStatus, setAgentStatus] = useState("disconnected");
  const [launchAtLogin, setLaunchAtLogin] = useState(false);
  const [launchAtLoginSupported, setLaunchAtLoginSupported] = useState(false);
  const [error, setError] = useState("");
  const [authApiUrl, setAuthApiUrl] = useState(
    localStorage.getItem(AUTH_URL_KEY) || import.meta.env.VITE_AUTH_API_URL || "",
  );
  const [authApiUrlDraft, setAuthApiUrlDraft] = useState(authApiUrl);
  const [authStatus, setAuthStatus] = useState("checking");
  const [masterAccount, setMasterAccount] = useState(null);
  const [authError, setAuthError] = useState("");
  const [signingIn, setSigningIn] = useState(false);
  const [copied, setCopied] = useState(false);
  const [pendingSession, setPendingSession] = useState(null);
  const [captureSources, setCaptureSources] = useState([]);
  const [selectedSourceId, setSelectedSourceId] = useState("");
  const [activeSession, setActiveSession] = useState(null);
  const [sessionMessage, setSessionMessage] = useState("");
  const [selectedView, setSelectedView] = useState(null);
  const configRef = useRef(null);
  const socketRef = useRef(null);
  const retryRef = useRef(null);
  const pcRef = useRef(null);
  const videoRef = useRef(null);
  const agentStreamRef = useRef(null);
  const deviceIdRef = useRef(saved.id || defaultDeviceId());
  const viewerDeviceRef = useRef(null);
  const intentionalDisconnectRef = useRef(false);

  useEffect(() => {
    configRef.current = {
      deviceName,
      masterAddress,
      pairingCode: joinCode,
      autoConnect,
      mode,
    };
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        id: deviceIdRef.current,
        name: deviceName,
        masterAddress,
        pairingCode: joinCode,
        autoConnect,
        role: mode,
      }),
    );
  }, [deviceName, masterAddress, joinCode, autoConnect, mode]);

  useEffect(() => {
    window.hcc.getLaunchAtLogin()
      .then(({ supported, enabled }) => {
        setLaunchAtLoginSupported(supported);
        setLaunchAtLogin(enabled);
      })
      .catch((launchError) => setError(`Could not check launch settings: ${launchError.message}`));
  }, []);

  useEffect(() => {
    const unsubscribeFleet = window.hcc.onFleetUpdate((devices) =>
      setFleet(devices),
    );
    const unsubscribeMaster = window.hcc.onMasterMessage(async (message) => {
      if (message.type === "session-signal") {
        await handleMasterSignal(message);
      } else if (message.type === "session-ended") {
        setSessionMessage("The lab PC ended the screen session.");
        closeViewer();
      }
    });
    const unsubscribeError = window.hcc.onMasterError((message) => {
      setError(message);
      if (message.startsWith("Master sign-in expired")) {
        setMasterAccount(null);
        setAuthStatus("signed-out");
        setAuthError(message);
        setMasterOnline(false);
      }
    });
    return () => {
      unsubscribeFleet();
      unsubscribeMaster();
      unsubscribeError();
    };
  }, []);

  useEffect(() => {
    if (mode !== "master") {
      setAuthStatus("not-required");
      return undefined;
    }
    let cancelled = false;
    setAuthStatus("checking");
    setAuthError("");
    window.hcc.getMasterAuthStatus(authApiUrl).then((result) => {
      if (cancelled) return;
      if (result.authenticated) {
        setMasterAccount({ email: result.email });
        setAuthStatus("authenticated");
        return;
      }
      setMasterAccount(null);
      setAuthStatus("signed-out");
      setAuthError(result.error || "");
    }).catch((authStatusError) => {
      if (cancelled) return;
      setMasterAccount(null);
      setAuthStatus("signed-out");
      setAuthError(authStatusError.message);
    });
    return () => {
      cancelled = true;
    };
  }, [mode, authApiUrl]);

  useEffect(() => {
    if (mode === "slave" && autoConnect && masterAddress && joinCode) {
      connectAgent();
    }
    return () => {
      clearTimeout(retryRef.current);
      socketRef.current?.close();
    };
  }, [mode]);

  useEffect(() => {
    if (!activeSession || !videoRef.current) return;
    videoRef.current.srcObject = activeSession;
  }, [activeSession]);

  function makePairingCode() {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const bytes = crypto.getRandomValues(new Uint8Array(12));
    const next = Array.from(bytes, (byte) => alphabet[byte % alphabet.length]).join("");
    setPairingCode(next);
    localStorage.setItem(PAIRING_KEY, next);
    return next;
  }

  async function startMaster() {
    setError("");
    const code = pairingCode || makePairingCode();
    const result = await window.hcc.startMaster({ pairingCode: code });
    if (!result.ok) {
      setError(result.error);
      if (result.error.startsWith("Sign in with the authorized teacher Google account")) {
        setMasterAccount(null);
        setAuthStatus("signed-out");
        setAuthError(result.error);
      }
      return;
    }
    setMasterOnline(true);
    setSessionMessage("");
  }

  async function stopMaster() {
    await window.hcc.stopMaster();
    setMasterOnline(false);
  }

  async function signInTeacher() {
    setSigningIn(true);
    setAuthError("");
    try {
      const result = await window.hcc.signInMaster(authApiUrlDraft.trim());
      const normalizedUrl = new URL(authApiUrlDraft.trim()).origin;
      localStorage.setItem(AUTH_URL_KEY, normalizedUrl);
      setAuthApiUrl(normalizedUrl);
      setMasterAccount({ email: result.email });
      setAuthStatus("authenticated");
    } catch (signInError) {
      setAuthError(signInError.message);
    } finally {
      setSigningIn(false);
    }
  }

  async function signOutTeacher() {
    try {
      const result = await window.hcc.signOutMaster();
      setMasterAccount(null);
      setAuthStatus("signed-out");
      setMasterOnline(false);
      if (!result.ok) setAuthError(result.error);
    } catch (signOutError) {
      setAuthError(signOutError.message);
    }
  }

  function connectAgent() {
    const config = configRef.current;
    if (!config.masterAddress || !/^[A-HJ-NP-Z2-9]{12}$/.test(config.pairingCode)) {
      setError("Enter the master address and 12-character pairing code.");
      return;
    }
    setError("");
    intentionalDisconnectRef.current = false;
    clearTimeout(retryRef.current);
    socketRef.current?.close();
    setAgentStatus("connecting");
    const address = config.masterAddress.replace(/^wss?:\/\//, "").replace(/\/+$/, "");
    const socket = new WebSocket(`ws://${address}`);
    socketRef.current = socket;
    socket.addEventListener("message", async (event) => {
      let message;
      try {
        message = JSON.parse(event.data);
      } catch {
        setError("Received an invalid message from the master.");
        return;
      }
      if (message.type === "challenge") {
        const name = configRef.current.deviceName.trim() || "Lab PC";
        const proof = await makePairingProof(configRef.current.pairingCode, message.nonce, deviceIdRef.current, name);
        socket.send(JSON.stringify({
          type: "authenticate",
          id: deviceIdRef.current,
          name,
          proof,
        }));
      } else if (message.type === "welcome") {
        setAgentStatus("connected");
        return;
      }
      if (message.type === "ping") {
        socket.send(JSON.stringify({ type: "pong", timestamp: message.timestamp }));
      } else if (message.type === "session-request") {
        setPendingSession({ deviceId: deviceIdRef.current, deviceName: configRef.current.deviceName });
        setCaptureSources([]);
        setError("");
      } else if (message.type === "session-signal") {
        await handleAgentSignal(message.packet);
      } else if (message.type === "session-stop") {
        closeAgentSession();
      }
    });
    socket.addEventListener("close", (event) => {
      setAgentStatus("disconnected");
      if (pcRef.current || agentStreamRef.current) closeAgentSession();
      if (event.code === 1008) {
        intentionalDisconnectRef.current = true;
        setError(`Master rejected the connection: ${event.reason || "check the pairing code"}.`);
        return;
      }
      if (!intentionalDisconnectRef.current && configRef.current.autoConnect && configRef.current.mode === "slave") {
        retryRef.current = setTimeout(() => connectAgent(), 4000);
      }
    });
    socket.addEventListener("error", () => {
      setAgentStatus("disconnected");
    });
  }

  async function disconnectAgent() {
    intentionalDisconnectRef.current = true;
    clearTimeout(retryRef.current);
    socketRef.current?.close();
    socketRef.current = null;
    setAgentStatus("disconnected");
    await closeAgentSession();
  }

  async function sendMaster(deviceId, payload) {
    const response = await window.hcc.sendToDevice(deviceId, payload);
    if (!response.ok) {
      setError(response.error);
      return false;
    }
    return true;
  }

  async function handleMasterSignal({ deviceId, packet }) {
    if (!pcRef.current || viewerDeviceRef.current !== deviceId) return;
    if (packet.description) {
      await pcRef.current.setRemoteDescription(packet.description);
      if (packet.description.type === "offer") {
        const answer = await pcRef.current.createAnswer();
        await pcRef.current.setLocalDescription(answer);
        await sendMaster(deviceId, {
          type: "session-signal",
          packet: { description: pcRef.current.localDescription },
        });
      }
    } else if (packet.candidate) {
      await pcRef.current.addIceCandidate(packet.candidate);
    }
  }

  async function handleAgentSignal(packet) {
    if (!pcRef.current) return;
    if (packet.description) {
      await pcRef.current.setRemoteDescription(packet.description);
    } else if (packet.candidate) {
      await pcRef.current.addIceCandidate(packet.candidate);
    }
  }

  async function prepareScreenShare() {
    let sources;
    try {
      sources = await window.hcc.listCaptureSources();
      setCaptureSources(sources);
      setSelectedSourceId(sources[0]?.id || "");
    } catch (captureError) {
      setError(`Could not list screens: ${captureError.message}`);
      setCaptureSources([]);
      return;
    }
    if (sources.length === 0) setError("No screens are available to share.");
  }

  async function acceptScreen() {
    if (!selectedSourceId) {
      setError("Choose a screen before starting the share.");
      return;
    }
    setPendingSession(null);
    let stream;
    try {
      await window.hcc.selectCaptureSource(selectedSourceId);
      stream = await navigator.mediaDevices.getDisplayMedia({
        video: { frameRate: { ideal: 20, max: 30 } },
        audio: false,
      });
      agentStreamRef.current = stream;
      const peer = new RTCPeerConnection({ iceServers: [] });
      pcRef.current = peer;
      stream.getTracks().forEach((track) => {
        track.addEventListener("ended", closeAgentSession, { once: true });
        peer.addTrack(track, stream);
      });
      peer.onicecandidate = (event) => {
        if (event.candidate) {
          socketRef.current?.send(
            JSON.stringify({
              type: "session-signal",
              packet: { candidate: event.candidate },
            }),
          );
        }
      };
      peer.onconnectionstatechange = () => {
        if (["failed", "closed", "disconnected"].includes(peer.connectionState)) {
          closeAgentSession();
        }
      };
      const offer = await peer.createOffer();
      await peer.setLocalDescription(offer);
      socketRef.current?.send(
        JSON.stringify({
          type: "session-signal",
          packet: { description: peer.localDescription },
        }),
      );
      setActiveSession(stream);
      setSessionMessage("Screen is being shared with the master.");
    } catch (captureError) {
      stream?.getTracks().forEach((track) => track.stop());
      agentStreamRef.current = null;
      setError(`Screen sharing was not started: ${captureError.message}`);
      setActiveSession(null);
      if (socketRef.current?.readyState === WebSocket.OPEN) {
        socketRef.current.send(JSON.stringify({ type: "session-ended" }));
      }
    }
  }

  function declineScreen() {
    setPendingSession(null);
    setCaptureSources([]);
    if (socketRef.current?.readyState === WebSocket.OPEN) {
      socketRef.current.send(JSON.stringify({ type: "session-ended" }));
    }
  }

  async function openViewer(device) {
    setSelectedView(device);
    viewerDeviceRef.current = device.id;
    const peer = new RTCPeerConnection({ iceServers: [] });
    pcRef.current = peer;
    peer.ontrack = (event) => {
      setActiveSession(event.streams[0]);
      setSessionMessage(`Live screen from ${device.name}`);
    };
    peer.onicecandidate = (event) => {
      if (event.candidate) {
        sendMaster(device.id, {
          type: "session-signal",
          packet: { candidate: event.candidate },
        });
      }
    };
    peer.onconnectionstatechange = () => {
      if (["failed", "closed", "disconnected"].includes(peer.connectionState)) {
        setSessionMessage("The screen session ended.");
        closeViewer();
      }
    };
    const sent = await sendMaster(device.id, {
      type: "session-request",
      deviceId: device.id,
      deviceName: device.name,
    });
    if (!sent) {
      pcRef.current?.close();
      pcRef.current = null;
      viewerDeviceRef.current = null;
      setSelectedView(null);
      return;
    }
    setSessionMessage(`Waiting for ${device.name} to approve screen sharing…`);
  }

  async function closeViewer() {
    const deviceId = viewerDeviceRef.current;
    if (deviceId) await window.hcc.sendToDevice(deviceId, { type: "session-stop" });
    pcRef.current?.close();
    pcRef.current = null;
    viewerDeviceRef.current = null;
    setActiveSession(null);
    setSelectedView(null);
  }

  async function closeAgentSession() {
    pcRef.current?.close();
    pcRef.current = null;
    agentStreamRef.current?.getTracks().forEach((track) => track.stop());
    agentStreamRef.current = null;
    setActiveSession(null);
    setPendingSession(null);
    setSessionMessage("Screen sharing has ended.");
    if (socketRef.current?.readyState === WebSocket.OPEN) {
      socketRef.current.send(JSON.stringify({ type: "session-ended" }));
    }
  }

  async function makePairingProof(code, nonce, id, name) {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(code),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const signature = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(`${nonce}:${id}:${name}`),
    );
    return Array.from(new Uint8Array(signature), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
  }

  async function copyCode() {
    await navigator.clipboard.writeText(pairingCode);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  async function updateLaunchAtLogin(enabled) {
    setLaunchAtLogin(enabled);
    try {
      const result = await window.hcc.setLaunchAtLogin(enabled);
      if (!result.ok) throw new Error(result.error);
      setLaunchAtLogin(result.enabled);
    } catch (launchError) {
      setLaunchAtLogin(!enabled);
      setError(`Could not update launch settings: ${launchError.message}`);
    }
  }

  const onlineDevices = fleet.filter((device) => device.connected);
  const filteredFleet = fleet.filter((device) =>
    device.name.toLowerCase().includes(search.toLowerCase()),
  );
  const accountName = mode === "master"
    ? masterAccount?.email?.split("@")[0] || "Teacher"
    : deviceName || "Lab PC";
  const accountInitials = accountName.slice(0, 2).toUpperCase();

  if (mode === "master" && authStatus !== "authenticated") {
    return (
      <main className="auth-page">
        <section className="auth-card">
          <div className="brand auth-brand">
            <div className="brand-mark"><Network size={20} strokeWidth={2.2} /></div>
            <div><strong>HCC Remote</strong><span>MASTER ACCOUNT</span></div>
          </div>
          <div className="auth-icon"><ShieldCheck size={24} /></div>
          <div className="eyebrow">TEACHER SIGN-IN</div>
          <h1>{authStatus === "checking" ? "Checking Master access" : "Sign in to HCC Remote"}</h1>
          <p className="auth-description">Use the authorized teacher Google account to manage this lab. The Master account can be bound to only one PC.</p>
          <label className="auth-field">Authentication service address
            <input
              type="url"
              value={authApiUrlDraft}
              onChange={(event) => setAuthApiUrlDraft(event.target.value)}
              placeholder="https://your-worker.workers.dev"
              autoComplete="url"
            />
          </label>
          {authError && <div className="auth-error" role="alert"><Shield size={15} />{authError}</div>}
          <button className="button primary auth-submit" onClick={signInTeacher} disabled={signingIn || authStatus === "checking" || !authApiUrlDraft.trim()}>
            <ShieldCheck size={16} />{signingIn ? "Waiting for Google sign-in…" : "Continue with Google"}
          </button>
          <button className="auth-slave-link" onClick={() => setMode("slave")}>Set up this PC as a lab computer instead</button>
          <p className="auth-privacy">HCC Remote never asks for or stores your Gmail password.</p>
        </section>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Network size={20} strokeWidth={2.2} /></div>
          <div><strong>HCC Remote</strong><span>LAB MANAGEMENT</span></div>
        </div>
        <div className="workspace-picker">
          <div className="workspace-icon">H</div>
          <div className="workspace-name"><strong>HCC Computer Lab</strong><span>Workspace</span></div>
          <ChevronDown size={16} />
        </div>
        <div className="nav-caption">WORKSPACE</div>
        <nav className="nav-list">
          <button className="nav-item active"><LayoutDashboard size={18} />Overview</button>
          <button className="nav-item" onClick={() => setMode("master")}><Computer size={18} />Computers <span className="nav-count">{onlineDevices.length}</span></button>
          <button className="nav-item" onClick={() => setMode("slave")}><Users size={18} />This PC</button>
        </nav>
        <div className="sidebar-bottom">
          <div className="security-note">
            <div className="security-icon"><ShieldCheck size={18} /></div>
            <strong>Protected sessions</strong>
            <p>Every screen-share needs approval on the lab PC.</p>
          </div>
          <button className="nav-item"><Settings size={18} />Settings</button>
          <div className="profile">
            <div className="profile-avatar">{accountInitials}</div>
            <div className="profile-name"><strong>{accountName}</strong><span>{mode === "master" ? "Master account" : "Lab computer"}</span></div>
            {mode === "master" && masterAccount && <button className="profile-signout" onClick={signOutTeacher} title="Sign out" aria-label="Sign out"><LogOut size={15} /></button>}
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumbs"><span>Workspace</span><span className="crumb-slash">/</span><strong>Overview</strong></div>
          <div className="topbar-actions">
            <div className="connection-indicator">
              <span className={`status-dot ${masterOnline ? "green" : ""}`} />
              {masterOnline ? "Master online" : "Master offline"}
            </div>
            <button className="icon-button" aria-label="Help"><CircleHelp size={18} /></button>
            <button className="icon-button" aria-label="Notifications"><Bell size={18} /><i /></button>
            <div className="topbar-avatar">{accountInitials}</div>
          </div>
        </header>

        <div className="content">
          <div className="page-heading">
            <div>
              <div className="eyebrow"><span className="eyebrow-dot" /> CAMPUS NETWORK</div>
              <h1>Good morning, {accountName} <span className="wave">✦</span></h1>
              <p>Here’s what’s happening across your computer lab today.</p>
            </div>
            <div className="heading-actions">
              <button className="button secondary" onClick={() => setMode("slave")}><Laptop size={16} />Set up this PC</button>
              <button className={`button ${masterOnline ? "danger" : "primary"}`} onClick={masterOnline ? stopMaster : startMaster}>
                {masterOnline ? <Power size={16} /> : <Network size={16} />}
                {masterOnline ? "Stop master" : "Start master"}
              </button>
            </div>
          </div>

          {error && <div className="error-banner"><Shield size={16} />{error}<button onClick={() => setError("")}><X size={15} /></button></div>}

          <section className="stats-grid">
            <article className="stat-card">
              <div className="stat-top"><span>Total computers</span><span className="stat-icon blue"><Computer size={17} /></span></div>
              <div className="stat-value">{fleet.length || "—"}</div>
              <div className="stat-foot"><span className="muted">Registered in this lab</span><span className="stat-badge neutral"><Users size={12} /> Lab fleet</span></div>
            </article>
            <article className="stat-card">
              <div className="stat-top"><span>Online now</span><span className="stat-icon green"><Wifi size={17} /></span></div>
              <div className="stat-value">{onlineDevices.length}</div>
              <div className="stat-foot"><span className="muted">{fleet.length ? `${fleet.length - onlineDevices.length} offline` : "Waiting for PCs"}</span><span className="stat-badge success"><span className="tiny-dot" /> Live</span></div>
            </article>
            <article className="stat-card">
              <div className="stat-top"><span>Average latency</span><span className="stat-icon violet"><Activity size={17} /></span></div>
              <div className="stat-value">{onlineDevices.length ? `${Math.round(onlineDevices.reduce((sum, d) => sum + (d.latency || 0), 0) / onlineDevices.length)}<small> ms</small>` : "—"}</div>
              <div className="stat-foot"><span className="muted">Local network round trip</span><span className="stat-badge neutral"><Gauge size={12} /> Measured live</span></div>
            </article>
            <article className="stat-card">
              <div className="stat-top"><span>Secure sessions</span><span className="stat-icon amber"><ShieldCheck size={17} /></span></div>
              <div className="stat-value">Approval<span className="value-label"> required</span></div>
              <div className="stat-foot"><span className="muted">Screen sharing policy</span><span className="stat-badge success"><LockKeyhole size={12} /> Protected</span></div>
            </article>
          </section>

          <section className="connection-card">
            <div className="connection-copy">
              <div className="connection-icon"><Network size={20} /></div>
              <div><h2>{mode === "master" ? "Master connection" : "Connect this lab PC"}</h2><p>{mode === "master" ? "Start the master service to let named lab PCs connect securely." : "Save this PC once. HCC Remote will reconnect automatically when it opens."}</p></div>
            </div>
            {mode === "master" ? (
              <div className="master-connect">
                  <div className="code-panel"><span>PAIRING CODE</span><strong>{pairingCode || "------------"}</strong></div>
                <button className="button secondary" onClick={copyCode} disabled={!pairingCode}>{copied ? <Check size={15} /> : <Copy size={15} />}{copied ? "Copied" : "Copy code"}</button>
                <div className={`service-state ${masterOnline ? "on" : ""}`}><span className="status-dot" />{masterOnline ? "Listening · port 47821" : "Service stopped"}</div>
              </div>
            ) : (
              <div className="agent-form">
                <label>PC name<input value={deviceName} maxLength={32} onChange={(e) => setDeviceName(e.target.value)} placeholder="e.g. Lab PC 01" /></label>
                <label>Master address<input value={masterAddress} onChange={(e) => setMasterAddress(e.target.value)} placeholder="192.168.1.10:47821" /></label>
                <label>Pairing code<input value={joinCode} maxLength={12} onChange={(e) => setJoinCode(e.target.value.toUpperCase().replace(/[^A-HJ-NP-Z2-9]/g, ""))} placeholder="12-character code" /></label>
                <label className="check-label"><input type="checkbox" checked={autoConnect} onChange={(e) => setAutoConnect(e.target.checked)} />Reconnect automatically</label>
                <label className="check-label" title={launchAtLoginSupported ? "Open HCC Remote visibly when you sign in to this computer." : "Available in the installed Windows and macOS app."}><input type="checkbox" checked={launchAtLogin} disabled={!launchAtLoginSupported} onChange={(e) => updateLaunchAtLogin(e.target.checked)} />Launch at sign-in</label>
                <button className="button primary" onClick={agentStatus === "connected" ? disconnectAgent : connectAgent}>{agentStatus === "connected" ? <Power size={15} /> : <Link2 size={15} />}{agentStatus === "connected" ? "Disconnect" : "Connect this PC"}</button>
              </div>
            )}
          </section>

          <section className="computer-section">
            <div className="section-heading">
              <div><h2>Lab computers</h2><p>Live status for every registered workstation.</p></div>
              <div className="table-actions">
                <div className="search-box"><Search size={16} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search computers" /></div>
                <button className="button secondary small-button" onClick={() => setMode("slave")}><Plus size={15} />Add computer</button>
              </div>
            </div>
            <div className="computer-grid">
              {filteredFleet.length ? filteredFleet.map((device) => (
                <article className={`device-card ${device.connected ? "connected" : ""}`} key={device.id}>
                  <div className="device-card-top">
                    <span className={`device-status ${device.connected ? "online" : ""}`}><i />{device.connected ? "Online" : "Offline"}</span>
                    <span className="device-latency"><Signal size={13} />{device.connected && device.latency !== null ? `${device.latency} ms` : "—"}</span>
                  </div>
                  <div className={`device-screen ${device.connected ? "screen-online" : ""}`}>
                    <Monitor size={38} strokeWidth={1.35} />
                    <span>{device.connected ? "Ready for approved viewing" : "Workstation offline"}</span>
                  </div>
                  <div className="device-info">
                    <div className={`device-icon ${device.connected ? "online" : ""}`}><Computer size={17} /></div>
                    <div className="device-name"><strong>{device.name}</strong><span>{device.ip || "Local network"} · Windows / macOS</span></div>
                  </div>
                  <div className="device-card-bottom">
                    <span>{device.connected ? "Connected now" : `Last seen ${new Date(device.lastSeen).toLocaleTimeString()}`}</span>
                    <button className="row-action" title="Request an approved screen share" disabled={!device.connected || !masterOnline} onClick={() => openViewer(device)}><Eye size={15} />View screen</button>
                  </div>
                </article>
              )) : (
                <div className="empty-state"><div className="empty-illustration"><Computer size={24} /></div><strong>{search ? "No matching computers" : "No computers connected yet"}</strong><span>{search ? "Try a different search." : "Start the master, then connect a named lab PC using its pairing code."}</span>{!search && <button className="button secondary small-button" onClick={() => setMode("slave")}><Plus size={14} />Set up a PC</button>}</div>
              )}
            </div>
            <div className="table-footer"><span>Showing <strong>{filteredFleet.length}</strong> of <strong>{fleet.length}</strong> computers</span><span className="updated-note"><Clock3 size={13} />Updates every 3 seconds</span></div>
          </section>

          <footer className="footer-note"><ShieldCheck size={15} /><span>Connections use a one-time pairing code. Each screen share requires local approval and can be ended on the lab PC.</span><button><CircleHelp size={14} />Connection help</button></footer>
        </div>
      </main>

      {pendingSession && (
        <div className="modal-backdrop">
          <div className="consent-modal">
            <button className="modal-close" onClick={declineScreen} aria-label="Close"><X size={18} /></button>
            <div className="consent-icon"><Eye size={22} /></div>
            <div className="eyebrow">SCREEN SHARE REQUEST</div>
            <h2>Allow the master to view this screen?</h2>
            <p>The master account is requesting a live screen share from <strong>{deviceName}</strong>. You can stop sharing at any time.</p>
            <div className="consent-warning"><ShieldCheck size={16} /><span>Your screen is <strong>not shared</strong> until you approve and choose a screen.</span></div>
            {captureSources.length > 0 && (
              <label className="screen-picker">Choose a screen
                <select value={selectedSourceId} onChange={(event) => setSelectedSourceId(event.target.value)}>
                  {captureSources.map((source) => <option value={source.id} key={source.id}>{source.name}</option>)}
                </select>
              </label>
            )}
            <div className="modal-actions"><button className="button secondary" onClick={declineScreen}>Decline</button>{captureSources.length === 0 ? <button className="button primary" onClick={prepareScreenShare}><Eye size={15} />Review screen options</button> : <button className="button primary" onClick={acceptScreen}><Check size={15} />Approve & share</button>}</div>
          </div>
        </div>
      )}

      {selectedView && (
        <div className="viewer-overlay">
          <div className="viewer-header"><div className="viewer-title"><span className="viewer-live" /><strong>{selectedView.name}</strong><span>{sessionMessage || "Screen-share session"}</span></div><button className="button secondary small-button" onClick={closeViewer}><X size={15} />End session</button></div>
          <div className="viewer-content">{activeSession ? <video ref={videoRef} autoPlay playsInline /> : <div className="viewer-wait"><div className="spinner" /><strong>Waiting for approval</strong><span>The lab PC will ask its user before sharing.</span></div>}</div>
          <div className="viewer-foot"><ShieldCheck size={14} />Consent-gated screen viewing · No keyboard or mouse control</div>
        </div>
      )}

      {activeSession && mode === "slave" && (
        <div className="active-session-banner"><span className="recording-dot" /><span>Screen sharing is active</span><button onClick={closeAgentSession}>Stop sharing</button></div>
      )}
    </div>
  );
}

export default App;
