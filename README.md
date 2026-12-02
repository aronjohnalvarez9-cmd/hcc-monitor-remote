# HCC Remote

HCC Remote is a cross-platform computer-lab dashboard for a master PC and named lab PCs. It shows live connection status and round-trip latency, and can request a screen share when a lab PC is online.

## Master and lab PC setup

The master account runs the coordinator service and owns the pairing code. Each lab PC has a saved device identity and assigned name; once configured, its account reconnects automatically when HCC Remote opens. A lab PC must be on the master's private LAN, and the master service must be running.

## Safety and network behavior

- Each lab PC must be configured with a name, the master address, and the 12-character pairing code. The code is used in a nonce-based HMAC challenge and is never sent as a network message. Pairing failures are rate-limited per source address.
- The lab PC can reconnect automatically for status and latency after it has been configured. The master keeps a local inventory so disconnected PCs remain listed.
- Screen sharing never starts silently: the person at the lab PC must approve each request and choose a screen. They can stop sharing locally at any time.
- This release is view-only. It does not send keyboard or mouse input. Screen sharing uses WebRTC's encrypted media transport and local-network ICE candidates.
- Keep the master and lab PCs on a trusted local network; device names and status metadata use a plain WebSocket connection. Do not expose port `47821` to the public internet.

## Run from source

Install Node.js 22 or later, then:

```powershell
npm ci
npm run dev
```

In the master app, select **Start master** and share the pairing code with the lab PCs. On each lab PC, open **Set up this PC**, enter its name, the master LAN address (for example `192.168.1.10:47821`), and the pairing code, then connect. Leave automatic reconnection enabled to reconnect on later launches.

The master PC may need a firewall rule allowing inbound TCP on port `47821` for the private lab network.

## Build installers

On Windows:

```powershell
npm ci
npm run dist:win
```

The installer is written to `release/`. macOS DMG builds must run on macOS:

```bash
npm ci
npm run dist:mac
```

Pushing a `v*` tag starts the GitHub Actions workflow, which builds the Windows installer and macOS DMG on native runners and attaches them to a GitHub Release.
