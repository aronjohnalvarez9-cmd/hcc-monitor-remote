# HCC Remote

HCC Remote is a cross-platform computer-lab dashboard for a master PC and named lab PCs. It shows live connection status and round-trip latency, and can request a screen share when a lab PC is online.

## Master and lab PC setup

The teacher signs in to the Master role with the authorized Google account. The first sign-in binds that account to one HCC Remote installation; other PCs cannot use it as the Master. Lab PCs do not need a Google account. Each lab PC has a saved device identity and assigned name; once configured, it reconnects automatically when HCC Remote opens. A lab PC must be on the master's private LAN, and the master service must be running.

### Configure Master Google sign-in

Master sign-in requires the Cloudflare Worker and D1 service in `auth-worker/`, plus a Google OAuth client. The app asks for the deployed Worker URL once; use the HTTPS URL returned by Wrangler. Do not enter or share a Gmail password. The sign-in code uses PKCE, Google identity tokens are verified by the Worker, and the app stores its 30-day session encrypted with the operating system's secure storage.

1. In Google Cloud Console, configure the OAuth consent screen and create an OAuth client of type **Desktop app**. Add the teacher as a test user if the consent screen is in testing. Keep the client ID and client secret available for the next step. For wider distribution, publish/verify the consent screen as appropriate; do not bypass an unverified-app warning.
2. Install/use Wrangler and sign in to Cloudflare:

   ```powershell
   cd auth-worker
   npx wrangler@latest login
   npx wrangler@latest d1 create hcc-remote-auth
   ```

3. Copy the D1 database ID printed by Wrangler into `auth-worker/wrangler.toml` in place of `REPLACE_WITH_D1_DATABASE_ID`.
4. From `auth-worker/`, add the Google OAuth client ID and client secret, and the authorized teacher Gmail address as Worker secrets. Wrangler prompts for each value:

   ```powershell
   npx wrangler@latest secret put GOOGLE_CLIENT_ID
   npx wrangler@latest secret put GOOGLE_CLIENT_SECRET
   npx wrangler@latest secret put MASTER_ALLOWED_EMAIL
   ```

   Only the exact verified Google email entered as `MASTER_ALLOWED_EMAIL` can sign in. These values are not stored in this repository.
5. Create the tables and deploy the Worker:

   ```powershell
   npx wrangler@latest d1 migrations apply hcc-remote-auth --remote
   npx wrangler@latest deploy
   ```

6. On the Master PC, enter the HTTPS `*.workers.dev` address printed by Wrangler on the sign-in screen, then choose **Continue with Google**. The first successful login claims the one-PC binding.

The Master PC needs internet access to sign in and validate its saved session at app startup. Lab-PC connections continue to use the private LAN. To move the Master account after a computer is replaced, remove its row from `master_devices` in the Cloudflare D1 console; its sessions are removed with it. The next sign-in will bind it to the new PC. Do not delete the binding while the original Master PC is still in use.

## Safety and network behavior

- Each lab PC must be configured with a name, the master address, and the 12-character pairing code. The code is used in a nonce-based HMAC challenge and is never sent as a network message. Pairing failures are rate-limited per source address.
- The lab PC can reconnect automatically for status and latency after it has been configured. The master keeps a local inventory so disconnected PCs remain listed.
- On the installed Windows or macOS app, **Launch at sign-in** is an explicit opt-in that opens HCC Remote visibly when a user signs in. With automatic reconnection enabled, the configured lab PC reconnects to the Master after launch.
- Screen sharing never starts silently: the person at the lab PC must approve each request and choose a screen. They can stop sharing locally at any time.
- This release is view-only. It does not send keyboard or mouse input. Screen sharing uses WebRTC's encrypted media transport and local-network ICE candidates.
- Keep the master and lab PCs on a trusted local network; device names and status metadata use a plain WebSocket connection. Do not expose port `47821` to the public internet.

## Run from source

Install Node.js 22 or later, then:

```powershell
npm ci
npm run dev
```

On the Master PC, sign in with the authorized Google account, select **Start master**, and share the pairing code with the lab PCs. On each lab PC, choose **Set up this PC**, enter its name, the master LAN address (for example `192.168.1.10:47821`), and the pairing code, then connect. Leave automatic reconnection enabled to reconnect on later launches. In the installed app, enable **Launch at sign-in** if the lab PC should open HCC Remote when its user signs in.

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
