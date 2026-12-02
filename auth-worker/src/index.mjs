import {
  hashSessionToken,
  isAllowedMasterEmail,
  isValidDeviceId,
  isValidLoopbackRedirect,
  verifyGoogleIdToken,
} from "./security.mjs";

const SESSION_LIFETIME_SECONDS = 30 * 24 * 60 * 60;
const MAX_BODY_BYTES = 16 * 1024;

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

async function readJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_BODY_BYTES) return null;
  try {
    const body = await request.json();
    return JSON.stringify(body).length <= MAX_BODY_BYTES ? body : null;
  } catch {
    return null;
  }
}

function isConfigured(env) {
  return Boolean(
    env.DB &&
    env.GOOGLE_CLIENT_ID &&
    env.GOOGLE_CLIENT_SECRET &&
    env.MASTER_ALLOWED_EMAIL,
  );
}

function decodeBearerToken(request) {
  const match = /^Bearer ([A-Za-z0-9_-]{40,100})$/.exec(
    request.headers.get("authorization") || "",
  );
  return match?.[1] || "";
}

async function exchangeGoogleCode(body, env) {
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    signal: AbortSignal.timeout(10_000),
    body: new URLSearchParams({
      code: body.code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: body.redirectUri,
      grant_type: "authorization_code",
      code_verifier: body.codeVerifier,
    }),
  });
  if (!response.ok) throw new Error("Google rejected the authorization code.");
  const tokens = await response.json();
  if (typeof tokens.id_token !== "string") {
    throw new Error("Google did not return an identity token.");
  }
  return tokens.id_token;
}

async function bindDevice(db, email, googleSub, deviceId, now) {
  await db
    .prepare(
      `INSERT INTO master_devices (email, google_sub, device_id, bound_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(email) DO NOTHING`,
    )
    .bind(email, googleSub, deviceId, now, now)
    .run();

  const binding = await db
    .prepare("SELECT google_sub, device_id FROM master_devices WHERE email = ?")
    .bind(email)
    .first();
  if (!binding) throw new Error("Could not save the Master PC binding.");
  if (binding.google_sub !== googleSub || binding.device_id !== deviceId) return false;

  await db
    .prepare("UPDATE master_devices SET last_seen_at = ? WHERE email = ?")
    .bind(now, email)
    .run();
  return true;
}

async function completeLogin(request, env) {
  const body = await readJson(request);
  if (
    !body ||
    typeof body.code !== "string" ||
    body.code.length > 4096 ||
    typeof body.codeVerifier !== "string" ||
    !/^[A-Za-z0-9._~-]{43,128}$/.test(body.codeVerifier) ||
    typeof body.nonce !== "string" ||
    !/^[A-Za-z0-9_-]{32,100}$/.test(body.nonce) ||
    !isValidLoopbackRedirect(body.redirectUri) ||
    !isValidDeviceId(body.deviceId)
  ) {
    return jsonResponse({ error: "Invalid sign-in request." }, 400);
  }

  try {
    const idToken = await exchangeGoogleCode(body, env);
    const identity = await verifyGoogleIdToken(
      idToken,
      { clientId: env.GOOGLE_CLIENT_ID, nonce: body.nonce },
    );
    if (!isAllowedMasterEmail(identity.email, env.MASTER_ALLOWED_EMAIL)) {
      return jsonResponse({ error: "This Google account is not authorized as the Master account." }, 403);
    }

    const now = Math.floor(Date.now() / 1000);
    const bound = await bindDevice(env.DB, identity.email, identity.sub, body.deviceId, now);
    if (!bound) {
      return jsonResponse({
        error: "This Master account is already bound to another PC. Ask the administrator to transfer the binding.",
        code: "device_already_bound",
      }, 409);
    }

    await env.DB.prepare("DELETE FROM master_sessions WHERE expires_at <= ?").bind(now).run();
    const sessionToken = Array.from(
      crypto.getRandomValues(new Uint8Array(32)),
      (byte) => byte.toString(16).padStart(2, "0"),
    ).join("");
    const expiresAt = now + SESSION_LIFETIME_SECONDS;
    await env.DB.prepare(
      "INSERT INTO master_sessions (token_hash, email, device_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
    )
      .bind(await hashSessionToken(sessionToken), identity.email, body.deviceId, now, expiresAt)
      .run();

    return jsonResponse({ sessionToken, email: identity.email, expiresAt });
  } catch (error) {
    console.error("Master sign-in failed:", error);
    return jsonResponse({ error: "Could not complete Google sign-in. Please try again." }, 502);
  }
}

async function validateSession(request, env) {
  const token = decodeBearerToken(request);
  if (!token) return jsonResponse({ error: "Sign-in required." }, 401);

  const now = Math.floor(Date.now() / 1000);
  const session = await env.DB.prepare(
    `SELECT s.email, s.device_id, s.expires_at
     FROM master_sessions s
     JOIN master_devices d ON d.email = s.email AND d.device_id = s.device_id
     WHERE s.token_hash = ? AND s.expires_at > ?`,
  )
    .bind(await hashSessionToken(token), now)
    .first();
  if (!session) return jsonResponse({ error: "The Master session has expired. Sign in again." }, 401);

  await env.DB.prepare("UPDATE master_devices SET last_seen_at = ? WHERE email = ?")
    .bind(now, session.email)
    .run();
  return jsonResponse({ authenticated: true, email: session.email, expiresAt: session.expires_at });
}

async function logout(request, env) {
  const token = decodeBearerToken(request);
  if (token) {
    await env.DB.prepare("DELETE FROM master_sessions WHERE token_hash = ?")
      .bind(await hashSessionToken(token))
      .run();
  }
  return jsonResponse({ ok: true });
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (!isConfigured(env)) {
        return jsonResponse({ error: "Master authentication is not configured." }, 503);
      }

      if (request.method === "GET" && url.pathname === "/v1/config") {
        return jsonResponse({ clientId: env.GOOGLE_CLIENT_ID });
      }
      if (request.method === "POST" && url.pathname === "/v1/auth/complete") {
        return await completeLogin(request, env);
      }
      if (request.method === "GET" && url.pathname === "/v1/session") {
        return await validateSession(request, env);
      }
      if (request.method === "POST" && url.pathname === "/v1/logout") {
        return await logout(request, env);
      }
      return jsonResponse({ error: "Not found." }, 404);
    } catch (error) {
      console.error("Master authentication request failed:", error);
      return jsonResponse({ error: "The Master authentication service is temporarily unavailable." }, 503);
    }
  },
};

export { bindDevice, completeLogin, validateSession };
