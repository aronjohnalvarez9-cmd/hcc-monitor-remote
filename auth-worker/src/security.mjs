const encoder = new TextEncoder();

export function isValidDeviceId(value) {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

export function isAllowedMasterEmail(candidate, allowed) {
  return (
    typeof candidate === "string" &&
    typeof allowed === "string" &&
    candidate.trim().toLowerCase() === allowed.trim().toLowerCase()
  );
}

export function isValidLoopbackRedirect(value) {
  if (typeof value !== "string") return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === "http:" &&
      url.hostname === "127.0.0.1" &&
      Number(url.port) > 0 &&
      Number(url.port) <= 65535 &&
      url.pathname === "/oauth2callback" &&
      !url.search &&
      !url.hash
    );
  } catch {
    return false;
  }
}

export function validateGoogleClaims(claims, { clientId, nonce, now = Date.now() / 1000 }) {
  const audienceMatches =
    claims?.aud === clientId ||
    (Array.isArray(claims?.aud) && claims.aud.includes(clientId));
  const authorizedPartyMatches =
    claims?.azp === undefined || claims.azp === clientId;
  const issuedAt = Number(claims?.iat);
  const expiresAt = Number(claims?.exp);
  const verified = claims?.email_verified === true || claims?.email_verified === "true";

  if (
    !audienceMatches ||
    !authorizedPartyMatches ||
    !["accounts.google.com", "https://accounts.google.com"].includes(claims?.iss) ||
    typeof claims?.sub !== "string" ||
    !claims.sub ||
    typeof claims?.email !== "string" ||
    !verified ||
    claims.nonce !== nonce ||
    !Number.isFinite(issuedAt) ||
    issuedAt > now + 300 ||
    !Number.isFinite(expiresAt) ||
    expiresAt <= now
  ) {
    throw new Error("Google sign-in token validation failed.");
  }

  return { sub: claims.sub, email: claims.email.toLowerCase() };
}

function decodeBase64Url(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export async function verifyGoogleIdToken(idToken, options, fetcher = fetch) {
  if (typeof idToken !== "string") throw new Error("Google did not return an ID token.");
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("Google returned an invalid ID token.");

  let header;
  let claims;
  try {
    header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1])));
  } catch {
    throw new Error("Google returned an invalid ID token.");
  }
  if (header.alg !== "RS256" || typeof header.kid !== "string") {
    throw new Error("Google returned an unsupported ID token.");
  }

  const keyResponse = await fetcher(
    "https://www.googleapis.com/oauth2/v3/certs",
    { signal: AbortSignal.timeout(10_000) },
  );
  if (!keyResponse.ok) throw new Error("Could not verify Google sign-in.");
  const keySet = await keyResponse.json();
  const jwk = keySet.keys?.find((key) => key.kid === header.kid && key.kty === "RSA");
  if (!jwk) throw new Error("Could not verify Google sign-in.");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const validSignature = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    decodeBase64Url(parts[2]),
    encoder.encode(`${parts[0]}.${parts[1]}`),
  );
  if (!validSignature) throw new Error("Google returned an invalid ID token signature.");

  return validateGoogleClaims(claims, options);
}

export async function hashSessionToken(token) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(token));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}
