const test = require("node:test");
const assert = require("node:assert/strict");
const { generateKeyPairSync, sign, webcrypto } = require("node:crypto");

globalThis.crypto = webcrypto;

test("validates loopback redirects and device identity shape", async () => {
  const { isAllowedMasterEmail, isValidDeviceId, isValidLoopbackRedirect } =
    await import("../auth-worker/src/security.mjs");

  assert.equal(isValidDeviceId("a".repeat(64)), true);
  assert.equal(isValidDeviceId("not-a-device-id"), false);
  assert.equal(isAllowedMasterEmail("Teacher@Example.com", "teacher@example.com"), true);
  assert.equal(isAllowedMasterEmail("other@example.com", "teacher@example.com"), false);
  assert.equal(isValidLoopbackRedirect("http://127.0.0.1:49152/oauth2callback"), true);
  assert.equal(isValidLoopbackRedirect("https://example.com/oauth2callback"), false);
  assert.equal(isValidLoopbackRedirect("http://127.0.0.1:80/other"), false);
});

test("verifies Google token signature, audience, issuer, nonce, and expiry", async () => {
  const { verifyGoogleIdToken } = await import("../auth-worker/src/security.mjs");
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "test-key", alg: "RS256" };
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: "https://accounts.google.com",
    aud: "hcc-client.apps.googleusercontent.com",
    sub: "google-account-subject",
    email: "teacher@example.com",
    email_verified: true,
    nonce: "test-nonce",
    iat: now,
    exp: now + 300,
  };
  const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: "test-key" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const data = `${header}.${payload}`;
  const signature = sign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url");
  const token = `${data}.${signature}`;
  const fetcher = async () => ({ ok: true, json: async () => ({ keys: [jwk] }) });

  assert.deepEqual(
    await verifyGoogleIdToken(
      token,
      { clientId: claims.aud, nonce: claims.nonce, now },
      fetcher,
    ),
    { sub: claims.sub, email: claims.email },
  );
  await assert.rejects(
    verifyGoogleIdToken(token, { clientId: claims.aud, nonce: "wrong", now }, fetcher),
    /validation failed/,
  );
  await assert.rejects(
    verifyGoogleIdToken(`${data}.${"A".repeat(signature.length)}`, { clientId: claims.aud, nonce: claims.nonce, now }, fetcher),
    /signature/,
  );
});

test("a Master Gmail remains bound to its first PC", async () => {
  const { bindDevice } = await import("../auth-worker/src/index.mjs");
  const rows = new Map();
  const db = {
    prepare(sql) {
      return {
        values: [],
        bind(...values) {
          this.values = values;
          return this;
        },
        async run() {
          if (sql.includes("INSERT INTO master_devices")) {
            const [email, googleSub, deviceId, boundAt, lastSeenAt] = this.values;
            if (!rows.has(email)) rows.set(email, { email, google_sub: googleSub, device_id: deviceId, bound_at: boundAt, last_seen_at: lastSeenAt });
          } else if (sql.includes("UPDATE master_devices")) {
            const [lastSeenAt, email] = this.values;
            const row = rows.get(email);
            if (row) row.last_seen_at = lastSeenAt;
          }
          return {};
        },
        async first() {
          return rows.get(this.values[0]) || null;
        },
      };
    },
  };

  assert.equal(await bindDevice(db, "teacher@example.com", "google-sub", "a".repeat(64), 100), true);
  assert.equal(await bindDevice(db, "teacher@example.com", "google-sub", "a".repeat(64), 200), true);
  assert.equal(await bindDevice(db, "teacher@example.com", "google-sub", "b".repeat(64), 300), false);
  assert.equal(await bindDevice(db, "teacher@example.com", "different-sub", "a".repeat(64), 400), false);
});
