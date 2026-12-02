const test = require("node:test");
const assert = require("node:assert/strict");
const { webcrypto } = require("node:crypto");
const {
  createProof,
  isValidIdentity,
  isValidPairingCode,
  verifyProof,
} = require("../electron/auth.cjs");

const pairingCode = "HCC7K4MNP2XY";
const nonce = "unique-challenge-value";
const id = "pc-0a1b2c3d";
const name = "Lab PC 01";

test("validates the pairing code and device identity shape", () => {
  assert.equal(isValidPairingCode(pairingCode), true);
  assert.equal(isValidPairingCode("123456"), false);
  assert.equal(isValidIdentity(id, name), true);
  assert.equal(isValidIdentity(id, "PC Étage 2"), true);
  assert.equal(isValidIdentity("../bad", name), false);
  assert.equal(isValidIdentity(id, "invalid\nname"), false);
});

test("accepts a matching challenge proof and rejects altered inputs", () => {
  const proof = createProof(pairingCode, nonce, id, name);

  assert.equal(verifyProof(pairingCode, nonce, id, name, proof), true);
  assert.equal(verifyProof(pairingCode, nonce, id, "Lab PC 02", proof), false);
  assert.equal(verifyProof("AAAAAAAABBBB", nonce, id, name, proof), false);
  assert.equal(verifyProof(pairingCode, nonce, id, name, "bad-proof"), false);
});

test("the browser Web Crypto handshake matches the master HMAC proof", async () => {
  const key = await webcrypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pairingCode),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await webcrypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`${nonce}:${id}:${name}`),
  );
  const browserProof = Array.from(new Uint8Array(signature), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");

  assert.equal(browserProof, createProof(pairingCode, nonce, id, name));
});
