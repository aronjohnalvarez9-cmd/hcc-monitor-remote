const { createHmac, timingSafeEqual } = require("node:crypto");

function isValidIdentity(id, name) {
  return (
    typeof id === "string" &&
    /^[a-zA-Z0-9_-]{1,48}$/.test(id) &&
    typeof name === "string" &&
    /^[\p{L}\p{N} _.-]{1,32}$/u.test(name)
  );
}

function isValidPairingCode(code) {
  return typeof code === "string" && /^[A-HJ-NP-Z2-9]{12}$/.test(code);
}

function createProof(pairingCode, nonce, id, name) {
  return createHmac("sha256", pairingCode)
    .update(`${nonce}:${id}:${name}`)
    .digest("hex");
}

function verifyProof(pairingCode, nonce, id, name, proof) {
  if (
    !isValidPairingCode(pairingCode) ||
    typeof nonce !== "string" ||
    !isValidIdentity(id, name) ||
    typeof proof !== "string" ||
    !/^[a-f0-9]{64}$/.test(proof)
  ) {
    return false;
  }
  const expected = Buffer.from(createProof(pairingCode, nonce, id, name), "hex");
  const received = Buffer.from(proof, "hex");
  return expected.length === received.length && timingSafeEqual(expected, received);
}

module.exports = {
  createProof,
  isValidIdentity,
  isValidPairingCode,
  verifyProof,
};
