// Transit decryption for the optional "transit password" the management
// utility can wrap a QR payload in. Web Crypto only — PBKDF2-HMAC-SHA256
// derives an AES-256-GCM key — so the reader needs no extra dependency and
// makes no network call (the page CSP also blocks egress). The `subtle`
// argument is the SubtleCrypto instance (`crypto.subtle` in the browser,
// `webcrypto.subtle` in the node test), passed in so this stays testable.
//
// Container layout (matches the Rust `encrypt_transit`, all big-endian):
//   magic "INKQR1" (6) | salt (16) | iterations u32 (4) | nonce (12) |
//   AES-256-GCM(ciphertext || tag)          AAD = the 6-byte magic
// The plaintext is gzip(file), so callers decrypt then gunzip.

export const TRANSIT_MAGIC = new Uint8Array([0x49, 0x4e, 0x4b, 0x51, 0x52, 0x31]); // "INKQR1"
// Ceiling on the container's PBKDF2 iteration count. The encoder
// writes 600 000 (qr.rs PBKDF2_ITERATIONS); the field is parsed
// BEFORE anything is authenticated (the AAD covers only the magic),
// so an unclamped value in a tampered container could burn minutes of
// CPU in deriveKey before the GCM tag check ever runs. Kept well
// above the encoder's figure so a future work-factor bump does not
// strand old copies of this reader; if the encoder ever exceeds this,
// raise both together. Mirrors the Rust-side Argon2 clamps in
// decrypt_modern.rs.
const MAX_PBKDF2_ITERATIONS = 10000000;
const SALT_LEN = 16;
const NONCE_LEN = 12;
const HEADER_LEN = 6 + SALT_LEN + 4 + NONCE_LEN; // 38

// True if `bytes` looks like a transit container (right magic, long enough to
// hold the header + a GCM tag).
export function isTransitContainer(bytes) {
  if (!bytes || bytes.length < HEADER_LEN + 16) return false;
  for (let i = 0; i < TRANSIT_MAGIC.length; i++) {
    if (bytes[i] !== TRANSIT_MAGIC[i]) return false;
  }
  return true;
}

// Decrypt a transit container, returning the plaintext (still gzipped) bytes.
// Throws if the magic is wrong or the password/tag don't verify (AES-GCM
// authenticates, so a wrong password reliably rejects rather than returning
// garbage).
export async function decryptTransit(subtle, container, password) {
  if (!isTransitContainer(container)) {
    throw new Error("not an Inkan transit-encrypted container");
  }
  const salt = container.slice(6, 6 + SALT_LEN);
  const iterations =
    ((container[22] << 24) >>> 0) +
    (container[23] << 16) +
    (container[24] << 8) +
    container[25];
  if (iterations === 0 || iterations > MAX_PBKDF2_ITERATIONS) {
    throw new Error("unsupported transit container (bad iteration count)");
  }
  const iv = container.slice(26, 26 + NONCE_LEN);
  const data = container.slice(HEADER_LEN);
  const aad = container.slice(0, 6);

  const baseKey = await subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const key = await subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    key,
    data,
  );
  return new Uint8Array(pt);
}
