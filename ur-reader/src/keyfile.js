// Key-file regeneration for the reader: given a decrypted 32-byte
// secp256k1 private key, rebuild the SAME plaintext hot-signer file the
// management utility writes (payload.rs field order, serde-pretty
// formatting, hot-signer header) — every field except the human-chosen
// nickname derives from the key. Dependency-free (BigInt secp256k1 +
// keccak-256 + the bech32 encoder from nip49.js); pinned against
// Rust-derived vectors in test/nip49.test.mjs.
//
// Performance/side-channel note: one double-and-add scalar
// multiplication per import, non-constant-time — fine for an offline
// page acting on the user's own key (see the note in nip49.js).

// NOTE: in the built single-file page all scripts share the global
// scope (build.sh strips module syntax, including this import line);
// the node tests load this as a real ES module instead.
import { bech32Encode } from "./nip49.js";

// ---- secp256k1 ------------------------------------------------------------

const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

// Modular inverse via extended Euclid.
function invmod(a, m) {
  let [old_r, r] = [mod(a, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error("no modular inverse");
  return mod(old_s, m);
}

// Affine point ops; null = point at infinity.
function pointAdd(a, b) {
  if (a === null) return b;
  if (b === null) return a;
  if (a.x === b.x && mod(a.y + b.y, P) === 0n) return null;
  let lam;
  if (a.x === b.x && a.y === b.y) {
    lam = mod(3n * a.x * a.x * invmod(2n * a.y, P), P);
  } else {
    lam = mod((b.y - a.y) * invmod(mod(b.x - a.x, P), P), P);
  }
  const x = mod(lam * lam - a.x - b.x, P);
  const y = mod(lam * (a.x - x) - a.y, P);
  return { x, y };
}

function pointMul(k, point) {
  let result = null;
  let addend = point;
  while (k > 0n) {
    if (k & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

function bytesToBigInt(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

function bigIntTo32(v) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

// Derive { uncompressed65, compressed33, xOnly32 } from a 32-byte privkey.
export function derivePubkey(privkey32) {
  const d = bytesToBigInt(privkey32);
  if (d === 0n || d >= N) throw new Error("private key out of range");
  const pub = pointMul(d, { x: GX, y: GY });
  if (pub === null) throw new Error("internal: derived point at infinity");
  const xb = bigIntTo32(pub.x);
  const yb = bigIntTo32(pub.y);
  const uncompressed = new Uint8Array(65);
  uncompressed[0] = 0x04;
  uncompressed.set(xb, 1);
  uncompressed.set(yb, 33);
  const compressed = new Uint8Array(33);
  compressed[0] = pub.y & 1n ? 0x03 : 0x02;
  compressed.set(xb, 1);
  return { uncompressed, compressed, xOnly: xb };
}

// ---- keccak-256 (the pre-NIST Ethereum variant: pad 0x01) -----------------

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
];
const MASK64 = (1n << 64n) - 1n;

function keccakF(state) {
  for (let round = 0; round < 24; round++) {
    const c = [];
    for (let x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ (((c[(x + 1) % 5] << 1n) | (c[(x + 1) % 5] >> 63n)) & MASK64);
      for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d;
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const rot = BigInt(KECCAK_ROT[x][y]);
        const v = state[x + 5 * y];
        b[y + 5 * (((2 * x + 3 * y) % 5))] =
          rot === 0n ? v : (((v << rot) | (v >> (64n - rot))) & MASK64);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & MASK64 & b[(x + 2) % 5 + 5 * y]);
      }
    }
    state[0] ^= KECCAK_RC[round];
  }
}

export function keccak256(bytes) {
  const rate = 136; // 1088-bit rate for 256-bit output
  const state = new Array(25).fill(0n);
  // Absorb full blocks, then the padded final block (0x01 … 0x80).
  const padded = new Uint8Array(Math.floor(bytes.length / rate) * rate + rate);
  padded.set(bytes);
  padded[bytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let j = 7; j >= 0; j--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + j]);
      state[i] ^= lane;
    }
    keccakF(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let j = 0; j < 8; j++) {
      out[i * 8 + j] = Number(lane & 0xffn);
      lane >>= 8n;
    }
  }
  return out;
}

// ---- key-file regeneration ------------------------------------------------

function hex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// All public/secret forms for a 32-byte private key. Mirrors the fields
// of the management utility's key files (payload.rs).
export function deriveKeyForms(privkey32) {
  const { uncompressed, compressed, xOnly } = derivePubkey(privkey32);
  const addrHash = keccak256(uncompressed.subarray(1));
  return {
    privkeyHex: "0x" + hex(privkey32),
    nsec: bech32Encode("nsec", privkey32),
    npub: bech32Encode("npub", xOnly),
    pubUncompressed: "0x" + hex(uncompressed),
    pubCompressed: "0x" + hex(compressed),
    ethAddress: "0x" + hex(addrHash.subarray(12)),
  };
}

// The exact plaintext hot-signer file the management utility writes:
// header lines + the 7-field JSON in payload.rs order with serde's
// 2-space pretty formatting. `nickname` is the one field that cannot be
// derived from the key (it was human-chosen at creation time).
export function regenerateKeyFile(privkey32, nickname) {
  const f = deriveKeyForms(privkey32);
  // Match serde_json's string escaping for the characters it escapes:
  // backslash, quote, and control chars (short escapes for the common
  // ones). Typical nicknames contain none of these.
  const jsonEscape = (s) =>
    String(s).replace(/[\\"\u0000-\u001f]/g, (c) => {
      if (c === "\\") return "\\\\";
      if (c === '"') return '\\"';
      const short = { "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t" }[c];
      if (short) return short;
      return "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0");
    });
  const json =
    "{\n" +
    `  "key_pair_nickname": "${jsonEscape(nickname)}",\n` +
    `  "public_key_npub": "${f.npub}",\n` +
    `  "public_key_hex_compressed": "${f.pubCompressed}",\n` +
    `  "public_key_hex_uncompressed": "${f.pubUncompressed}",\n` +
    `  "private_key_nsec": "${f.nsec}",\n` +
    `  "private_key_hex": "${f.privkeyHex}",\n` +
    `  "eth_address": "${f.ethAddress}"\n` +
    "}";
  const text =
    "UNENCRYPTED HOT SIGNER KEY FILE\n" +
    "Keep this file protected. Do not share.\n\n" +
    json + "\n";
  return { text, forms: f, json };
}
