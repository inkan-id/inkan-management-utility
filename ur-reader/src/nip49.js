// NIP-49 (ncryptsec) decryption for the reader — dependency-free, in the
// same self-contained style as ur-bytes-decoder.js. Web Crypto has no
// scrypt / XChaCha20-Poly1305 / bech32, so those are implemented here and
// pinned by test vectors in test/nip49.test.mjs:
//   - the NIP-49 spec test vector (validates the whole stack against the
//     wider ecosystem, Amber included),
//   - an ncryptsec produced by the management utility's Rust encryptor,
//   - an XChaCha20-Poly1305 fixed-input vector produced by RustCrypto,
//   - the RFC 7914 scrypt vector (N=16384, r=8, p=1).
//
// Constant-time properties are NOT provided (JS BigInt/array code never
// is). That is acceptable here: this page is offline (CSP blocks all
// egress), and the code operates on the user's own key at the user's
// request — the threat model has no remote timing observer.
//
// Layout (91 bytes): 0x02 | log_n | salt16 | nonce24 | security_byte |
// ciphertext(32+16 tag); bech32 HRP "ncryptsec". Password is NFKC-
// normalized (String.prototype.normalize) before key derivation.

// ---- bech32 (BIP-173), decode + encode ------------------------------------

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >>> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}

// Returns { hrp, bytes } or throws. Accepts all-lower or all-upper
// (mixed case is invalid per BIP-173). No 90-char length cap — nostr
// strings (ncryptsec, nprofile…) legitimately exceed it.
function bech32Decode(str) {
  if (str !== str.toLowerCase() && str !== str.toUpperCase()) {
    throw new Error("bech32: mixed case");
  }
  const s = str.toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1 || pos + 7 > s.length) throw new Error("bech32: bad separator");
  const hrp = s.slice(0, pos);
  const data = [];
  for (const c of s.slice(pos + 1)) {
    const v = BECH32_CHARSET.indexOf(c);
    if (v < 0) throw new Error("bech32: invalid character");
    data.push(v);
  }
  if (bech32Polymod(bech32HrpExpand(hrp).concat(data)) !== 1) {
    throw new Error("bech32: checksum mismatch");
  }
  // 5-bit groups -> bytes (strict: no non-zero padding).
  const d = data.slice(0, -6);
  let acc = 0, bits = 0;
  const bytes = [];
  for (const v of d) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >>> bits) & 0xff);
    }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xff) !== 0) {
    throw new Error("bech32: invalid padding");
  }
  return { hrp, bytes: new Uint8Array(bytes) };
}

function bech32Encode(hrp, bytes) {
  const data = [];
  let acc = 0, bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      data.push((acc >>> bits) & 31);
    }
  }
  if (bits > 0) data.push((acc << (5 - bits)) & 31);
  const values = bech32HrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0]);
  const polymod = bech32Polymod(values) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >>> (5 * (5 - i))) & 31);
  return hrp + "1" + data.concat(checksum).map((v) => BECH32_CHARSET[v]).join("");
}

// ---- scrypt (RFC 7914) ----------------------------------------------------
// Outer PBKDF2-HMAC-SHA256 calls go through Web Crypto; the ROMix core
// (salsa20/8) is implemented on Uint32Arrays.

async function pbkdf2Sha256(subtle, password, salt, dkLen) {
  const key = await subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 1 },
    key,
    dkLen * 8,
  );
  return new Uint8Array(bits);
}

// salsa20/8 core over a 16-word block, xored into out.
function salsa208(inBlock, out) {
  const x = new Uint32Array(16);
  x.set(inBlock);
  const r = (a, b) => (a << b) | (a >>> (32 - b));
  for (let i = 0; i < 8; i += 2) {
    x[4] ^= r((x[0] + x[12]) | 0, 7);  x[8] ^= r((x[4] + x[0]) | 0, 9);
    x[12] ^= r((x[8] + x[4]) | 0, 13); x[0] ^= r((x[12] + x[8]) | 0, 18);
    x[9] ^= r((x[5] + x[1]) | 0, 7);   x[13] ^= r((x[9] + x[5]) | 0, 9);
    x[1] ^= r((x[13] + x[9]) | 0, 13); x[5] ^= r((x[1] + x[13]) | 0, 18);
    x[14] ^= r((x[10] + x[6]) | 0, 7); x[2] ^= r((x[14] + x[10]) | 0, 9);
    x[6] ^= r((x[2] + x[14]) | 0, 13); x[10] ^= r((x[6] + x[2]) | 0, 18);
    x[3] ^= r((x[15] + x[11]) | 0, 7); x[7] ^= r((x[3] + x[15]) | 0, 9);
    x[11] ^= r((x[7] + x[3]) | 0, 13); x[15] ^= r((x[11] + x[7]) | 0, 18);
    x[1] ^= r((x[0] + x[3]) | 0, 7);   x[2] ^= r((x[1] + x[0]) | 0, 9);
    x[3] ^= r((x[2] + x[1]) | 0, 13);  x[0] ^= r((x[3] + x[2]) | 0, 18);
    x[6] ^= r((x[5] + x[4]) | 0, 7);   x[7] ^= r((x[6] + x[5]) | 0, 9);
    x[4] ^= r((x[7] + x[6]) | 0, 13);  x[5] ^= r((x[4] + x[7]) | 0, 18);
    x[11] ^= r((x[10] + x[9]) | 0, 7); x[8] ^= r((x[11] + x[10]) | 0, 9);
    x[9] ^= r((x[8] + x[11]) | 0, 13); x[10] ^= r((x[9] + x[8]) | 0, 18);
    x[12] ^= r((x[15] + x[14]) | 0, 7); x[13] ^= r((x[12] + x[15]) | 0, 9);
    x[14] ^= r((x[13] + x[12]) | 0, 13); x[15] ^= r((x[14] + x[13]) | 0, 18);
  }
  for (let i = 0; i < 16; i++) out[i] = (x[i] + inBlock[i]) | 0;
}

// scryptBlockMix for one 128*r-byte block held as Uint32Array (32*r words).
function blockMix(B, Y, r) {
  const X = new Uint32Array(16);
  X.set(B.subarray((2 * r - 1) * 16, 2 * r * 16));
  const T = new Uint32Array(16);
  for (let i = 0; i < 2 * r; i++) {
    for (let k = 0; k < 16; k++) X[k] ^= B[i * 16 + k];
    salsa208(X, T);
    X.set(T);
    Y.set(X, i * 16);
  }
  // Y_0, Y_2, ..., Y_{2r-2}, Y_1, Y_3, ...
  for (let i = 0; i < r; i++) B.set(Y.subarray(2 * i * 16, (2 * i + 1) * 16), i * 16);
  for (let i = 0; i < r; i++) {
    B.set(Y.subarray((2 * i + 1) * 16, (2 * i + 2) * 16), (r + i) * 16);
  }
}

export async function scrypt(subtle, password, salt, logN, r, p, dkLen) {
  // The Uint32Array word views below assume a little-endian host (true
  // of every JS engine in the wild); refuse loudly rather than derive a
  // wrong key if that ever changes.
  if (new Uint8Array(new Uint32Array([1]).buffer)[0] !== 1) {
    throw new Error("scrypt: big-endian host unsupported");
  }
  if (logN < 1 || logN > 20) throw new Error("scrypt: log_n out of range 1..20");
  const N = 1 << logN;
  const B = await pbkdf2Sha256(subtle, password, salt, 128 * r * p);
  const words = new Uint32Array(B.buffer, B.byteOffset, B.length / 4);
  const blockWords = 32 * r;
  const V = new Uint32Array(N * blockWords);
  const Y = new Uint32Array(blockWords);
  for (let block = 0; block < p; block++) {
    const X = words.subarray(block * blockWords, (block + 1) * blockWords);
    for (let i = 0; i < N; i++) {
      V.set(X, i * blockWords);
      blockMix(X, Y, r);
    }
    for (let i = 0; i < N; i++) {
      // j = Integrify(X) mod N — little-endian word at start of the
      // last 64-byte sub-block.
      const j = X[(2 * r - 1) * 16] & (N - 1);
      const Vj = V.subarray(j * blockWords, (j + 1) * blockWords);
      for (let k = 0; k < blockWords; k++) X[k] ^= Vj[k];
      blockMix(X, Y, r);
    }
  }
  const out = await pbkdf2Sha256(subtle, password, B, dkLen);
  words.fill(0);
  V.fill(0);
  return out;
}

// ---- ChaCha20 / Poly1305 / XChaCha20-Poly1305 (RFC 8439 + XChaCha) --------

function chachaQuarter(x, a, b, c, d) {
  x[a] = (x[a] + x[b]) | 0; x[d] = ((x[d] ^ x[a]) << 16) | ((x[d] ^ x[a]) >>> 16);
  x[c] = (x[c] + x[d]) | 0; x[b] = ((x[b] ^ x[c]) << 12) | ((x[b] ^ x[c]) >>> 20);
  x[a] = (x[a] + x[b]) | 0; x[d] = ((x[d] ^ x[a]) << 8) | ((x[d] ^ x[a]) >>> 24);
  x[c] = (x[c] + x[d]) | 0; x[b] = ((x[b] ^ x[c]) << 7) | ((x[b] ^ x[c]) >>> 25);
}

const CHACHA_SIGMA = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);

function chachaRounds(state) {
  const x = new Uint32Array(state);
  for (let i = 0; i < 10; i++) {
    chachaQuarter(x, 0, 4, 8, 12); chachaQuarter(x, 1, 5, 9, 13);
    chachaQuarter(x, 2, 6, 10, 14); chachaQuarter(x, 3, 7, 11, 15);
    chachaQuarter(x, 0, 5, 10, 15); chachaQuarter(x, 1, 6, 11, 12);
    chachaQuarter(x, 2, 7, 8, 13); chachaQuarter(x, 3, 4, 9, 14);
  }
  return x;
}

function le32(bytes, off) {
  return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}

// HChaCha20: derive a subkey from key + 16-byte nonce prefix.
function hchacha20(key, nonce16) {
  const state = new Uint32Array(16);
  state.set(CHACHA_SIGMA);
  for (let i = 0; i < 8; i++) state[4 + i] = le32(key, i * 4);
  for (let i = 0; i < 4; i++) state[12 + i] = le32(nonce16, i * 4);
  const x = chachaRounds(state);
  const out = new Uint8Array(32);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) dv.setUint32(i * 4, x[i], true);
  for (let i = 0; i < 4; i++) dv.setUint32(16 + i * 4, x[12 + i], true);
  return out;
}

// ChaCha20 keystream-xor with a 12-byte nonce (RFC 8439), counter start.
function chacha20Xor(key, nonce12, counter, data) {
  const base = new Uint32Array(16);
  base.set(CHACHA_SIGMA);
  for (let i = 0; i < 8; i++) base[4 + i] = le32(key, i * 4);
  base[13] = le32(nonce12, 0);
  base[14] = le32(nonce12, 4);
  base[15] = le32(nonce12, 8);
  const out = new Uint8Array(data.length);
  const block = new Uint8Array(64);
  const bdv = new DataView(block.buffer);
  for (let off = 0; off < data.length; off += 64) {
    base[12] = (counter + off / 64) >>> 0;
    const x = chachaRounds(base);
    for (let i = 0; i < 16; i++) bdv.setUint32(i * 4, (x[i] + base[i]) | 0, true);
    const n = Math.min(64, data.length - off);
    for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ block[i];
  }
  block.fill(0);
  return out;
}

// Poly1305 MAC (RFC 8439) using BigInt.
function poly1305(key32, msg) {
  const MASK128 = (1n << 128n) - 1n;
  let r = 0n, sBig = 0n;
  for (let i = 15; i >= 0; i--) r = (r << 8n) | BigInt(key32[i]);
  r &= 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  for (let i = 31; i >= 16; i--) sBig = (sBig << 8n) | BigInt(key32[i]);
  const P = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const n = Math.min(16, msg.length - off);
    let block = 0n;
    for (let i = n - 1; i >= 0; i--) block = (block << 8n) | BigInt(msg[off + i]);
    block |= 1n << BigInt(8 * n);
    acc = ((acc + block) * r) % P;
  }
  acc = (acc + sBig) & MASK128;
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(acc & 0xffn);
    acc >>= 8n;
  }
  return tag;
}

function timingSafeishEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// XChaCha20-Poly1305 decrypt. Returns plaintext or throws on tag failure.
export function xchachaPolyDecrypt(key, nonce24, aad, ctAndTag) {
  if (ctAndTag.length < 16) throw new Error("ciphertext too short");
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const nonce12 = new Uint8Array(12);
  nonce12.set(nonce24.subarray(16, 24), 4);
  const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
  const tag = ctAndTag.subarray(ctAndTag.length - 16);

  // Poly1305 key = first 32 bytes of block 0.
  const polyKey = chacha20Xor(subkey, nonce12, 0, new Uint8Array(32));
  const pad = (n) => (n % 16 === 0 ? 0 : 16 - (n % 16));
  const macData = new Uint8Array(aad.length + pad(aad.length) + ct.length + pad(ct.length) + 16);
  let o = 0;
  macData.set(aad, o); o += aad.length + pad(aad.length);
  macData.set(ct, o); o += ct.length + pad(ct.length);
  const dv = new DataView(macData.buffer);
  dv.setUint32(o, aad.length, true);
  dv.setUint32(o + 8, ct.length, true);
  const expect = poly1305(polyKey, macData);
  polyKey.fill(0);
  if (!timingSafeishEqual(expect, tag)) {
    throw new Error("authentication failed (wrong password or corrupt data)");
  }
  const pt = chacha20Xor(subkey, nonce12, 1, ct);
  subkey.fill(0);
  return pt;
}

// Also exported for tests (encrypt is decrypt run forward: same keystream,
// tag over the produced ciphertext).
export function xchachaPolyEncrypt(key, nonce24, aad, plaintext) {
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const nonce12 = new Uint8Array(12);
  nonce12.set(nonce24.subarray(16, 24), 4);
  const ct = chacha20Xor(subkey, nonce12, 1, plaintext);
  const polyKey = chacha20Xor(subkey, nonce12, 0, new Uint8Array(32));
  const pad = (n) => (n % 16 === 0 ? 0 : 16 - (n % 16));
  const macData = new Uint8Array(aad.length + pad(aad.length) + ct.length + pad(ct.length) + 16);
  let o = 0;
  macData.set(aad, o); o += aad.length + pad(aad.length);
  macData.set(ct, o); o += ct.length + pad(ct.length);
  const dv = new DataView(macData.buffer);
  dv.setUint32(o, aad.length, true);
  dv.setUint32(o + 8, ct.length, true);
  const tag = poly1305(polyKey, macData);
  polyKey.fill(0);
  subkey.fill(0);
  const out = new Uint8Array(ct.length + 16);
  out.set(ct);
  out.set(tag, ct.length);
  return out;
}

// ---- NIP-49 ---------------------------------------------------------------

export function isNcryptsec(text) {
  return /^ncryptsec1[a-z0-9]+$/i.test(String(text).trim());
}

// Decrypt an ncryptsec1... string. Returns { privkey: Uint8Array(32),
// logN, securityByte }. Caller should fill(0) the privkey when done.
export async function nip49Decrypt(subtle, ncryptsec, password) {
  const { hrp, bytes } = bech32Decode(String(ncryptsec).trim());
  if (hrp !== "ncryptsec") throw new Error("not an ncryptsec string");
  if (bytes.length !== 91) {
    throw new Error("unexpected ncryptsec payload length " + bytes.length);
  }
  if (bytes[0] !== 0x02) throw new Error("unsupported ncryptsec version");
  const logN = bytes[1];
  // Same 1 GiB scrypt-memory ceiling as the Rust side: a hostile string
  // must not tie up the browser before the tag check can fail.
  if (logN < 1 || logN > 20) throw new Error("ncryptsec log_n out of accepted range");
  const salt = bytes.subarray(2, 18);
  const nonce = bytes.subarray(18, 42);
  const securityByte = bytes[42];
  const ctAndTag = bytes.subarray(43);
  // NFKC normalization per spec, so the same passphrase typed on any
  // device derives the same key.
  const pw = new TextEncoder().encode(String(password).normalize("NFKC"));
  const key = await scrypt(subtle, pw, salt, logN, 8, 1, 32);
  pw.fill(0);
  let pt;
  try {
    pt = xchachaPolyDecrypt(key, nonce, new Uint8Array([securityByte]), ctAndTag);
  } finally {
    key.fill(0);
  }
  if (pt.length !== 32) {
    pt.fill(0);
    throw new Error("decrypted key has unexpected length");
  }
  return { privkey: pt, logN, securityByte };
}

export { bech32Decode, bech32Encode };
