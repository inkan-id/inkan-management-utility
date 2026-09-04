// Tests for the reader's NIP-49 stack (nip49.js) and key-file
// regeneration (keyfile.js). Node built-ins only, like decode.test.mjs.
//
// Vector provenance:
//  - NIP-49 spec test vector (nostr-protocol/nips 49.md) — validates the
//    whole decrypt stack against the ecosystem (Amber included).
//  - RFC 7914 scrypt vector (N=16384, r=8, p=1).
//  - Rust-generated vectors from the management utility
//    (`cargo test --features parity-tests print_reader_interop_vectors
//      -- --ignored --nocapture`): an ncryptsec produced by the Rust
//    encryptor, an XChaCha20-Poly1305 fixed-input vector produced by
//    RustCrypto, and every derived key form for the spec-vector key.

import { webcrypto } from "node:crypto";
import {
  scrypt,
  xchachaPolyDecrypt,
  xchachaPolyEncrypt,
  bech32Decode,
  bech32Encode,
  isNcryptsec,
  nip49Decrypt,
} from "../src/nip49.js";
import { derivePubkey, keccak256, deriveKeyForms, regenerateKeyFile } from "../src/keyfile.js";

const subtle = webcrypto.subtle;
let passed = 0;
let failed = 0;

function check(name, cond) {
  if (cond) {
    passed++;
    console.log(`PASS  ${name}`);
  } else {
    failed++;
    console.error(`FAIL  ${name}`);
  }
}

const hex = (u8) => Array.from(u8).map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (s) => new Uint8Array(s.match(/../g).map((h) => parseInt(h, 16)));

// ---- Frozen vectors -------------------------------------------------------

// NIP-49 spec test vector.
const SPEC_NCRYPTSEC =
  "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";
const SPEC_PRIV = "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683";

// Rust-generated (management utility) — see provenance note above.
const RUST_NCRYPTSEC =
  "ncryptsec1qggy5ah6mllhsqgdq5m92u22qnwftvw023z8dtzwk4etpkkvq8tzwnl6548cesd9p4lqpy6kay3xsy5e9rsahwpfkshme3qmqewku6nywjvcuyreeg6llf99p2drpujgzhrw9k2sz4rkwzup0v7ry3mp";
const RUST_NCRYPTSEC_PW = "inkan-interop";

// Every derived form of SPEC_PRIV, from the Rust key_record code.
const SPEC_FORMS = {
  pubUncompressed:
    "0x04672a31bfc59d3f04548ec9b7daeeba2f61814e8ccc40448045007f5479f693a3d1fd3806c2ec23d8cd489f35c885a7684622be5e3e4d623fbbd023182f5faf12",
  pubCompressed: "0x02672a31bfc59d3f04548ec9b7daeeba2f61814e8ccc40448045007f5479f693a3",
  ethAddress: "0xcca1bb17bc8d959646c2eba88f721cff311c093f",
  npub: "npub1vu4rr079n5lsg4ywexma4m469asczn5ve3qyfqz9qpl4g70kjw3sgny3w6",
  nsec: "nsec1x5q52sf4q9z5zdgpg4qn2q298lhmqg38u3y72l856w3uupfhs6ps7q0j4y",
};

// The exact 7-field key file the Rust payload.rs writes for SPEC_PRIV
// with nickname "interop".
const SPEC_KEYFILE_JSON = `{
  "key_pair_nickname": "interop",
  "public_key_npub": "npub1vu4rr079n5lsg4ywexma4m469asczn5ve3qyfqz9qpl4g70kjw3sgny3w6",
  "public_key_hex_compressed": "0x02672a31bfc59d3f04548ec9b7daeeba2f61814e8ccc40448045007f5479f693a3",
  "public_key_hex_uncompressed": "0x04672a31bfc59d3f04548ec9b7daeeba2f61814e8ccc40448045007f5479f693a3d1fd3806c2ec23d8cd489f35c885a7684622be5e3e4d623fbbd023182f5faf12",
  "private_key_nsec": "nsec1x5q52sf4q9z5zdgpg4qn2q298lhmqg38u3y72l856w3uupfhs6ps7q0j4y",
  "private_key_hex": "0x3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683",
  "eth_address": "0xcca1bb17bc8d959646c2eba88f721cff311c093f"
}`;

// RustCrypto XChaCha20-Poly1305 fixed-input vector.
const XCH = {
  key: unhex("4242424242424242424242424242424242424242424242424242424242424242"),
  nonce: unhex("242424242424242424242424242424242424242424242424"),
  aad: unhex("01"),
  pt: unhex("696e6b616e207863686163686120696e7465726f7020766563746f72"),
  ctTag: unhex(
    "cc30bc04000434c5ca4e5c526fa864a44694fcd50c3f02f84215893fa696ca0bd5b13f6674e0d9412a49e745",
  ),
};

// ---- scrypt: RFC 7914 vector (N=16384, r=8, p=1) --------------------------
{
  const out = await scrypt(
    subtle,
    new TextEncoder().encode("pleaseletmein"),
    new TextEncoder().encode("SodiumChloride"),
    14, // log2(16384)
    8,
    1,
    64,
  );
  check(
    "scrypt RFC 7914 vector",
    hex(out) ===
      "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2" +
        "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
  );
}

// ---- XChaCha20-Poly1305: RustCrypto vector + round trip -------------------
{
  const ct = xchachaPolyEncrypt(XCH.key, XCH.nonce, XCH.aad, XCH.pt);
  check("xchacha encrypt matches RustCrypto", hex(ct) === hex(XCH.ctTag));
  const pt = xchachaPolyDecrypt(XCH.key, XCH.nonce, XCH.aad, XCH.ctTag);
  check("xchacha decrypt matches plaintext", hex(pt) === hex(XCH.pt));
  const tampered = new Uint8Array(XCH.ctTag);
  tampered[3] ^= 1;
  let threw = false;
  try {
    xchachaPolyDecrypt(XCH.key, XCH.nonce, XCH.aad, tampered);
  } catch {
    threw = true;
  }
  check("xchacha rejects tampered ciphertext", threw);
  const wrongAad = new Uint8Array([0x02]);
  threw = false;
  try {
    xchachaPolyDecrypt(XCH.key, XCH.nonce, wrongAad, XCH.ctTag);
  } catch {
    threw = true;
  }
  check("xchacha rejects wrong AAD", threw);
}

// ---- bech32 ---------------------------------------------------------------
{
  const dec = bech32Decode(SPEC_FORMS.nsec);
  check("bech32 decode nsec hrp", dec.hrp === "nsec");
  check("bech32 decode nsec payload", hex(dec.bytes) === SPEC_PRIV);
  check("bech32 encode nsec round trip", bech32Encode("nsec", dec.bytes) === SPEC_FORMS.nsec);
  check("bech32 uppercase accepted", hex(bech32Decode(SPEC_FORMS.nsec.toUpperCase()).bytes) === SPEC_PRIV);
  let threw = false;
  try {
    bech32Decode(SPEC_FORMS.nsec.slice(0, -1) + (SPEC_FORMS.nsec.endsWith("y") ? "z" : "y"));
  } catch {
    threw = true;
  }
  check("bech32 rejects checksum damage", threw);
}

// ---- keccak-256 + secp256k1 vs Rust-derived forms -------------------------
{
  check(
    "keccak256 empty-string vector",
    hex(keccak256(new Uint8Array(0))) ===
      "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
  );
  const forms = deriveKeyForms(unhex(SPEC_PRIV));
  check("secp256k1 uncompressed matches Rust", forms.pubUncompressed === SPEC_FORMS.pubUncompressed);
  check("secp256k1 compressed matches Rust", forms.pubCompressed === SPEC_FORMS.pubCompressed);
  check("eth address matches Rust", forms.ethAddress === SPEC_FORMS.ethAddress);
  check("npub matches Rust", forms.npub === SPEC_FORMS.npub);
  check("nsec matches Rust", forms.nsec === SPEC_FORMS.nsec);
  let threw = false;
  try {
    derivePubkey(new Uint8Array(32)); // zero key: out of range
  } catch {
    threw = true;
  }
  check("secp256k1 rejects zero key", threw);
}

// ---- NIP-49 end-to-end ----------------------------------------------------
{
  check("isNcryptsec matcher", isNcryptsec(SPEC_NCRYPTSEC) && !isNcryptsec("nsec1abc") && !isNcryptsec("ur:bytes/x"));
  const { privkey, logN, securityByte } = await nip49Decrypt(subtle, SPEC_NCRYPTSEC, "nostr");
  check("NIP-49 spec vector decrypts", hex(privkey) === SPEC_PRIV);
  check("NIP-49 spec vector log_n", logN === 16);
  check("NIP-49 spec vector security byte in range", securityByte <= 2);

  let threw = false;
  try {
    await nip49Decrypt(subtle, SPEC_NCRYPTSEC, "not-nostr");
  } catch {
    threw = true;
  }
  check("NIP-49 wrong password rejected", threw);

  // Uppercase QR form (bech32 all-upper) decrypts too.
  const up = await nip49Decrypt(subtle, SPEC_NCRYPTSEC.toUpperCase(), "nostr");
  check("NIP-49 uppercase string decrypts", hex(up.privkey) === SPEC_PRIV);

  // NFKC: composed and decomposed passwords are equivalent.
  const encComposed = "café";
  const encDecomposed = "café";
  // Build a container under the composed form using our own primitives:
  // scrypt(NFKC(pw)) + xchacha — then decrypt with the decomposed form.
  {
    const salt = new Uint8Array(16).fill(7);
    const nonce = new Uint8Array(24).fill(9);
    const pw = new TextEncoder().encode(encComposed.normalize("NFKC"));
    const key = await scrypt(subtle, pw, salt, 12, 8, 1, 32);
    const priv = unhex(SPEC_PRIV);
    const ctTag = xchachaPolyEncrypt(key, nonce, new Uint8Array([0x00]), priv);
    const payload = new Uint8Array(91);
    payload[0] = 0x02;
    payload[1] = 12;
    payload.set(salt, 2);
    payload.set(nonce, 18);
    payload[42] = 0x00;
    payload.set(ctTag, 43);
    const nc = bech32Encode("ncryptsec", payload);
    const got = await nip49Decrypt(subtle, nc, encDecomposed);
    check("NIP-49 NFKC password equivalence", hex(got.privkey) === SPEC_PRIV);
  }

  // Hostile log_n rejected before any KDF work.
  {
    const dec = bech32Decode(SPEC_NCRYPTSEC);
    const payload = new Uint8Array(dec.bytes);
    payload[1] = 31;
    const hostile = bech32Encode("ncryptsec", payload);
    let rejected = false;
    try {
      await nip49Decrypt(subtle, hostile, "nostr");
    } catch (e) {
      rejected = /log_n/.test(String(e.message));
    }
    check("NIP-49 hostile log_n rejected", rejected);
  }
}

// ---- Rust interop: utility-produced ncryptsec -----------------------------
{
  const { privkey } = await nip49Decrypt(subtle, RUST_NCRYPTSEC, RUST_NCRYPTSEC_PW);
  check("Rust-produced ncryptsec decrypts (interop)", hex(privkey) === SPEC_PRIV);
}

// ---- Key-file regeneration: byte-exact vs Rust ----------------------------
{
  const { text, json } = regenerateKeyFile(unhex(SPEC_PRIV), "interop");
  check("regenerated JSON is byte-identical to Rust payload.rs", json === SPEC_KEYFILE_JSON);
  check(
    "regenerated file carries the hot-signer header",
    text.startsWith("UNENCRYPTED HOT SIGNER KEY FILE\nKeep this file protected. Do not share.\n\n"),
  );
  check("regenerated file ends with newline", text.endsWith("}\n"));
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
