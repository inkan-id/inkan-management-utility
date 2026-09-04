// Minimal, dependency-free BC-UR decoder for the `bytes` type.
//
// Handles the multi-part form emitted by the Rust `ur` fountain encoder:
//     ur:bytes/<seq>-<seqLen>/<minimal-bytewords>
// Each part's bytewords decode (with a trailing CRC-32) to CBOR:
//     [ seqNum, seqLen, messageLen, checksum(crc32 of message), fragmentBytes ]
//
// The encoder is *systematic*: it emits the seqLen plain fragments first
// (parts 1..seqLen are single, un-mixed fragments), then fountain-mixed
// parts. So we reconstruct using ONLY the plain fragments (seq in 1..seqLen)
// as the animation loops — no fountain decoder, PRNG, or XOR needed. We then
// truncate to messageLen and verify the CRC-32. Pure logic, no I/O, no network.

// --- bytewords (BCR-2020-012) -------------------------------------------
// The canonical 256-word list. "Minimal" style encodes each byte as the
// first + last letter of its word; we build the reverse map.
const WORDS = "able acid also apex aqua arch atom aunt away axis back bald barn belt beta bias blue body brag brew bulb buzz calm cash cats chef city claw code cola cook cost crux curl cusp cyan dark data days deli dice diet door down draw drop drum dull duty each easy echo edge epic even exam exit eyes fact fair fern figs film fish fizz flap flew flux foxy free frog fuel fund gala game gear gems gift girl glow good gray grim guru gush gyro half hang hard hawk heat help high hill holy hope horn huts iced idea idle inch inky into iris iron item jade jazz join jolt jowl judo jugs jump junk jury keep keno kept keys kick kiln king kite kiwi knob lamb lava lazy leaf legs liar limp lion list logo loud love luau luck lung main many math maze memo menu meow mild mint miss monk nail navy need news next noon note numb obey oboe omit onyx open oval owls paid part peck play plus poem pool pose puff puma purr quad quiz race ramp real redo rich road rock roof ruby ruin runs rust safe saga scar sets silk skew slot soap solo song stub surf swan taco task taxi tent tied time tiny toil tomb toys trip tuna twin ugly undo unit urge user vast very veto vial vibe view visa void vows wall wand warm wasp wave waxy webs what when whiz wolf work yank yawn yell yoga yurt zaps zero zest zinc zone zoom".split(" ");

const MINIMAL = (() => {
  const m = new Map();
  WORDS.forEach((w, i) => m.set(w[0] + w[3], i));
  return m;
})();

// --- CRC-32 (ISO-HDLC / zlib: poly 0xEDB88320, refin/refout, xorout) ----
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// Decode a minimal-bytewords string to its payload (drops + checks the
// trailing 4-byte big-endian CRC-32).
function bytewordsDecodeMinimal(s) {
  if (s.length % 2 !== 0) throw new Error("bytewords: odd length");
  const all = new Uint8Array(s.length / 2);
  for (let i = 0; i < s.length; i += 2) {
    const v = MINIMAL.get(s[i] + s[i + 1]);
    if (v === undefined) throw new Error("bytewords: bad pair " + s.slice(i, i + 2));
    all[i / 2] = v;
  }
  if (all.length < 4) throw new Error("bytewords: too short for checksum");
  const data = all.subarray(0, all.length - 4);
  const cs = all.subarray(all.length - 4);
  const want = crc32(data);
  const got = ((cs[0] << 24) | (cs[1] << 16) | (cs[2] << 8) | cs[3]) >>> 0;
  if (want !== got) throw new Error("bytewords: checksum mismatch");
  return data;
}

// --- tiny CBOR reader (only what a UR part needs) ------------------------
// Read the "argument" (length / value) of the item at buf[p], regardless of
// major type. Returns { val, next }. Handles inline + 1/2/4/8-byte forms.
function readArg(buf, p) {
  const ai = buf[p] & 0x1f;
  if (ai < 24) return { val: ai, next: p + 1 };
  if (ai === 24) return { val: buf[p + 1], next: p + 2 };
  if (ai === 25) return { val: buf[p + 1] * 256 + buf[p + 2], next: p + 3 };
  if (ai === 26)
    return {
      val: buf[p + 1] * 16777216 + buf[p + 2] * 65536 + buf[p + 3] * 256 + buf[p + 4],
      next: p + 5,
    };
  if (ai === 27) {
    let v = 0;
    for (let i = 1; i <= 8; i++) v = v * 256 + buf[p + i];
    return { val: v, next: p + 9 };
  }
  throw new Error("cbor: unsupported argument");
}

function parsePart(cbor) {
  let p = 0;
  if (cbor[p] !== 0x85) throw new Error("cbor: expected array(5)");
  p += 1;
  if (cbor[p] >> 5 !== 0) throw new Error("cbor: seq not uint");
  let r = readArg(cbor, p); const seq = r.val; p = r.next;
  if (cbor[p] >> 5 !== 0) throw new Error("cbor: seqLen not uint");
  r = readArg(cbor, p); const seqLen = r.val; p = r.next;
  if (cbor[p] >> 5 !== 0) throw new Error("cbor: msgLen not uint");
  r = readArg(cbor, p); const msgLen = r.val; p = r.next;
  if (cbor[p] >> 5 !== 0) throw new Error("cbor: checksum not uint");
  r = readArg(cbor, p); const checksum = r.val >>> 0; p = r.next;
  if (cbor[p] >> 5 !== 2) throw new Error("cbor: fragment not bytes");
  r = readArg(cbor, p); const dlen = r.val; p = r.next;
  const data = cbor.subarray(p, p + dlen);
  if (data.length !== dlen) throw new Error("cbor: truncated fragment");
  return { seq, seqLen, msgLen, checksum, data };
}

// Incremental decoder. Feed each scanned UR string into receive(); when
// isComplete() is true, result() returns the exact original bytes.
export class URBytesDecoder {
  constructor() {
    this.seqLen = null;
    this.msgLen = null;
    this.checksum = null;
    this.fragLen = null;
    this.fragments = new Map(); // seq -> Uint8Array (plain fragments only)
  }
  // Returns true if the string was a usable `ur:bytes` part.
  receive(urString) {
    const s = String(urString).trim().toLowerCase();
    if (!s.startsWith("ur:bytes/")) return false;
    const rest = s.slice("ur:bytes/".length);
    const slash = rest.indexOf("/");
    if (slash < 0) return false; // single-part (no seq) form — not emitted here
    const bw = rest.slice(slash + 1);
    let part;
    try {
      part = parsePart(bytewordsDecodeMinimal(bw));
    } catch {
      return false; // unreadable frame (blur/partial) — ignore, keep scanning
    }
    // Sanity bounds on the first frame that locks the stream shape.
    // seqLen = 0 would make isComplete() true immediately (an empty
    // "decoded" message with a matching CRC of nothing), and a huge
    // seqLen would let a hostile stream grow the fragment map without
    // bound. 65535 frames is far beyond any payload this app emits.
    if (this.seqLen === null) {
      if (!Number.isInteger(part.seqLen) || part.seqLen < 1 || part.seqLen > 65535) {
        return false;
      }
      if (part.data.length < 1) return false;
      this.seqLen = part.seqLen;
      this.msgLen = part.msgLen;
      this.checksum = part.checksum;
      this.fragLen = part.data.length;
    } else if (part.seqLen !== this.seqLen || part.checksum !== this.checksum) {
      return false; // a part from a different message — ignore
    } else if (part.data.length !== this.fragLen) {
      return false; // fragments of one message are all the same length
    }
    if (part.seq >= 1 && part.seq <= this.seqLen && !this.fragments.has(part.seq)) {
      this.fragments.set(part.seq, Uint8Array.from(part.data));
    }
    return true;
  }
  get expectedParts() { return this.seqLen ?? 0; }
  get receivedParts() { return this.fragments.size; }
  isComplete() { return this.seqLen !== null && this.fragments.size === this.seqLen; }
  result() {
    if (!this.isComplete()) throw new Error("decode incomplete");
    const buf = new Uint8Array(this.fragLen * this.seqLen);
    for (let i = 1; i <= this.seqLen; i++) buf.set(this.fragments.get(i), (i - 1) * this.fragLen);
    const msg = buf.subarray(0, this.msgLen);
    if (crc32(msg) !== this.checksum) throw new Error("message checksum mismatch");
    return msg.slice();
  }
}

// Exposed for the test harness.
export const __test = { crc32, bytewordsDecodeMinimal, parsePart };
