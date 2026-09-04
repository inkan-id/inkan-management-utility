// Inkan UR Reader — local glue. No network calls anywhere (the page's CSP
// also blocks all egress). Uses jsQR (camera image -> QR string),
// URBytesDecoder (UR parts -> original bytes), the transit decryptor
// (Web Crypto, for the optional transit password), and the NIP-49 stack
// (nip49.js + keyfile.js) for encrypted signing-key QRs: a QR whose text
// is a single `ncryptsec1…` string is decrypted with a password and the
// full hot-signer key file is regenerated from the key. The camera is
// started only on an explicit click and stopped the instant decoding
// completes; the browser's own camera indicator is the authoritative
// on/off signal.

(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const els = {
    start: $("start"),
    stop: $("stop"),
    video: $("video"),
    status: $("status"),
    progress: $("progress"),
    // plaintext result
    result: $("result"),
    size: $("size"),
    sha: $("sha"),
    name: $("name"),
    save: $("save"),
    again: $("again"),
    // encrypted-from-QR prompt
    encrypted: $("encrypted"),
    encpw: $("encpw"),
    decrypt: $("decrypt"),
    saveenc: $("saveenc"),
    encstatus: $("encstatus"),
    // encrypted signing key (NIP-49 / ncryptsec) from QR
    nckey: $("nckey"),
    ncpw: $("ncpw"),
    ncdecrypt: $("ncdecrypt"),
    ncresult: $("ncresult"),
    ncnpub: $("ncnpub"),
    ncnick: $("ncnick"),
    ncsave: $("ncsave"),
    ncagain: $("ncagain"),
    ncstatus: $("ncstatus"),
    // decrypt-a-saved-file
    encfile: $("encfile"),
    filepw: $("filepw"),
    filedecrypt: $("filedecrypt"),
    filestatus: $("filestatus"),
  };

  const canvas = document.createElement("canvas");
  const cctx = canvas.getContext("2d", { willReadFrequently: true });

  let stream = null;
  let raf = 0;
  let decoder = null;
  let resultBytes = null;
  // The undecrypted container awaiting a transit password (from a QR scan).
  let pendingContainer = null;
  // An ncryptsec string awaiting its password, and the decrypted key
  // (Uint8Array(32), wiped with fill(0) whenever it is dropped).
  let pendingNcryptsec = null;
  let importedKey = null;

  const msg = (e) => (e && e.message ? e.message : String(e));
  function setStatus(t) { els.status.textContent = t; }

  function stopCamera() {
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
    if (stream) {
      // Stops every track -> the browser/OS camera indicator goes dark now.
      stream.getTracks().forEach((t) => t.stop());
      stream = null;
    }
    els.video.srcObject = null;
    els.video.style.display = "none";
    els.stop.style.display = "none";
  }

  async function startCamera() {
    // Guard against double-start ("Start camera" clicked again, or
    // "Scan another"): stop any live stream + scan loop first, so the
    // previous stream's tracks are never orphaned with the camera lit.
    stopCamera();
    els.result.style.display = "none";
    els.encrypted.style.display = "none";
    els.nckey.style.display = "none";
    els.ncresult.style.display = "none";
    resultBytes = null;
    pendingContainer = null;
    pendingNcryptsec = null;
    wipeImportedKey();
    decoder = new URBytesDecoder();
    setStatus("Requesting camera…");
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
        audio: false,
      });
    } catch (e) {
      setStatus("Camera unavailable: " + msg(e));
      return;
    }
    els.video.srcObject = stream;
    els.video.style.display = "block";
    els.stop.style.display = "inline-block";
    await els.video.play().catch(() => {});
    setStatus("Point the camera at the animated QR code.");
    els.progress.textContent = "";
    raf = requestAnimationFrame(scan);
  }

  function scan() {
    if (!stream) return;
    const v = els.video;
    if (v.readyState === v.HAVE_ENOUGH_DATA && v.videoWidth) {
      canvas.width = v.videoWidth;
      canvas.height = v.videoHeight;
      cctx.drawImage(v, 0, 0, canvas.width, canvas.height);
      const img = cctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(img.data, img.width, img.height, { inversionAttempts: "dontInvert" });
      if (code && code.data) {
        // An encrypted signing key is a single static QR carrying a raw
        // `ncryptsec1…` string (no UR framing — that is what lets Amber
        // scan the very same code). Branch before the UR decoder.
        if (isNcryptsec(code.data)) {
          stopCamera();
          pendingNcryptsec = String(code.data).trim().toLowerCase();
          els.nckey.style.display = "block";
          els.progress.textContent = "";
          setStatus("Decoded — camera off.");
          return;
        }
        decoder.receive(code.data);
        const n = decoder.expectedParts;
        if (n) els.progress.textContent = `Captured ${decoder.receivedParts} / ${n} frames`;
        if (decoder.isComplete()) {
          let decoded;
          try {
            decoded = decoder.result();
          } catch (e) {
            setStatus("Decode error: " + e.message + " — restarting.");
            decoder = new URBytesDecoder();
            raf = requestAnimationFrame(scan);
            return;
          }
          stopCamera();
          void finish(decoded);
          return;
        }
      }
    }
    raf = requestAnimationFrame(scan);
  }

  // Cap on decompressed output, and on the size of a loaded encrypted
  // file. Matches the Rust side's 64 MiB decryption cap
  // (decrypt_modern.rs MAX_DECRYPT_INPUT_BYTES); legitimate payloads
  // are small JSON/key files. Prevents a hostile gzip member from
  // ballooning into an out-of-memory tab crash that no try/catch can
  // intercept.
  const MAX_BYTES = 64 * 1024 * 1024;

  // Transparent gunzip: the utility gzips the payload before encoding, so a
  // gzip-magic prefix (1f 8b) means decompress to recover the original file.
  // Falls back to the raw bytes if it isn't gzip (forward/backward compatible).
  // Reads the stream chunk-by-chunk with a running size check instead of
  // buffering an unbounded arrayBuffer().
  async function maybeGunzip(bytes) {
    if (bytes.length < 2 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) return bytes;
    const ds = new DecompressionStream("gzip");
    const reader = new Blob([bytes]).stream().pipeThrough(ds).getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_BYTES) {
        reader.cancel();
        throw new Error("decompressed data exceeds the 64 MiB limit");
      }
      chunks.push(value);
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { out.set(c, off); off += c.length; }
    return out;
  }

  async function sha256hex(bytes) {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function download(bytes, name) {
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // Save the bytes. On platforms that can share files (Android/iOS, and some
  // desktops) this opens the native share sheet, so the file can go to mail,
  // messaging, "Save to Files", etc.; everywhere else it falls back to a plain
  // download — the original desktop behavior. A dismissed sheet (AbortError)
  // does nothing; any other share failure falls through to the download. Web
  // Share is an OS handoff, not a network call, so the page CSP doesn't block it.
  async function saveOrShare(bytes, name) {
    const file = new File([bytes], name, { type: "application/octet-stream" });
    if (navigator.canShare && navigator.canShare({ files: [file] })) {
      try {
        await navigator.share({ files: [file], title: name });
        return;
      } catch (e) {
        if (e && e.name === "AbortError") return; // user cancelled — don't re-download
        // any other share error falls through to the download path below
      }
    }
    download(bytes, name);
  }

  // Decoded bytes are ready. If they're a transit container, ask for the
  // password; otherwise gunzip and present the plaintext.
  async function finish(decoded) {
    if (isTransitContainer(decoded)) {
      pendingContainer = decoded;
      els.result.style.display = "none";
      els.encrypted.style.display = "block";
      els.encstatus.textContent = "";
      setStatus("Encrypted QR received — enter the transit password.");
      els.encpw.focus();
      return;
    }
    setStatus("Decoding…");
    let bytes;
    try {
      bytes = await maybeGunzip(decoded);
    } catch (e) {
      setStatus("Decompression failed: " + msg(e));
      return;
    }
    await presentPlain(bytes, "Decoded — camera off.");
  }

  // Show the final plaintext: size, SHA-256, and the save controls.
  async function presentPlain(bytes, statusText) {
    resultBytes = bytes;
    setStatus(statusText || "Done.");
    els.size.textContent = bytes.length.toLocaleString();
    els.sha.textContent = await sha256hex(bytes);
    els.encrypted.style.display = "none";
    els.result.style.display = "block";
  }

  // Decrypt the pending (scanned) container with the entered password.
  async function decryptPending() {
    if (!pendingContainer) return;
    els.encstatus.textContent = "Decrypting…";
    let pt;
    try {
      pt = await decryptTransit(crypto.subtle, pendingContainer, els.encpw.value);
    } catch (e) {
      els.encstatus.textContent = "Wrong password, or the data is corrupt.";
      return;
    }
    let plain;
    try {
      plain = await maybeGunzip(pt);
    } catch (e) {
      els.encstatus.textContent = "Decrypted, but decompression failed: " + msg(e);
      return;
    }
    els.encpw.value = "";
    els.encstatus.textContent = "";
    pendingContainer = null;
    await presentPlain(plain, "Decoded — camera off.");
  }

  // Decrypt a file the user previously saved as "encrypted".
  async function decryptFile() {
    const f = els.encfile.files && els.encfile.files[0];
    if (!f) { els.filestatus.textContent = "Choose an encrypted file first."; return; }
    if (f.size > MAX_BYTES) {
      els.filestatus.textContent = "File is too large to be an Inkan transit-encrypted file.";
      return;
    }
    const buf = new Uint8Array(await f.arrayBuffer());
    if (!isTransitContainer(buf)) {
      els.filestatus.textContent = "That isn't an Inkan transit-encrypted file.";
      return;
    }
    els.filestatus.textContent = "Decrypting…";
    let pt;
    try {
      pt = await decryptTransit(crypto.subtle, buf, els.filepw.value);
    } catch (e) {
      els.filestatus.textContent = "Wrong password, or the data is corrupt.";
      return;
    }
    let plain;
    try {
      plain = await maybeGunzip(pt);
    } catch (e) {
      els.filestatus.textContent = "Decrypted, but decompression failed: " + msg(e);
      return;
    }
    els.filepw.value = "";
    els.filestatus.textContent = "";
    await presentPlain(plain, "Decrypted from file.");
  }

  function wipeImportedKey() {
    if (importedKey) {
      importedKey.fill(0);
      importedKey = null;
    }
  }

  // Decrypt the pending ncryptsec with the entered password (scrypt takes
  // a moment), derive the public forms, and show the npub for the user to
  // verify against the one displayed next to the QR.
  async function ncDecrypt() {
    if (!pendingNcryptsec) return;
    els.ncstatus.textContent = "Decrypting… (a few seconds)";
    els.ncresult.style.display = "none";
    try {
      const { privkey } = await nip49Decrypt(crypto.subtle, pendingNcryptsec, els.ncpw.value);
      wipeImportedKey();
      importedKey = privkey;
      els.ncnpub.textContent = deriveKeyForms(privkey).npub;
      els.ncpw.value = "";
      els.ncstatus.textContent = "";
      els.ncresult.style.display = "block";
    } catch (e) {
      els.ncstatus.textContent = "Wrong password, or the QR data is corrupt.";
    }
  }

  // Regenerate the full hot-signer key file (all pubkey forms, npub,
  // nsec, eth address — the nickname is the one field that cannot be
  // derived, so the user supplies it here) and save it.
  async function ncSave() {
    if (!importedKey) return;
    const nick = (els.ncnick.value || "").trim() || "imported_key";
    const { text } = regenerateKeyFile(importedKey, nick);
    const safe = nick.replace(/[^A-Za-z0-9._-]+/g, "_") || "imported_key";
    await saveOrShare(new TextEncoder().encode(text), safe + "_USE_FOR_SIGNING.txt");
  }

  async function save() {
    if (!resultBytes) return;
    const name = (els.name.value || "received.bin").trim() || "received.bin";
    await saveOrShare(resultBytes, name);
  }

  els.start.addEventListener("click", startCamera);
  els.stop.addEventListener("click", () => { stopCamera(); setStatus("Camera stopped."); });
  els.save.addEventListener("click", save);
  els.again.addEventListener("click", startCamera);
  els.decrypt.addEventListener("click", decryptPending);
  els.saveenc.addEventListener("click", () => {
    if (pendingContainer) void saveOrShare(pendingContainer, "received.enc");
  });
  els.filedecrypt.addEventListener("click", decryptFile);
  els.ncdecrypt.addEventListener("click", ncDecrypt);
  els.ncsave.addEventListener("click", ncSave);
  els.ncagain.addEventListener("click", startCamera);
  // Always release the camera if the tab is hidden or the page is closed.
  document.addEventListener("visibilitychange", () => { if (document.hidden) stopCamera(); });
  window.addEventListener("pagehide", stopCamera);

  setStatus("Ready.");
})();
