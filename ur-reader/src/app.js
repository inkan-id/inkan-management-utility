// Inkan UR Reader — local glue. No network calls anywhere (the page's CSP
// also blocks all egress). Uses jsQR (camera image -> QR string),
// URBytesDecoder (UR parts -> original bytes), and the transit decryptor
// (Web Crypto, for the optional transit password). The camera is started
// only on an explicit click and stopped the instant decoding completes; the
// browser's own camera indicator is the authoritative on/off signal.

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
    els.result.style.display = "none";
    els.encrypted.style.display = "none";
    resultBytes = null;
    pendingContainer = null;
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

  // Transparent gunzip: the utility gzips the payload before encoding, so a
  // gzip-magic prefix (1f 8b) means decompress to recover the original file.
  // Falls back to the raw bytes if it isn't gzip (forward/backward compatible).
  async function maybeGunzip(bytes) {
    if (bytes.length < 2 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) return bytes;
    const ds = new DecompressionStream("gzip");
    const buf = await new Response(
      new Blob([bytes]).stream().pipeThrough(ds),
    ).arrayBuffer();
    return new Uint8Array(buf);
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
    await presentPlain(bytes, "Done — camera off.");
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
    await presentPlain(plain, "Decrypted — camera off.");
  }

  // Decrypt a file the user previously saved as "encrypted".
  async function decryptFile() {
    const f = els.encfile.files && els.encfile.files[0];
    if (!f) { els.filestatus.textContent = "Choose an encrypted file first."; return; }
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

  function save() {
    if (!resultBytes) return;
    const name = (els.name.value || "received.bin").trim() || "received.bin";
    download(resultBytes, name);
  }

  els.start.addEventListener("click", startCamera);
  els.stop.addEventListener("click", () => { stopCamera(); setStatus("Camera stopped."); });
  els.save.addEventListener("click", save);
  els.again.addEventListener("click", startCamera);
  els.decrypt.addEventListener("click", decryptPending);
  els.saveenc.addEventListener("click", () => {
    if (pendingContainer) download(pendingContainer, "received.enc");
  });
  els.filedecrypt.addEventListener("click", decryptFile);
  // Always release the camera if the tab is hidden or the page is closed.
  document.addEventListener("visibilitychange", () => { if (document.hidden) stopCamera(); });
  window.addEventListener("pagehide", stopCamera);

  setStatus("Ready.");
})();
