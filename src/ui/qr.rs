//! Shared QR-code transfer popup for the Build / Quick result screens.
//!
//! Renders a file as a BC-UR ("Uniform Resources", BCR-2020) QR code so the
//! user can move it to another device by camera. The payload is gzipped first
//! (the reader gunzips it back), then split into the plain systematic UR
//! fragments — a small payload is a single static QR, a larger one an animated
//! loop the reader reassembles by collecting each plain frame. The per-frame
//! fragment length is adjustable in the popup (lower = sparser, easier-to-scan
//! codes, more frames). Display-only — nothing is written to disk here.
//!
//! Two modes, selected by [`QrKind`]:
//!   - [`QrKind::Transaction`] — instruction / payment JSON (no secret).
//!     Encrypt-or-not gate → optional transit password → gzip → BC-UR
//!     animated QR for the Inkan QR reader. (The flow described above.)
//!   - [`QrKind::SigningKey`] — a private key from a plaintext
//!     hot-signer file. MANDATORY passphrase → NIP-49 (`ncryptsec`)
//!     → one static QR that Amber scans directly (its key field
//!     accepts an ncryptsec from a QR and prompts for the password);
//!     the Inkan QR reader can also decrypt it and regenerate the
//!     full key file. The key itself — not the file — is what is
//!     transmitted, so the QR never carries plaintext key material
//!     and there is no unencrypted option for keys.

use std::io::Write;
use std::time::{Duration, Instant};

use flate2::{write::GzEncoder, Compression};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::key_utils::npub_from_privkey32;
use crate::core::nip49;
use crate::core::read_key_file::privkey32_from_hot_signer_bytes;
use crate::ui::components;

/// 4-module quiet zone around the QR (the standard minimum).
const QUIET_ZONE: usize = 4;
/// Default bytes per UR fragment. High by default so a payload needs as few QR
/// frames as possible; the user can lower it in the popup if the dense codes
/// won't scan. The payload is gzipped first, so this is bytes of compressed
/// data per frame.
const DEFAULT_FRAGMENT_LEN: usize = 700;
/// Bounds for the user-adjustable fragment length. The upper bound keeps a
/// single fragment's QR within encodable capacity; the lower keeps it sane.
const MIN_FRAGMENT_LEN: usize = 40;
const MAX_FRAGMENT_LEN: usize = 900;
/// Default animation cadence (ms per frame) for multi-frame payloads, and the
/// bounds for the user-adjustable value (slower = more time to catch each
/// frame; faster = quicker overall).
const DEFAULT_FRAME_INTERVAL_MS: usize = 160;
const MIN_FRAME_INTERVAL_MS: usize = 30;
const MAX_FRAME_INTERVAL_MS: usize = 2000;
/// On-screen QR size, in points.
const DISPLAY_PX: f32 = 340.0;

/// gzip the payload before UR-encoding. The reader gunzips it back, so the QR
/// carries far fewer frames for compressible files (JSON). Lossless — the
/// reader reproduces the exact original bytes, and the SHA-256 shown in the
/// popup is of those originals (not the gzip).
fn gzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)
        .map_err(|e| format!("compress failed: {e}"))?;
    enc.finish().map_err(|e| format!("compress failed: {e}"))
}

// ── Opt-in transit encryption ──────────────────────────────────────
//
// When the user supplies a transit password, the gzipped payload is
// wrapped in this container before UR-encoding; the standalone HTML
// reader decrypts it with the same password. The primitives are chosen
// so the reader needs only Web Crypto (no extra JS): PBKDF2-HMAC-SHA256
// derives an AES-256-GCM key. Container layout (all big-endian):
//
//   magic "INKQR1" (6) | salt (16) | iterations u32 (4) | nonce (12) |
//   AES-256-GCM(ciphertext || tag)        AAD = the 6-byte magic
//
// The plaintext is gzip(file), so the reader decrypts then gunzips. This
// is a *transit* password (guards the QR / audio in flight), deliberately
// lighter than the at-rest key encryption — see the in-popup warning.
const TRANSIT_MAGIC: &[u8; 6] = b"INKQR1";
const TRANSIT_SALT_LEN: usize = 16;
const TRANSIT_NONCE_LEN: usize = 12;
/// PBKDF2-HMAC-SHA256 work factor (OWASP's SHA-256 figure). Stored in the
/// container so the reader uses whatever a given QR was built with.
const PBKDF2_ITERATIONS: u32 = 600_000;
/// Header length before the ciphertext.
const TRANSIT_HEADER_LEN: usize = 6 + TRANSIT_SALT_LEN + 4 + TRANSIT_NONCE_LEN;

/// Encrypt `plaintext` (the gzipped file) into a self-describing transit
/// container. Random salt + nonce each call. Pure logic, unit-testable.
fn encrypt_transit(plaintext: &[u8], password: &str) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Key, Nonce};
    use rand::RngCore;

    let mut rng = rand::rngs::OsRng;
    let mut salt = [0u8; TRANSIT_SALT_LEN];
    let mut nonce = [0u8; TRANSIT_NONCE_LEN];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);

    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key[..]);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: TRANSIT_MAGIC,
            },
        )
        .map_err(|_| "Transit encryption failed".to_string())?;

    let mut out = Vec::with_capacity(TRANSIT_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(TRANSIT_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&PBKDF2_ITERATIONS.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// What the QR transmits — see the module docs for the two flows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QrKind {
    /// Transaction / instruction JSON (no secret): BC-UR file transfer.
    Transaction,
    /// A signing key: NIP-49 `ncryptsec` for Amber / the Inkan reader.
    SigningKey,
}

/// The QR popup is a small state machine: first a gate where the user
/// chooses plaintext or password-encrypted transfer, then (if encrypted) a
/// double-entry password step, then the QR itself. By the time the QR is
/// shown the payload is already settled — same flow for transactions and
/// signing keys.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QrPhase {
    /// Encrypt-or-not gate (Cancel / Proceed).
    Configure,
    /// Password + confirm (only reached when encryption was chosen).
    Password,
    /// The animated QR code.
    Display,
}

/// Open-popup state. A host view holds `Option<QrModalState>` and calls
/// [`draw`] each frame; the slot is cleared when the user closes/cancels.
pub struct QrModalState {
    file_label: String,
    /// Which step of the flow is on screen.
    phase: QrPhase,
    /// Gate checkbox: encrypt the transfer with a password. Defaults
    /// on for `QrKind::SigningKey`, off for `QrKind::Transaction`.
    encrypt_choice: bool,
    /// Double-entry password fields (Password phase). Zeroized on drop.
    pw1: Zeroizing<String>,
    pw1_visible: bool,
    pw2: Zeroizing<String>,
    pw2_visible: bool,
    /// The confirmed transit password; empty means plaintext transfer. When
    /// non-empty the payload is encrypted before encoding. Zeroized on drop.
    transit_password: Zeroizing<String>,
    /// gzip of the file bytes — the data actually UR-encoded into the QR
    /// (Transaction mode only). Zeroized on drop.
    compressed: Option<Zeroizing<Vec<u8>>>,
    /// True for QrKind::SigningKey — selects the ncryptsec flow.
    is_key: bool,
    /// SigningKey mode: the parsed 32-byte private key, wiped on drop.
    key_bytes: Option<Zeroizing<[u8; 32]>>,
    /// SigningKey mode: the key's npub, shown so the operator can match
    /// it against what Amber displays after import.
    npub: String,
    /// SHA-256 of the ORIGINAL file bytes (hex), shown so it can be compared
    /// against the hash the reader displays after decoding. Empty on read error.
    sha256_hex: String,
    /// Current UR fragment length (user-adjustable via the popup).
    fragment_len: usize,
    /// Text buffer backing the fragment-length input.
    fragment_input: String,
    /// Current per-frame display time in ms (user-adjustable via the popup).
    frame_interval_ms: usize,
    /// Text buffer backing the frame-interval input.
    interval_input: String,
    /// When true, the QR fills the screen (bigger code = easier to scan).
    fullscreen: bool,
    error: Option<String>,
    frames: Vec<egui::TextureHandle>,
    loaded: bool,
    frame_idx: usize,
    last_advance: Option<Instant>,
}

impl QrModalState {
    /// Open a QR popup for the file at `path`. Bytes are read eagerly so a read
    /// error surfaces in the popup; the QR textures are built lazily on the
    /// first draw (they need the egui context).
    pub fn open(path: &std::path::Path, kind: QrKind) -> Self {
        let is_key = matches!(kind, QrKind::SigningKey);
        let file_label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let (raw, error) = match std::fs::read(path) {
            Ok(bytes) => (Some(Zeroizing::new(bytes)), None),
            Err(e) => (None, Some(format!("Could not read file: {e}"))),
        };
        let sha256_hex = raw
            .as_ref()
            .map(|b| {
                let mut h = Sha256::new();
                h.update(b.as_slice());
                hex::encode(h.finalize())
            })
            .unwrap_or_default();
        let mut error = error;

        // SigningKey mode: parse the 32-byte key out of the hot-signer
        // file bytes NOW (they are already in the Zeroizing `raw`
        // buffer) and go straight to the mandatory-passphrase step.
        // Fails closed: anything that is not a parseable plaintext key
        // file shows an error instead of a QR.
        let mut key_bytes = None;
        let mut npub = String::new();
        if is_key {
            if let Some(bytes) = raw.as_ref() {
                match privkey32_from_hot_signer_bytes(bytes) {
                    Ok(k) => {
                        match npub_from_privkey32(&k) {
                            Ok(n) => npub = n,
                            Err(e) => error = Some(format!("Invalid signing key: {e:#}")),
                        }
                        key_bytes = Some(k);
                    }
                    Err(e) => {
                        error = Some(format!(
                            "This file could not be read as a plaintext Inkan key file: {e:#}"
                        ));
                    }
                }
            }
        }

        // Transaction mode: compress once; re-fragmenting on "Update QR"
        // reuses this. `raw` is dropped/zeroized at end of scope.
        let compressed = if is_key {
            None
        } else {
            raw.as_ref().and_then(|b| match gzip(b.as_slice()) {
                Ok(gz) => Some(Zeroizing::new(gz)),
                Err(e) => {
                    // Surface instead of silently encoding an empty payload.
                    error = Some(e);
                    None
                }
            })
        };

        // Keys skip the encrypt-or-not gate: NIP-49 is always encrypted,
        // so the first thing the user sees is the passphrase step. A key
        // that failed to parse jumps straight to the (error-showing)
        // display phase.
        let phase = if !is_key {
            QrPhase::Configure
        } else if error.is_none() && key_bytes.is_some() {
            QrPhase::Password
        } else {
            QrPhase::Display
        };
        let loaded = is_key && error.is_some();

        Self {
            file_label,
            phase,
            encrypt_choice: false,
            pw1: Zeroizing::new(String::new()),
            pw1_visible: false,
            pw2: Zeroizing::new(String::new()),
            pw2_visible: false,
            transit_password: Zeroizing::new(String::new()),
            compressed,
            sha256_hex,
            fragment_len: DEFAULT_FRAGMENT_LEN,
            fragment_input: DEFAULT_FRAGMENT_LEN.to_string(),
            frame_interval_ms: DEFAULT_FRAME_INTERVAL_MS,
            interval_input: DEFAULT_FRAME_INTERVAL_MS.to_string(),
            fullscreen: false,
            error,
            frames: Vec::new(),
            loaded,
            frame_idx: 0,
            last_advance: None,
            is_key,
            key_bytes,
            npub,
        }
    }
}

/// Encode `payload` as BC-UR and return exactly the plain (systematic) UR
/// fragments. The fountain encoder emits the `fragment_count` plain fragments
/// first, in order, before any mixed parts; the reader reconstructs from the
/// plain fragments alone, so we emit only those — every animated frame is then
/// useful (and the output is still valid UR any reader can decode). Pure logic
/// (no egui), so it is unit-testable.
fn ur_parts(payload: &[u8], fragment_len: usize) -> Result<Vec<String>, String> {
    let mut encoder = ur::Encoder::bytes(payload, fragment_len)
        .map_err(|e| format!("UR encode failed: {e}"))?;
    let n = encoder.fragment_count().max(1);
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        parts.push(
            encoder
                .next_part()
                .map_err(|e| format!("UR part failed: {e}"))?,
        );
    }
    Ok(parts)
}

/// Render a UR part string to a black/white QR `ColorImage` at 1 px/module
/// with a quiet-zone border. Pure logic, unit-testable.
fn qr_image(part: &str) -> Result<egui::ColorImage, String> {
    let code = qrcode::QrCode::with_error_correction_level(part.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| format!("QR generation failed: {e}"))?;
    let w = code.width();
    let dim = w + 2 * QUIET_ZONE;
    let mut pixels = vec![egui::Color32::WHITE; dim * dim];
    let colors = code.to_colors();
    for y in 0..w {
        for x in 0..w {
            if colors[y * w + x] == qrcode::Color::Dark {
                pixels[(y + QUIET_ZONE) * dim + (x + QUIET_ZONE)] = egui::Color32::BLACK;
            }
        }
    }
    Ok(egui::ColorImage {
        size: [dim, dim],
        pixels,
    })
}

fn build_frames(
    ctx: &egui::Context,
    payload: &[u8],
    fragment_len: usize,
) -> Result<Vec<egui::TextureHandle>, String> {
    let parts = ur_parts(payload, fragment_len)?;
    let mut frames = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let img = qr_image(part)?;
        frames.push(ctx.load_texture(format!("qr_frame_{i}"), img, egui::TextureOptions::NEAREST));
    }
    Ok(frames)
}

/// The bytes actually UR-encoded: the gzipped file, or — when the user opted
/// into a transit password — that gzip wrapped in an encrypted container the
/// reader decrypts with the password. `None` only if the file failed to read.
fn transit_payload(st: &QrModalState) -> Option<Result<Zeroizing<Vec<u8>>, String>> {
    let base = st.compressed.as_ref()?;
    if st.transit_password.is_empty() {
        Some(Ok(base.clone()))
    } else {
        Some(encrypt_transit(base.as_slice(), st.transit_password.as_str()).map(Zeroizing::new))
    }
}

/// Draw the QR popup if one is open. Call once per frame from the host view,
/// after its main content. Clears the slot when the user closes or cancels.
pub fn draw(slot: &mut Option<QrModalState>, ctx: &egui::Context) {
    let Some(st) = slot.as_mut() else {
        return;
    };
    let mut close = false;

    // Phase 1 — encrypt-or-not gate. Same for transactions and signing keys.
    // The choice (and any password) is settled here so the QR screen later
    // opens already showing the right code.
    if st.phase == QrPhase::Configure {
        let mut proceed = false;
        let mut encrypt = st.encrypt_choice;
        components::dark_modal_scroll(ctx, "qr_configure", |ui| {
            components::header(ui, "Use QR code without encryption?");
            components::paragraph(
                ui,
                "This displays your UNENCRYPTED data as a QR code on screen. Anyone \
                 who photographs or screen-records it gets your data. If you want to \
                 use a password to encrypt your data during the QR code transfer, \
                 check this box.",
            );
            ui.checkbox(&mut encrypt, "Encrypt data transfer with password");
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if components::monospace_button(ui, "Cancel") {
                    close = true;
                }
                if components::monospace_button(ui, "Proceed") {
                    proceed = true;
                }
            });
        });
        st.encrypt_choice = encrypt;
        if proceed {
            if st.encrypt_choice {
                st.error = None;
                st.phase = QrPhase::Password;
            } else {
                // Plaintext transfer — build straight into the QR screen.
                st.transit_password = Zeroizing::new(String::new());
                st.loaded = false;
                st.phase = QrPhase::Display;
            }
        }
        if close {
            *slot = None;
        }
        return;
    }

    // Phase 2 — double-entry password (only when encryption was chosen). Same
    // format as the utility's other password screens.
    if st.phase == QrPhase::Password {
        let mut confirm = false;
        let mut back = false;
        let mut pw1 = st.pw1.clone();
        let mut pw2 = st.pw2.clone();
        let mut v1 = st.pw1_visible;
        let mut v2 = st.pw2_visible;
        components::dark_modal_scroll(ctx, "qr_password", |ui| {
            if st.is_key {
                components::header(ui, "Set a transfer password");
                components::paragraph(
                    ui,
                    "The QR code will show your private key encrypted with this \
                     password (NIP-49 / ncryptsec). You will type this password on \
                     the receiving device, so use a one-off password. Never re-use \
                     a key-encryption password you created earlier.",
                );
            } else {
                components::header(ui, "Encrypt the transfer with a password");
                components::paragraph(
                    ui,
                    "Use a one-off password. You'll later type it on an online device \
                     that may not be secure, so do not re-use any key-encryption \
                     password you created earlier.",
                );
            }
            if let Some(err) = &st.error {
                components::error_banner(ui, err);
            }
            components::form_row(ui, "Password", |ui| {
                components::password_field(ui, &mut pw1, &mut v1, 320.0);
            });
            components::form_row(ui, "Confirm password", |ui| {
                components::password_field(ui, &mut pw2, &mut v2, 320.0);
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if components::monospace_button(ui, if st.is_key { "Cancel" } else { "Back" }) {
                    back = true;
                }
                if components::monospace_button(ui, "Encrypt and show QR") {
                    confirm = true;
                }
            });
        });
        st.pw1 = pw1;
        st.pw2 = pw2;
        st.pw1_visible = v1;
        st.pw2_visible = v2;
        if back {
            if st.is_key {
                // No phase behind the passphrase step in key mode —
                // cancel the whole popup (Zeroizing state wipes on drop).
                *slot = None;
                return;
            }
            st.error = None;
            st.phase = QrPhase::Configure;
        } else if confirm {
            if st.pw1.is_empty() {
                st.error = Some("Password cannot be empty.".to_string());
            } else if st.pw1 != st.pw2 {
                st.error = Some("Password and Confirm Password do not match.".to_string());
            } else {
                st.transit_password = st.pw1.clone();
                st.pw1 = Zeroizing::new(String::new());
                st.pw2 = Zeroizing::new(String::new());
                st.error = None;
                st.loaded = false;
                st.phase = QrPhase::Display;
            }
        }
        return;
    }

    // Build textures on the first confirmed draw (and after each rebuild).
    // Key mode: NIP-49-encrypt the key under the passphrase and render the
    // ncryptsec string as ONE static QR (fresh salt/nonce each rebuild).
    // Transaction mode: the gzipped file, optionally wrapped in a
    // transit-encryption container.
    if !st.loaded {
        if st.is_key {
            match &st.key_bytes {
                Some(key) => {
                    match nip49::encrypt(
                        key,
                        st.transit_password.as_str(),
                        nip49::DEFAULT_LOG_N,
                        nip49::KEY_SECURITY_HANDLED_INSECURELY,
                    ) {
                        // Lowercase bech32 (byte-mode QR): maximum scanner
                        // compatibility; still a single small static code.
                        Ok(ncryptsec) => match qr_image(&ncryptsec) {
                            Ok(img) => {
                                st.frames = vec![ctx.load_texture(
                                    "qr_key_frame",
                                    img,
                                    egui::TextureOptions::NEAREST,
                                )];
                                st.error = None;
                            }
                            Err(e) => {
                                st.frames.clear();
                                st.error = Some(e);
                            }
                        },
                        Err(e) => {
                            st.frames.clear();
                            st.error = Some(format!("Key encryption failed: {e:#}"));
                        }
                    }
                }
                None => {
                    // open() already set an error explaining the parse
                    // failure; nothing to render.
                    st.frames.clear();
                }
            }
        } else {
            match transit_payload(st) {
                Some(Ok(payload)) => match build_frames(ctx, &payload, st.fragment_len) {
                    Ok(f) => {
                        st.frames = f;
                        st.error = None;
                    }
                    Err(e) => {
                        st.frames.clear();
                        st.error = Some(e);
                    }
                },
                Some(Err(e)) => {
                    st.frames.clear();
                    st.error = Some(e);
                }
                None => {}
            }
        }
        st.loaded = true;
        st.frame_idx = 0;
        st.last_advance = Some(Instant::now());
    }

    // Advance the animation (multi-frame payloads only).
    let frame_count = st.frames.len();
    if frame_count > 1 {
        let interval = Duration::from_millis(st.frame_interval_ms as u64);
        let now = Instant::now();
        if st
            .last_advance
            .is_none_or(|t| now.duration_since(t) >= interval)
        {
            st.frame_idx = (st.frame_idx + 1) % frame_count;
            st.last_advance = Some(now);
        }
        ctx.request_repaint_after(interval);
    }

    // Full-screen mode: a single big QR over the whole viewport (bigger code =
    // easier for a camera). Only the QR + a "Leave Full Screen" toggle; the
    // tuning controls live in the normal view. Animation still runs (advanced
    // above). Drawn instead of the normal modal.
    if st.fullscreen {
        let screen = ctx.screen_rect();
        let mut leave = false;
        egui::Window::new("qr_fullscreen")
            .title_bar(false)
            .fixed_pos(screen.left_top())
            .fixed_size(screen.size())
            .frame(egui::Frame {
                inner_margin: egui::Margin::same(12.0),
                fill: egui::Color32::from_gray(16),
                ..Default::default()
            })
            .show(ctx, |ui| {
                ui.style_mut().visuals.override_text_color = Some(egui::Color32::from_gray(230));
                ui.vertical_centered(|ui| {
                    ui.horizontal(|ui| {
                        if components::monospace_button(ui, "Leave Full Screen") {
                            leave = true;
                        }
                        if frame_count > 1 {
                            ui.label(format!("frame {}/{}", st.frame_idx + 1, frame_count));
                        }
                    });
                    ui.add_space(6.0);
                    if let Some(err) = &st.error {
                        components::error_banner(ui, err);
                    } else if frame_count > 0 {
                        // Fill the height (less the toggle row), capped by width.
                        let side = (screen.height() - 80.0)
                            .min(screen.width() - 24.0)
                            .max(120.0);
                        let tex = &st.frames[st.frame_idx.min(frame_count - 1)];
                        ui.add(egui::Image::new(egui::load::SizedTexture::new(
                            tex.id(),
                            egui::vec2(side, side),
                        )));
                    }
                });
            });
        if leave {
            st.fullscreen = false;
        }
        return;
    }

    let mut update = false;
    let mut go_fullscreen = false;
    let mut frag_buf = st.fragment_input.clone();
    let mut interval_buf = st.interval_input.clone();
    // Encryption was already decided in the gate; the QR opens showing the
    // right code. This caption just reminds the user the reader will prompt.
    let encrypted_now = !st.transit_password.is_empty() && st.error.is_none();

    components::dark_modal_scroll(ctx, "qr_display", |ui| {
        components::header(ui, "Transfer by QR code");
        ui.label(egui::RichText::new(&st.file_label).monospace());
        ui.add_space(8.0);

        if let Some(err) = &st.error {
            components::error_banner(ui, err);
        } else if frame_count > 0 {
            let tex = &st.frames[st.frame_idx.min(frame_count - 1)];
            ui.add(egui::Image::new(egui::load::SizedTexture::new(
                tex.id(),
                egui::vec2(DISPLAY_PX, DISPLAY_PX),
            )));
            ui.add_space(8.0);
            if st.is_key {
                components::paragraph(
                    ui,
                    "Encrypted private key (NIP-49 / ncryptsec). The receiving \
                     app will ask for the password you just set.",
                );
                ui.add_space(8.0);
                ui.label(egui::RichText::new("Key npub:").strong());
                ui.label(egui::RichText::new(&st.npub).monospace().size(11.0));
            } else {
                if frame_count > 1 {
                    components::paragraph(
                        ui,
                        &format!(
                            "Animated QR — frame {}/{}. Keep your reader pointed at it \
                             until it completes; it loops automatically.",
                            st.frame_idx + 1,
                            frame_count
                        ),
                    );
                } else {
                    components::paragraph(ui, "Scan with a UR-capable reader.");
                }
                if encrypted_now {
                    ui.label(
                        egui::RichText::new(
                            "Encrypted for transit — the reader will ask for the password.",
                        )
                        .size(12.0),
                    );
                }
                ui.add_space(8.0);
                ui.label(egui::RichText::new("SHA-256 of this file:").strong());
                ui.label(egui::RichText::new(&st.sha256_hex).monospace().size(11.0));
            }
        }

        // Tuning controls — Transaction mode only (a key QR is a single
        // static code with nothing to fragment). Always shown there, so
        // they're reachable even when a too-dense fragment failed to
        // encode.
        if !st.is_key {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Fragment length:");
                ui.add(components::dark_text_input(&mut frag_buf).desired_width(52.0));
                ui.add_space(12.0);
                ui.label("Frame ms:");
                ui.add(components::dark_text_input(&mut interval_buf).desired_width(52.0));
                if components::monospace_button(ui, "Update QR") {
                    update = true;
                }
            });
            ui.label(
                egui::RichText::new(format!(
                    "Fragment {MIN_FRAGMENT_LEN}–{MAX_FRAGMENT_LEN} (lower = sparser, more frames); \
                     frame {MIN_FRAME_INTERVAL_MS}–{MAX_FRAME_INTERVAL_MS} ms (higher = each code \
                     shown longer). Use if it won't scan."
                ))
                .size(11.0)
                .weak(),
            );
        }

        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if frame_count > 0 && components::monospace_button(ui, "Full Screen") {
                go_fullscreen = true;
            }
            if components::monospace_button(ui, "Close") {
                close = true;
            }
        });
    });

    if go_fullscreen {
        st.fullscreen = true;
    }
    st.fragment_input = frag_buf;
    st.interval_input = interval_buf;
    if update {
        if let Ok(v) = st.fragment_input.trim().parse::<usize>() {
            st.fragment_len = v.clamp(MIN_FRAGMENT_LEN, MAX_FRAGMENT_LEN);
        }
        if let Ok(v) = st.interval_input.trim().parse::<usize>() {
            st.frame_interval_ms = v.clamp(MIN_FRAME_INTERVAL_MS, MAX_FRAME_INTERVAL_MS);
        }
        // Reflect the clamped values in the fields.
        st.fragment_input = st.fragment_len.to_string();
        st.interval_input = st.frame_interval_ms.to_string();
        // Rebuild from scratch (re-fragments, and re-encrypts with a fresh
        // salt/nonce if a transit password is set).
        st.loaded = false;
        st.frames.clear();
        st.frame_idx = 0;
    }

    // `transit_password` (and the pw fields) are Zeroizing, wiped when `st`
    // drops here.
    if close {
        *slot = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A representative signing-key-shaped payload (fits one fragment).
    fn small_payload() -> Vec<u8> {
        br#"{"key_pair_nickname":"x","private_key_hex":"0xdeadbeef","eth_address":"0x0"}"#.to_vec()
    }

    // A payload that must span several UR fragments.
    fn large_payload() -> Vec<u8> {
        b"abcdefghij".repeat(400) // 4000 bytes
    }

    fn ur_decode(parts: &[String]) -> Vec<u8> {
        let mut decoder = ur::Decoder::default();
        let mut i = 0;
        while !decoder.complete() {
            decoder.receive(&parts[i % parts.len()]).unwrap();
            i += 1;
            assert!(i < 100_000, "decoder failed to converge");
        }
        decoder.message().unwrap().unwrap()
    }

    #[test]
    fn ncryptsec_fits_a_single_static_qr() {
        let key = [0x42u8; 32];
        let enc = crate::core::nip49::encrypt(
            &key,
            "pw",
            crate::core::nip49::DEFAULT_LOG_N,
            crate::core::nip49::KEY_SECURITY_HANDLED_INSECURELY,
        )
        .unwrap();
        // The whole point of the key flow: one static, renderable QR.
        let img = qr_image(&enc).expect("ncryptsec must fit one QR");
        assert!(img.size[0] > 0);
    }

    #[test]
    fn small_payload_is_single_frame() {
        let parts = ur_parts(&small_payload(), DEFAULT_FRAGMENT_LEN).unwrap();
        assert_eq!(parts.len(), 1, "small payload should be one QR frame");
    }

    #[test]
    fn large_payload_is_multi_frame() {
        let parts = ur_parts(&large_payload(), DEFAULT_FRAGMENT_LEN).unwrap();
        assert!(parts.len() > 1, "got {}", parts.len());
        // Exactly one frame per plain fragment (no extra fountain frames).
        assert_eq!(parts.len(), large_payload().len().div_ceil(DEFAULT_FRAGMENT_LEN));
    }

    #[test]
    fn ur_parts_round_trip_to_original_bytes() {
        for payload in [small_payload(), large_payload()] {
            let parts = ur_parts(&payload, DEFAULT_FRAGMENT_LEN).unwrap();
            assert_eq!(ur_decode(&parts), payload, "UR must reproduce the bytes");
        }
    }

    #[test]
    fn gzip_round_trip_through_ur_reproduces_original() {
        // The full transparent path: gzip -> UR -> decode -> gunzip == original
        // (what the utility encodes and the reader reconstructs).
        let original = large_payload();
        let compressed = gzip(&original).unwrap();
        assert!(compressed.len() < original.len(), "gzip should shrink JSON-like data");

        let parts = ur_parts(&compressed, DEFAULT_FRAGMENT_LEN).unwrap();
        let decoded = ur_decode(&parts);
        assert_eq!(decoded, compressed, "UR reproduces the gzip bytes");

        let mut gd = flate2::read::GzDecoder::new(&decoded[..]);
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut gd, &mut out).unwrap();
        assert_eq!(out, original, "gunzip reproduces the original file");
    }

    // Decrypt a transit container — mirror of the JS reader, used only to
    // round-trip-test the Rust encrypt side.
    fn decrypt_transit(container: &[u8], password: &str) -> Result<Vec<u8>, String> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Key, Nonce};
        if container.len() < TRANSIT_HEADER_LEN || &container[..6] != TRANSIT_MAGIC {
            return Err("not a transit container".into());
        }
        let salt = &container[6..6 + TRANSIT_SALT_LEN];
        let iters_off = 6 + TRANSIT_SALT_LEN;
        let iters = u32::from_be_bytes(container[iters_off..iters_off + 4].try_into().unwrap());
        let nonce_off = iters_off + 4;
        let nonce = &container[nonce_off..nonce_off + TRANSIT_NONCE_LEN];
        let data = &container[TRANSIT_HEADER_LEN..];
        let mut key = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iters, &mut key[..]);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key[..]));
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: data,
                    aad: TRANSIT_MAGIC,
                },
            )
            .map_err(|_| "decryption failed".into())
    }

    #[test]
    fn transit_encrypt_decrypt_round_trip() {
        let pw = "correct horse battery staple";
        let ct = encrypt_transit(&small_payload(), pw).unwrap();
        assert_eq!(&ct[..6], TRANSIT_MAGIC, "container starts with the magic");
        assert_ne!(&ct[TRANSIT_HEADER_LEN..], &small_payload()[..], "must be ciphertext");
        assert_eq!(decrypt_transit(&ct, pw).unwrap(), small_payload());
    }

    #[test]
    fn transit_wrong_password_fails() {
        let ct = encrypt_transit(&small_payload(), "right").unwrap();
        assert!(decrypt_transit(&ct, "wrong").is_err(), "GCM tag must reject");
    }

    #[test]
    fn transit_salt_and_nonce_are_random() {
        let a = encrypt_transit(&small_payload(), "pw").unwrap();
        let b = encrypt_transit(&small_payload(), "pw").unwrap();
        assert_ne!(a, b, "fresh salt/nonce each call → different ciphertext");
    }

    #[test]
    fn transit_full_path_gzip_encrypt_decrypt_gunzip() {
        // The real encrypted QR path end to end: gzip -> encrypt -> UR ->
        // decode -> decrypt -> gunzip == original.
        let original = large_payload();
        let ct = encrypt_transit(&gzip(&original).unwrap(), "pw").unwrap();
        let parts = ur_parts(&ct, DEFAULT_FRAGMENT_LEN).unwrap();
        let decoded = ur_decode(&parts);
        assert_eq!(decoded, ct, "UR reproduces the container bytes");

        let dec = decrypt_transit(&decoded, "pw").unwrap();
        let mut gd = flate2::read::GzDecoder::new(&dec[..]);
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut gd, &mut out).unwrap();
        assert_eq!(out, original, "decrypt + gunzip reproduces the original file");
    }

    // Prints a Rust-produced container so the JS reader test can assert true
    // Rust -> reader interop against a frozen vector. Run with:
    //   cargo test -p inkan-management-utility-gui emit_transit_vector -- --ignored --nocapture
    #[test]
    #[ignore = "prints a vector for the JS interop test; not an assertion"]
    fn emit_transit_vector_for_js() {
        let pw = "transit-test-password";
        let original = b"INKAN transit interop vector \x01\x02\x03 \xf0\x9f\x94\x91".to_vec();
        let ct = encrypt_transit(&gzip(&original).unwrap(), pw).unwrap();
        println!("TRANSIT_VECTOR_PW={pw}");
        println!("TRANSIT_VECTOR_ORIG={}", hex::encode(&original));
        println!("TRANSIT_VECTOR_CONTAINER={}", hex::encode(&ct));
    }

    #[test]
    fn fragment_bounds_encode_to_valid_qr() {
        // Both extremes of the user-adjustable range must produce QR codes.
        for len in [MIN_FRAGMENT_LEN, MAX_FRAGMENT_LEN] {
            let payload = b"x".repeat(MAX_FRAGMENT_LEN + 50);
            let parts = ur_parts(&payload, len).unwrap();
            let img = qr_image(&parts[0]).expect("fragment must be QR-encodable");
            assert_eq!(img.size[0], img.size[1]);
            assert_eq!(img.pixels.len(), img.size[0] * img.size[1]);
        }
    }
}
