//! Unencrypted "hot signer" key file (same format as Build Inkan Identity).

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;
use zeroize::Zeroize;

use super::keygen::KeyRecord;
use crate::core::secure_write::write_secret_atomic;

/// Same rules as `create_inkan_identity::sanitize_filename` so filenames stay consistent.
fn sanitize_display_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push('_');
        }
    }
    if out.is_empty()
        || out == "."
        || out == ".."
        || out.contains('/')
        || out.contains('\\')
    {
        return "inkan_identity".to_string();
    }
    out
}

/// Build the plaintext hot-signer filename for non-Quick flows. The
/// label (A/B/C/…) is prefixed when present so the user can match the
/// unencrypted file to its encrypted sibling
/// (`<label>_<name>_Signer_HOT_PRIVKEY_FOR_SIGNING_KEEP_PROTECTED.enc`).
/// The suffix mirrors the encrypted hot-signer suffix, swapping
/// `KEEP_PROTECTED` for `UNENCRYPTED`.
///
/// - `label`: per-key index (`Some("A")`, `Some("B")`, …) for identity
///   delegation chains; `None` for single-key flows (Create Key Pair).
/// - `name`: identity name (chain flows) or key pair nickname (single-key flows).
///
/// Examples:
///   identity-chain signer → `C_myID_Signer_HOT_PRIVKEY_FOR_SIGNING_UNENCRYPTED.txt`
///   single key (no label) → `mynick_HOT_PRIVKEY_FOR_SIGNING_UNENCRYPTED.txt`
///
/// Quick KPR doesn't use this helper — it constructs its own
/// `<base>_USE_FOR_SIGNING.txt` directly. Quick identity uses this
/// helper for the staging filename and then renames the file to a
/// user-friendly `<sanitized>_USE_FOR_SIGNING.txt` in
/// `quick_identity::finalise_quick_artifacts`, so the staging name
/// is internal-only and not user-visible.
pub fn build_hot_signer_plaintext_filename(label: Option<&str>, name: &str) -> String {
    let sn = sanitize_display_name(name);
    match label {
        Some(l) => format!("{}_{}_Signer_HOT_PRIVKEY_FOR_SIGNING_UNENCRYPTED.txt", l, sn),
        None => format!("{}_HOT_PRIVKEY_FOR_SIGNING_UNENCRYPTED.txt", sn),
    }
}

#[derive(Serialize)]
struct HotSignerPayload<'a> {
    key_pair_nickname: &'a str,
    public_key_npub: &'a str,
    public_key_hex_compressed: &'a str,
    public_key_hex_uncompressed: &'a str,
    private_key_nsec: &'a str,
    private_key_hex: &'a str,
    eth_address: &'a str,
}

pub fn write_hot_signer_plaintext(
    path: &Path,
    key_pair_nickname: &str,
    rec: &KeyRecord,
) -> Result<()> {
    let signer_payload = HotSignerPayload {
        key_pair_nickname,
        public_key_npub: &rec.npub,
        public_key_hex_compressed: &rec.publicKeyCompressed,
        public_key_hex_uncompressed: &rec.publicKeyUncompressed0x04,
        private_key_nsec: &rec.nsec,
        private_key_hex: &rec.privateKeyHex,
        eth_address: &rec.address,
    };
    // Serialize into an explicitly wiped intermediate — the JSON string
    // carries the plaintext private key, and `format!` below copies it
    // into a second buffer. Both get zeroized.
    let mut payload_json = serde_json::to_string_pretty(&signer_payload)?;
    let mut hot_content = format!(
        "UNENCRYPTED HOT SIGNER KEY FILE\n\
         Keep this file protected. Do not share.\n\n\
         {}\n",
        payload_json
    );
    payload_json.zeroize();
    let res = write_secret_atomic(path, hot_content.as_bytes())
        .with_context(|| format!("writing {}", path.display()));
    // The plaintext private key transited through this `String`. Wipe
    // the buffer's bytes before drop — on the error path too — so the
    // heap allocator's free list doesn't carry the privkey forward.
    hot_content.zeroize();
    res.map(|_| ())
}
