//! In-memory reader for Inkan key files.
//!
//! Used by the per-field "Select File" widget on every privkey/pubkey input.
//! Unlike `decrypt_auto`, this never writes plaintext to disk — the decrypted
//! payload only lives in the returned `KeyFromFile` value, and the caller is
//! responsible for any zeroization needed.
//!
//! Accepts two on-disk shapes:
//!   1. Argon2id + XChaCha20-Poly1305 (`*_KEEP_AIRGAPPED.enc`, etc.)
//!   2. Plaintext "hot signer" file (`*_HOT_PRIVKEY_FOR_SIGNING_UNENCRYPTED.txt`
//!      for non-Quick flows; `*_USE_FOR_SIGNING.txt` for the two Quick flows)
//!      whose body is a few comment lines followed by the same pretty-printed
//!      JSON payload that the encrypted format wraps. The parser is content-
//!      based: it locates the first '{' and parses from there, so any of
//!      these naming variants are interchangeable for read purposes.

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use crate::core::decrypt_modern::try_decrypt_modern;
use crate::core::harden::LockedPages;

/// Which key the caller wants extracted from the file's payload.
#[derive(Clone, Copy, Debug)]
pub enum KeyKind {
    Private,
    Public,
}

/// What gets returned to the caller.
pub struct KeyFromFile {
    /// The key value in canonical form. For `Private`: 0x-prefixed lowercase
    /// hex of the 32-byte secret. For `Public`: 0x04-prefixed uncompressed
    /// 65-byte hex. `Zeroizing` so the (possibly secret) value is wiped
    /// wherever it ends up being dropped — UI state included.
    pub value: Zeroizing<String>,
    /// File name (no path) of the source file, for display.
    pub source_filename: String,
    /// Whether the file required a password to open. Useful for the caller
    /// to decide whether to display a "decrypted" badge or similar.
    pub was_encrypted: bool,
}

/// Like `KeyFromFile` but returns both fields when present in the on-disk
/// payload. Either field can be `None`; callers decide what to do (e.g.
/// require pubkey, treat privkey as optional).
pub struct KeyPairFromFile {
    /// 0x-prefixed lowercase hex of the 32-byte secret, when the file
    /// contained `private_key_hex`. `Zeroizing` — see `KeyFromFile::value`.
    pub privkey: Option<Zeroizing<String>>,
    /// 0x04-prefixed uncompressed 65-byte hex, when the file contained
    /// `public_key_hex_uncompressed`.
    pub pubkey: Option<String>,
    pub source_filename: String,
    pub was_encrypted: bool,
}

/// Wire-format struct for `serde_json::from_*`. Holds the privkey in a
/// plain `String` only as long as it takes to move it into a `Zeroizing`
/// in `KeyPayload::from(_wire)`. After the move the wire struct's option
/// is `None` so its drop has nothing to leak. Pubkey is non-sensitive.
#[derive(Deserialize)]
struct KeyPayloadWire {
    private_key_hex: Option<String>,
    public_key_hex_uncompressed: Option<String>,
}

/// In-memory representation. Privkey lives in `Zeroizing<String>` so the
/// allocation is scrubbed on drop. The wire struct is constructed and
/// destructured immediately; `serde_json::Value` is never materialized,
/// avoiding the heap residue that `Value::Object(BTreeMap<String, Value>)`
/// would otherwise produce.
struct KeyPayload {
    private_key_hex: Option<Zeroizing<String>>,
    public_key_hex_uncompressed: Option<String>,
}

impl From<KeyPayloadWire> for KeyPayload {
    fn from(mut w: KeyPayloadWire) -> Self {
        let pk = w.private_key_hex.take().map(Zeroizing::new);
        Self {
            private_key_hex: pk,
            public_key_hex_uncompressed: w.public_key_hex_uncompressed,
        }
    }
}

fn parse_key_payload(plaintext: &[u8]) -> Result<KeyPayload> {
    let wire: KeyPayloadWire = serde_json::from_slice(plaintext)
        .with_context(|| "decrypted modern payload was not the expected JSON")?;
    Ok(KeyPayload::from(wire))
}

fn parse_key_payload_from_str(s: &str) -> Option<KeyPayload> {
    serde_json::from_str::<KeyPayloadWire>(s).ok().map(KeyPayload::from)
}

/// Read a key from the given file, decrypting if necessary, and return the
/// requested key kind. `password` is required for encrypted files; pass an
/// empty string for plaintext files (it will be ignored).
pub fn read_key_from_file(
    path: &Path,
    kind: KeyKind,
    password: &str,
) -> Result<KeyFromFile> {
    let source_filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();

    // The file content can be either plaintext private-key JSON
    // (hot-signer file) or AEAD ciphertext (encrypted key file).
    // Wrap in `Zeroizing<Vec<u8>>` so the buffer is wiped on drop —
    // for the plaintext path, that's the raw private key material;
    // for the encrypted path, it's the ciphertext (not secret on its
    // own, but harmless to wipe and avoids a branchy zeroize).
    let bytes = zeroize::Zeroizing::new(
        fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    );

    // First try plaintext: hot-signer files start with a header, then JSON.
    // Locate the first `{` and parse from there.
    if let Some(payload) = try_parse_plaintext_payload(&bytes) {
        let value = extract_value(&payload, kind)?;
        return Ok(KeyFromFile {
            value,
            source_filename,
            was_encrypted: false,
        });
    }

    // Encrypted format: Argon2id+XChaCha20-Poly1305. Password buffer is
    // zeroized on use.
    let mut pwd = password.as_bytes().to_vec();
    let mut pwd_modern = pwd.clone();
    let _pwd_lock = LockedPages::lock(&pwd);
    let _pwd_modern_lock = LockedPages::lock(&pwd_modern);
    if let Ok(plaintext) = try_decrypt_modern(path, &mut pwd_modern) {
        zeroize_vec(&mut pwd_modern);
        zeroize_vec(&mut pwd);
        let _pt_lock = LockedPages::lock(plaintext.as_slice());
        let payload = parse_key_payload(&plaintext)?;
        let value = extract_value(&payload, kind)?;
        return Ok(KeyFromFile {
            value,
            source_filename,
            was_encrypted: true,
        });
    }
    zeroize_vec(&mut pwd_modern);
    zeroize_vec(&mut pwd);

    Err(anyhow!(
        "Could not read this file as an Inkan key file. \
         Tried plaintext and Argon2id+XChaCha20-Poly1305."
    ))
}

/// Look for the start of a JSON object in `bytes` and try to parse a
/// `KeyPayload` from there. Used for hot-signer plaintext files which
/// prefix the payload with comment lines.
fn try_parse_plaintext_payload(bytes: &[u8]) -> Option<KeyPayload> {
    let s = std::str::from_utf8(bytes).ok()?;
    let start = s.find('{')?;
    parse_key_payload_from_str(&s[start..])
}

fn extract_value(payload: &KeyPayload, kind: KeyKind) -> Result<Zeroizing<String>> {
    match kind {
        KeyKind::Private => {
            let hex = payload
                .private_key_hex
                .as_ref()
                .ok_or_else(|| anyhow!("file does not contain a private key"))?;
            let mut trimmed = Zeroizing::new(hex.trim().to_string());
            // Normalize to 0x-prefixed lowercase, like the manual-paste path.
            let out = Zeroizing::new(format!(
                "0x{}",
                trimmed.trim_start_matches("0x").to_ascii_lowercase()
            ));
            trimmed.zeroize();
            Ok(out)
        }
        KeyKind::Public => Ok(Zeroizing::new(
            payload
                .public_key_hex_uncompressed
                .as_ref()
                .ok_or_else(|| anyhow!("file does not contain a public key"))?
                .trim()
                .to_string(),
        )),
    }
}

/// Extract the raw 32-byte private key from the BYTES of a plaintext
/// hot-signer file (header lines + JSON). Used by the key-QR flow,
/// which has already read the file into a `Zeroizing` buffer. Fails
/// closed on anything that is not a parseable plaintext key file.
pub fn privkey32_from_hot_signer_bytes(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let payload = try_parse_plaintext_payload(bytes)
        .ok_or_else(|| anyhow!("not a plaintext Inkan key file"))?;
    let hex_z = payload
        .private_key_hex
        .ok_or_else(|| anyhow!("key file does not contain a private key"))?;
    Ok(Zeroizing::new(crate::core::key_utils::privkey_bytes_from_input(
        &hex_z,
    )?))
}

/// Compiler-resistant zeroization of a `Vec<u8>` followed by `clear()`.
/// Delegates to the `zeroize` crate so the writes can't be elided by
/// optimization; the original hand-rolled loop here was theoretically
/// permitted to be optimized away.
fn zeroize_vec(v: &mut Vec<u8>) {
    v.zeroize();
    v.clear();
}

/// Read both private and public key from a file in a single decryption
/// pass. Mirrors `read_key_from_file`'s three-format support (plaintext,
/// Argon2id+XChaCha, OpenPGP). Either of `privkey` / `pubkey` may be
/// `None`; the caller decides which are required.
pub fn read_key_pair_from_file(path: &Path, password: &str) -> Result<KeyPairFromFile> {
    let source_filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();

    // Zeroize the file-content buffer on drop.
    let bytes = zeroize::Zeroizing::new(
        fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    );

    if let Some(payload) = try_parse_plaintext_payload(&bytes) {
        return Ok(KeyPairFromFile {
            privkey: normalize_priv(payload.private_key_hex.as_deref().map(|z| z.as_str())),
            pubkey: normalize_pub(payload.public_key_hex_uncompressed.as_deref()),
            source_filename,
            was_encrypted: false,
        });
    }

    let mut pwd = password.as_bytes().to_vec();
    let mut pwd_modern = pwd.clone();
    let _pwd_lock = LockedPages::lock(&pwd);
    let _pwd_modern_lock = LockedPages::lock(&pwd_modern);
    if let Ok(plaintext) = try_decrypt_modern(path, &mut pwd_modern) {
        zeroize_vec(&mut pwd_modern);
        zeroize_vec(&mut pwd);
        let _pt_lock = LockedPages::lock(plaintext.as_slice());
        let payload = parse_key_payload(&plaintext)?;
        return Ok(KeyPairFromFile {
            privkey: normalize_priv(payload.private_key_hex.as_deref().map(|z| z.as_str())),
            pubkey: normalize_pub(payload.public_key_hex_uncompressed.as_deref()),
            source_filename,
            was_encrypted: true,
        });
    }
    zeroize_vec(&mut pwd_modern);
    zeroize_vec(&mut pwd);

    Err(anyhow!(
        "Could not read this file as an Inkan key file. \
         Tried plaintext and Argon2id+XChaCha20-Poly1305."
    ))
}

fn normalize_priv(p: Option<&str>) -> Option<Zeroizing<String>> {
    let s = p?.trim();
    if s.is_empty() {
        return None;
    }
    Some(Zeroizing::new(format!(
        "0x{}",
        s.trim_start_matches("0x").to_ascii_lowercase()
    )))
}

fn normalize_pub(p: Option<&str>) -> Option<String> {
    let s = p?.trim();
    if s.is_empty() {
        return None;
    }
    Some(s.to_string())
}

#[cfg(test)]
mod hot_signer_extract_tests {
    use super::*;

    fn hot_file_bytes(priv_hex: &str) -> Vec<u8> {
        format!(
            "UNENCRYPTED HOT SIGNER KEY FILE\n\
             Keep this file protected. Do not share.\n\n\
             {{\n  \"key_pair_nickname\": \"t\",\n  \"private_key_hex\": \"{priv_hex}\"\n}}\n"
        )
        .into_bytes()
    }

    #[test]
    fn extracts_key_from_hot_signer_bytes() {
        let bytes = hot_file_bytes(
            "0x3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683",
        );
        let k = privkey32_from_hot_signer_bytes(&bytes).expect("parse");
        assert_eq!(
            hex::encode(&k[..]),
            "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683"
        );
    }

    #[test]
    fn rejects_non_key_bytes() {
        assert!(privkey32_from_hot_signer_bytes(b"not a key file").is_err());
        assert!(privkey32_from_hot_signer_bytes(&[0u8, 159, 146]).is_err()); // non-UTF8
        // JSON without a private key must fail, not return garbage.
        assert!(privkey32_from_hot_signer_bytes(b"{\"public_key_hex_uncompressed\": \"0x04\"}")
            .is_err());
        // Wrong-length key rejected.
        let bytes = hot_file_bytes("0xdeadbeef");
        assert!(privkey32_from_hot_signer_bytes(&bytes).is_err());
    }
}
