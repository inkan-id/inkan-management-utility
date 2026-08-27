use anyhow::{anyhow, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::core::decrypt_modern::try_decrypt_modern;
use crate::core::harden::LockedPages;
use crate::core::secure_write::write_secret_atomic;

/// Decrypt an Argon2id+XChaCha20-Poly1305 file. Output filename:
/// the input filename with any trailing `.enc` stripped, then
/// `_UNENCRYPTED` inserted before the first interior dot (so e.g.
/// `mypicture.png.enc` decrypts to `mypicture_UNENCRYPTED.png`). See
/// `derive_output_name` below for the exact rule including edge cases
/// like dotfiles and multi-part extensions.
///
/// Returns (method_label, exact_output_path) on success.
pub fn decrypt_auto(
    input_path: &Path,
    password_utf8: &mut Vec<u8>,
    output_dir: &Path,
) -> Result<(String, PathBuf)> {
    // Ensure output directory exists. Use the 0o700 helper because
    // the decrypted output here IS plaintext private-key material.
    crate::core::secure_write::create_secret_dir_all(output_dir)
        .with_context(|| format!("creating directory {}", output_dir.display()))?;

    let mut pwd_modern = password_utf8.clone();
    let _pwd_lock = LockedPages::lock(&pwd_modern);
    let _pwd_orig_lock = LockedPages::lock(password_utf8);
    let modern_res = try_decrypt_modern(input_path, &mut pwd_modern);
    pwd_modern.zeroize();

    if let Ok(plaintext) = modern_res {
        let _pt_lock = LockedPages::lock(plaintext.as_slice());
        let out_path = create_unique_path(output_dir, &derive_output_name(input_path));
        write_file(&out_path, &plaintext)?;
        drop(plaintext);
        password_utf8.zeroize();
        return Ok(("Argon2id + XChaCha20-Poly1305".to_string(), out_path));
    }

    password_utf8.zeroize();

    Err(anyhow!(
        "Could not decrypt with Argon2id + XChaCha20-Poly1305. \
         (Wrong password, tampered ciphertext, or unsupported format.)"
    ))
}

/// Build the decrypted output filename.
///
/// Steps:
///   1. Take the input filename verbatim.
///   2. Strip a single trailing `.enc` if present (case-insensitive).
///      No new extension is added.
///   3. Insert the literal marker `_UNENCRYPTED` before the FIRST
///      interior dot. The leading dot of a dotfile is treated as
///      part of the name (not an extension separator), so the
///      insertion point is the first dot AFTER position 0.
///   4. If there is no interior dot, just append `_UNENCRYPTED`.
///
/// Examples (input → output):
///   mypicture.png.enc     →  mypicture_UNENCRYPTED.png
///   notes.txt.enc         →  notes_UNENCRYPTED.txt
///   archive.tar.gz.enc    →  archive_UNENCRYPTED.tar.gz
///   data.enc              →  data_UNENCRYPTED
///   data                  →  data_UNENCRYPTED
///   mypicture.png         →  mypicture_UNENCRYPTED.png   (no .enc to strip)
///   .bashrc.enc           →  .bashrc_UNENCRYPTED         (dotfile)
///   .config.json.enc      →  .config_UNENCRYPTED.json    (dotfile + extension)
fn derive_output_name(input_path: &Path) -> String {
    let fname = input_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("decrypted");

    let lowered = fname.to_ascii_lowercase();
    let base = if lowered.ends_with(".enc") {
        &fname[..fname.len() - 4]
    } else {
        fname
    };

    insert_unencrypted_marker(base)
}

/// Insert `_UNENCRYPTED` before the first interior dot of `base`,
/// treating a leading dot (dotfile prefix) as part of the name.
fn insert_unencrypted_marker(base: &str) -> String {
    const MARKER: &str = "_UNENCRYPTED";
    if base.is_empty() {
        return MARKER.to_string();
    }
    let leading_dot_offset = if base.starts_with('.') { 1 } else { 0 };
    match base[leading_dot_offset..].find('.') {
        Some(rel_pos) => {
            let split = leading_dot_offset + rel_pos;
            format!("{}{MARKER}{}", &base[..split], &base[split..])
        }
        None => format!("{base}{MARKER}"),
    }
}

#[cfg(test)]
mod derive_name_tests {
    use super::*;
    use std::path::PathBuf;

    fn out(s: &str) -> String {
        derive_output_name(&PathBuf::from(s))
    }

    #[test]
    fn strips_enc_and_inserts_marker_at_first_dot() {
        assert_eq!(out("mypicture.png.enc"), "mypicture_UNENCRYPTED.png");
        assert_eq!(out("notes.txt.enc"), "notes_UNENCRYPTED.txt");
        assert_eq!(
            out("archive.tar.gz.enc"),
            "archive_UNENCRYPTED.tar.gz"
        );
    }

    #[test]
    fn handles_no_enc_suffix() {
        assert_eq!(out("mypicture.png"), "mypicture_UNENCRYPTED.png");
    }

    #[test]
    fn handles_no_dots() {
        assert_eq!(out("data.enc"), "data_UNENCRYPTED");
        assert_eq!(out("data"), "data_UNENCRYPTED");
    }

    #[test]
    fn dotfile_leading_dot_is_kept() {
        assert_eq!(out(".bashrc.enc"), ".bashrc_UNENCRYPTED");
        assert_eq!(
            out(".config.json.enc"),
            ".config_UNENCRYPTED.json"
        );
    }

    #[test]
    fn case_insensitive_enc_stripping() {
        assert_eq!(out("notes.txt.ENC"), "notes_UNENCRYPTED.txt");
    }
}

/// Create a unique path by appending " (1)", " (2)", ... before the extension if the file exists.
fn create_unique_path(dir: &Path, file_name: &str) -> PathBuf {
    let path = dir.join(file_name);
    if !path.exists() {
        return path;
    }

    // Split into stem and extension to insert counters nicely
    let (stem, ext) = match split_name(file_name) {
        Some((s, e)) => (s.to_string(), e.to_string()),
        None => (file_name.to_string(), "".to_string()),
    };

    for i in 1..10_000 {
        let candidate = if ext.is_empty() {
            format!("{stem} ({i})")
        } else {
            format!("{stem} ({i}).{ext}")
        };
        let p = dir.join(candidate);
        if !p.exists() {
            return p;
        }
    }
    // Fallback with a unique-ish suffix if somehow all taken
    dir.join(format!(
        "{stem} (unique){}",
        if ext.is_empty() { "".into() } else { format!(".{ext}") }
    ))
}

/// Split "name.ext" -> ("name", "ext"), or None if invalid.
fn split_name(name: &str) -> Option<(&str, &str)> {
    let mut it = name.rsplitn(2, '.');
    let ext = it.next()?;
    let stem = it.next()?;
    Some((stem, ext))
}

fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    // Plaintext private-key output: route through `write_secret_atomic`
    // so the file lands with mode 0o600 (not the user's umask, which is
    // typically 0o644 — world-readable on multi-user hosts), is fsync-ed,
    // and is atomically renamed. The target name is unique-suffixed by
    // the caller via `create_unique_path`, so persist_noclobber's refuse-
    // to-overwrite is just defense-in-depth here.
    write_secret_atomic(path, data)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}
