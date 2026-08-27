//! Zip extraction helper used by the in-app file picker for browsing
//! into zip archives. Pure-stdlib + the `zip` crate; no UI coupling.
//!
//! Defenses applied:
//! - **Zip-slip:** `entry.enclosed_name()` filters entries with `..`
//!   or absolute paths. Entries that fail are skipped.
//! - **Symlink safety:** entries are written via `fs::write`, which
//!   creates regular files only — symlink-encoded entries (S_IFLNK
//!   in the unix-mode bits) become benign regular files containing
//!   the target-path bytes. This is *more* defensive than the `zip`
//!   crate's native `extract()` (which is what CVE-2025-29787
//!   patched in 2.3.0).
//! - **Resource caps:** caps on entry count, total
//!   uncompressed size, per-entry uncompressed size, and path length.
//!   Per-entry bytes are streamed via `Read::take(N)` so a malicious
//!   header declaring a large uncompressed size can no longer cause
//!   `Vec::with_capacity(huge)` to OOM the process. A typical Inkan
//!   bundle is ~5 entries / ~5 KB total — these caps have three
//!   orders of magnitude of headroom over legitimate usage.

use anyhow::{anyhow, Result};
use std::fs;
use std::io::Read;

/// Maximum number of entries we'll extract from a single zip.
const MAX_ENTRIES: usize = 1000;
/// Maximum sum of uncompressed bytes we'll write to disk for a single zip.
const MAX_TOTAL_UNCOMPRESSED: u64 = 100 * 1024 * 1024; // 100 MB
/// Maximum bytes any single entry may contribute.
const MAX_PER_ENTRY_UNCOMPRESSED: u64 = 50 * 1024 * 1024; // 50 MB
/// Maximum path-name length per entry (characters in the joined path).
const MAX_ENTRY_PATH_LEN: usize = 4096;

pub fn extract_zip_to(zip_path: &std::path::Path, dest_dir: &std::path::Path) -> Result<()> {
    let f = fs::File::open(zip_path)
        .map_err(|e| anyhow!("opening zip {}: {e}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(f)
        .map_err(|e| anyhow!("reading zip {}: {e}", zip_path.display()))?;

    if archive.len() > MAX_ENTRIES {
        return Err(anyhow!(
            "zip has {} entries; cap is {} — refusing to extract",
            archive.len(),
            MAX_ENTRIES
        ));
    }

    let mut total_extracted: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| anyhow!("reading zip entry {i}: {e}"))?;
        let name = match entry.enclosed_name() {
            Some(p) => p.to_path_buf(),
            None => continue, // skip entries with paths that escape (zip-slip protection)
        };
        if name.as_os_str().len() > MAX_ENTRY_PATH_LEN {
            return Err(anyhow!(
                "zip entry path is {} chars; cap is {}",
                name.as_os_str().len(),
                MAX_ENTRY_PATH_LEN
            ));
        }
        let out_path = dest_dir.join(&name);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| anyhow!("creating dir {}: {e}", out_path.display()))?;
            continue;
        }

        // Header-declared uncompressed size. May be a lie. We use it
        // only as a fast-fail check; the actual `Read::take(...)`
        // below enforces the per-entry cap regardless.
        if entry.size() > MAX_PER_ENTRY_UNCOMPRESSED {
            return Err(anyhow!(
                "zip entry {} declares {} bytes; per-entry cap is {} bytes",
                name.display(),
                entry.size(),
                MAX_PER_ENTRY_UNCOMPRESSED
            ));
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| anyhow!("creating parent dir {}: {e}", parent.display()))?;
        }

        // Streaming read with a hard cap. `take(N)` makes
        // `read_to_end` stop at N bytes regardless of what the zip
        // header claimed, defending against header-size lies / zip
        // bombs.
        let cap = MAX_PER_ENTRY_UNCOMPRESSED;
        let mut buf = Vec::new();
        let n = (&mut entry)
            .take(cap + 1)
            .read_to_end(&mut buf)
            .map_err(|e| anyhow!("reading zip entry {}: {e}", name.display()))?;
        if n as u64 > cap {
            return Err(anyhow!(
                "zip entry {} exceeds per-entry cap of {} bytes (would-be {})",
                name.display(),
                cap,
                n
            ));
        }
        total_extracted = total_extracted.saturating_add(n as u64);
        if total_extracted > MAX_TOTAL_UNCOMPRESSED {
            return Err(anyhow!(
                "zip total uncompressed size {} exceeds cap of {} bytes",
                total_extracted,
                MAX_TOTAL_UNCOMPRESSED
            ));
        }

        fs::write(&out_path, &buf)
            .map_err(|e| anyhow!("writing extracted {}: {e}", out_path.display()))?;
    }
    Ok(())
}
