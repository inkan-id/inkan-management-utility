use anyhow::{anyhow, Result};
use ethers_core::types::{Address, U256};
use std::path::Path;

/// Pick a non-clobbering output path. If `target` doesn't exist, returns
/// it as-is. Otherwise, inserts ` (1)`, ` (2)`, … just before the
/// extension and returns the first non-existing variant.
///
/// Used as a safety net at every file-write site so a re-run of the same
/// operation never silently overwrites the user's earlier output. The
/// caller still uses the returned path for the actual write.
///
/// Returns `Err` after 9 999 collisions in the same directory — at that
/// point the directory layout is pathological and the right behavior is
/// to surface a clear error instead of trying to clobber. Every current
/// caller eventually routes through `secure_write::write_secret_atomic`,
/// which uses `persist_noclobber` and would refuse to overwrite anyway,
/// so a fallback "return the original path" would just mask the real
/// failure mode behind a less-informative error from the writer.
pub fn unique_path(target: &Path) -> Result<std::path::PathBuf> {
    if !target.exists() {
        return Ok(target.to_path_buf());
    }
    let parent = target.parent();
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), format!(".{e}")),
        None => (file_name.to_string(), String::new()),
    };
    for i in 1..10_000 {
        let candidate = format!("{stem} ({i}){ext}");
        let p = match parent {
            Some(pp) => pp.join(&candidate),
            None => std::path::PathBuf::from(&candidate),
        };
        if !p.exists() {
            return Ok(p);
        }
    }
    Err(anyhow!(
        "could not pick a non-clobbering name for {} after 9 999 collisions \
         — directory layout is pathological",
        target.display()
    ))
}

pub fn parse_u256_any(s: &str) -> Result<U256> {
    Ok(if let Some(x) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        U256::from_str_radix(x, 16)?
    } else {
        U256::from_dec_str(s)?
    })
}

pub fn parse_addr(s: &str) -> Result<Address> {
    Ok(s.parse::<Address>()?)
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>> {
    // Accept both lowercase and uppercase 0x prefix
    let t = s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    Ok(hex::decode(t)?)
}

pub fn bytes_to_0x(v: &[u8]) -> String {
    format!("0x{}", hex::encode(v))
}

pub fn u256_to_be32(x: U256) -> Vec<u8> {
    let mut b = [0u8; 32];
    x.to_big_endian(&mut b);
    b.to_vec()
}

// The dotenv-style `parse_*_env` helpers and `display_relative_path`
// that used to live here belonged to a removed load-from-file path and
// had no remaining callers; they were deleted in the 2026-09 security
// hardening pass rather than left as an unused parsing surface.
