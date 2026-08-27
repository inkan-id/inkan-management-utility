use anyhow::{anyhow, Result};
use ethers_core::types::{Address, U256};
use std::collections::HashMap;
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

/// Display a filesystem path as `./relative/form` when it lives inside the
/// current working directory, otherwise as the absolute path. We never
/// produce `../` traversal — those forms read worse than absolute paths.
///
/// Purely a presentation helper. The internal value the app stores and acts
/// on is unchanged; this is only for what the user sees in screen labels.
pub fn display_relative_path(path: &Path) -> String {
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(rel) = path.strip_prefix(&cwd) {
            if rel.as_os_str().is_empty() {
                return "./".to_string();
            }
            return format!("./{}", rel.display());
        }
    }
    path.display().to_string()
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


/// Internal: parse dotenv-style K=V lines into a map.
/// - Ignores blank lines and lines starting with `#`
/// - Splits on the first '='
/// - Trims whitespace
/// - Supports surrounding single or double quotes
/// - Last duplicate key wins
fn parse_kv_env(contents: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some(eq) = trimmed.find('=') else { continue; };
        let (k, vraw) = trimmed.split_at(eq);
        let key = k.trim().to_string();

        let mut val = vraw[1..].trim().to_string();

        // Remove matching quotes
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = val[1..val.len() - 1].to_string();
        }

        out.insert(key, val);
    }

    out
}

/// Dotenv-style parser for delegation info files (backwards compatible).
pub fn parse_delegation_env(contents: &str) -> HashMap<String, String> {
    parse_kv_env(contents)
}

/// Dotenv-style parser for revocation info files (same rules as delegation).
pub fn parse_revocation_env(contents: &str) -> HashMap<String, String> {
    parse_kv_env(contents)
}

/// Dotenv-style parser for re-delegation info files (same rules as delegation).
pub fn parse_redelegation_env(contents: &str) -> HashMap<String, String> {
    parse_kv_env(contents)
}

/// Dotenv-style parser for permanent invalidation info files (same rules as delegation).
pub fn parse_permanent_invalidation_env(contents: &str) -> HashMap<String, String> {
    parse_kv_env(contents)
}

/// Dotenv-style parser for ETH transfer info files (same rules as delegation).
pub fn parse_eth_transfer_env(contents: &str) -> HashMap<String, String> {
    parse_kv_env(contents)
}

/// Prefill value for intent nonce from load-from-file maps (`INTENT_NONCE`).
pub fn prefill_intent_nonce(map: &HashMap<String, String>) -> Option<&String> {
    map.get("INTENT_NONCE")
}
