use anyhow::{Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use rand::RngCore;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

use crate::core::harden::LockedPages;
use crate::core::secure_write::write_secret_atomic;
use crate::core::util::unique_path;

const VERSION: u8 = 1;
const KDF_ID_ARGON2ID: u8 = 1;

// Defensive caps mirrored from the decrypt path so the encrypt path
// can never produce a file outside the defended range. m_cost and
// p_cost are hard-coded to 262_144 / 1 below; only `t_cost` is
// caller-controlled, hence the cap.
const ARGON2_T_COST_MAX: u32 = 64;

/// Cap on input file size for the Encrypt File toolbox flow. 50 MB
/// matches the expected upper bound for legitimate use (key files are
/// tiny; the toolbox flow is for occasional small artifacts, not bulk
/// data). Files above this cap fail closed with a clear error before
/// any I/O.
const MAX_ENCRYPT_INPUT_BYTES: u64 = 50 * 1024 * 1024;

/// Encrypt an arbitrary input file using the modern Argon2id+XChaCha20-Poly1305
/// format.
pub fn encrypt_file_auto(
    input_path: &Path,
    password_utf8: &mut Vec<u8>,
    output_dir: &Path,
    argon_t_cost: u32,
) -> Result<(String, PathBuf)> {
    crate::core::secure_write::create_secret_dir_all(output_dir)
        .with_context(|| format!("creating directory {}", output_dir.display()))?;

    // Stat the input first and refuse anything over the input cap.
    // Avoids loading a multi-GB file into memory.
    let input_size = fs::metadata(input_path)
        .with_context(|| format!("statting {}", input_path.display()))?
        .len();
    if input_size > MAX_ENCRYPT_INPUT_BYTES {
        anyhow::bail!(
            "input file is {} bytes; encryption cap is {} bytes ({} MiB) — \
             refusing to encrypt",
            input_size,
            MAX_ENCRYPT_INPUT_BYTES,
            MAX_ENCRYPT_INPUT_BYTES / (1024 * 1024)
        );
    }

    // `Zeroizing` so the plaintext is wiped even when
    // `encrypt_modern_bytes` errors out (the `?` below).
    let mut plaintext = Zeroizing::new(Vec::new());
    File::open(input_path)
        .with_context(|| format!("opening {}", input_path.display()))?
        .read_to_end(&mut plaintext)
        .with_context(|| format!("reading {}", input_path.display()))?;

    let _password_lock = LockedPages::lock(password_utf8);
    let _plaintext_lock = LockedPages::lock(&plaintext);

    let out_name = derive_output_name(input_path);
    let final_path =
        encrypt_modern_bytes(&plaintext, password_utf8, output_dir, &out_name, argon_t_cost)?;

    Ok((
        "Argon2id + XChaCha20-Poly1305".to_string(),
        final_path,
    ))
}

/// Build the encrypted output filename: the original filename verbatim
/// with `.enc` appended.
///
/// Examples:
///   mypicture.png  →  mypicture.png.enc
///   notes.txt      →  notes.txt.enc
///   data           →  data.enc
fn derive_output_name(input_path: &Path) -> String {
    let fname = input_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    format!("{}.enc", fname)
}

fn encrypt_modern_bytes(
    plaintext: &[u8],
    password_utf8: &mut Vec<u8>,
    output_dir: &Path,
    out_name: &str,
    t_cost: u32,
) -> Result<PathBuf> {
    if t_cost > ARGON2_T_COST_MAX {
        return Err(anyhow::anyhow!(
            "Argon2 t_cost {} exceeds defensive cap {}",
            t_cost,
            ARGON2_T_COST_MAX
        ));
    }
    let mut rng = ChaCha20Rng::from_entropy();
    let mut salt = vec![0u8; 16];
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);

    let argon = Argon2::new_with_secret(
        &[],
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(262_144, t_cost, 1, None).expect("argon2 params"),
    )
    .expect("argon2 ctor");

    // `Zeroizing` so the derived AEAD key is wiped on every exit path,
    // including the encrypt/write `?` early returns below.
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password_utf8, &salt, &mut key[..])
        .map_err(|e| anyhow::anyhow!("Argon2 key derivation failed: {e}"))?;
    let _key_lock = crate::core::harden::LockedPages::lock(&key[..]);

    let mut header = Vec::new();
    let mut noise = [0u8; 8];
    rng.fill_bytes(&mut noise);
    header.extend_from_slice(&noise);
    header.push(VERSION);
    header.push(KDF_ID_ARGON2ID);
    header.extend_from_slice(&t_cost.to_le_bytes());
    header.extend_from_slice(&262_144u32.to_le_bytes());
    header.push(1u8);
    header.push(salt.len() as u8);
    header.extend_from_slice(&salt);
    header.push(nonce.len() as u8);
    header.extend_from_slice(&nonce);

    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                aad: &header,
                msg: plaintext,
            },
        )
        .map_err(|e| anyhow::anyhow!("encrypt error: {e}"))?;

    // Write through `write_secret_atomic` so the file lands with mode
    // 0o600 (not umask), is fsync-ed, and is atomically renamed.
    let target = unique_path(&output_dir.join(out_name))?;
    let mut blob = Vec::with_capacity(header.len() + ciphertext.len());
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&ciphertext);
    let final_path = write_secret_atomic(&target, &blob)
        .with_context(|| format!("writing {}", target.display()))?;

    // `key` is `Zeroizing` (wiped on all paths). The salt is public
    // (written into the header); wiping it is harmless.
    salt.zeroize();
    password_utf8.zeroize();
    Ok(final_path)
}
