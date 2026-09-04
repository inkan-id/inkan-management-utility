use crate::core::crypto::payload::build_payload_pretty_from_sk;
use crate::core::secure_write::write_secret_atomic;
use crate::core::util::unique_path;

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use secp256k1::SecretKey;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const VERSION: u8 = 1;
const KDF_ID_ARGON2ID: u8 = 1;

// Defensive caps on Argon2id parameters supplied by the caller via
// `ModernOptions`. The decrypt path enforces matching caps before
// invoking Argon2 (`core/decrypt_modern.rs`); we mirror them here so
// the encrypt path can never *produce* a file outside the defended
// range, even if a future caller supplies pathological values. All
// current callers pass values well inside the cap.
const ARGON2_M_COST_KIB_MAX: u32 = 1024 * 1024; // 1 GiB
const ARGON2_T_COST_MAX: u32 = 64;
const ARGON2_P_COST_MAX: u8 = 16;

/// Options for the modern saver.
pub struct ModernOptions<'a> {
    /// May be either a directory path OR a full path including a filename.
    /// If a filename is provided, we will use it verbatim (and ensure uniqueness).
    /// If a directory is provided, we will derive a filename from `key_pair_nickname`.
    pub file_path: &'a str,
    pub key_pair_nickname: &'a str,
    /// Password bytes (UTF-8). This will be zeroized here.
    pub password_utf8: &'a mut Vec<u8>,
    /// Argon2id params
    pub t_cost: u32,     // iterations
    pub m_cost_kib: u32, // memory in KiB
    pub p_cost: u8,      // parallelism
    /// If true, include 8 bytes of random preface noise to look like ciphertext.
    pub add_noise_prefix: bool,
}


/// Encrypts and writes a **single** private key (hex, no `0x`) to file using the neutral header.
/// Recomputes all public forms from the private key to ensure internal consistency.
/// RETURNS: PathBuf of the actual file written.
///
/// IMPORTANT: This function **respects the provided filename** (if any) in `opts.file_path`.
/// If `opts.file_path` is a directory, we derive a filename from the nickname.
pub fn save_modern_encrypted_from_privkey_hex(
    privkey_hex_no0x: &str,
    opts: ModernOptions<'_>,
) -> io::Result<PathBuf> {
    // 0) Defensive caps on caller-supplied Argon2 parameters. Mirrors
    // the decrypt-side caps so the encrypt path can never produce a
    // file the decrypt path would refuse — and so a future caller
    // can't accidentally request a parameter set that ties up the
    // host for hours or OOMs the process.
    if opts.m_cost_kib > ARGON2_M_COST_KIB_MAX {
        return Err(io_err(format!(
            "Argon2 m_cost {} KiB exceeds defensive cap {} KiB",
            opts.m_cost_kib, ARGON2_M_COST_KIB_MAX
        )));
    }
    if opts.t_cost > ARGON2_T_COST_MAX {
        return Err(io_err(format!(
            "Argon2 t_cost {} exceeds defensive cap {}",
            opts.t_cost, ARGON2_T_COST_MAX
        )));
    }
    if opts.p_cost > ARGON2_P_COST_MAX {
        return Err(io_err(format!(
            "Argon2 p_cost {} exceeds defensive cap {}",
            opts.p_cost, ARGON2_P_COST_MAX
        )));
    }

    // 1) Decode privkey (32 bytes). Scrub the temporary `Vec<u8>` that
    // briefly held the raw private-key bytes before we copied them
    // into `sk_bytes`. `sk_bytes` itself is `Zeroizing` so EVERY exit
    // path — including the `?` early returns below — wipes it on Drop.
    let mut sk_bytes_vec = hex::decode(privkey_hex_no0x)
        .map_err(|e| io_err(format!("bad privkey hex: {e}")))?;
    if sk_bytes_vec.len() != 32 {
        sk_bytes_vec.zeroize();
        return Err(io_err("privkey must be 32 bytes"));
    }
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    sk_bytes.copy_from_slice(&sk_bytes_vec);
    sk_bytes_vec.zeroize();

    // Validate the secret key early (will also be used inside payload builder)
    let _ = SecretKey::from_slice(&sk_bytes[..])
        .map_err(|e| io_err(format!("invalid secret key: {e}")))?;

    // 2) Build ordered, pretty JSON payload (centralized in payload.rs)
    //    Includes: nickname, private_key_hex, private_key_nsec, public keys, npub, and **address**.
    let payload_pretty = build_payload_pretty_from_sk(opts.key_pair_nickname, &sk_bytes)
        .map_err(|e| io_err(format!("payload build error: {e}")))?;

    // 3) KDF: Argon2id -> 32-byte key
    let mut rng = ChaCha20Rng::from_entropy();
    let mut salt = vec![0u8; 16];
    rng.fill_bytes(&mut salt);

    let argon = Argon2::new_with_secret(
        &[],
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(opts.m_cost_kib, opts.t_cost, opts.p_cost as u32, None)
            .expect("argon2 params"),
    )
    .expect("argon2 ctor");

    // `Zeroizing` so the derived AEAD key is wiped on EVERY exit path,
    // including the `?` early returns below (encrypt error, path
    // resolution error, write error) — mirrors the decrypt side.
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(opts.password_utf8, &salt, &mut key[..])
        .map_err(|e| io_err(format!("Argon2 error: {e}")))?;

    // 4) Nonce and header
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);

    // Header layout (neutral, no branding):
    // [8B noise?][u8 version][u8 kdf_id][u32 t_cost][u32 m_cost_kib][u8 p_cost]
    // [u8 salt_len][salt][u8 nonce_len=24][nonce]
    let mut header = Vec::with_capacity(
        (if opts.add_noise_prefix { 8 } else { 0 })
            + 1
            + 1
            + 4
            + 4
            + 1
            + 1
            + salt.len()
            + 1
            + nonce.len(),
    );

    if opts.add_noise_prefix {
        let mut noise = [0u8; 8];
        rng.fill_bytes(&mut noise);
        header.extend_from_slice(&noise);
    }

    header.push(VERSION);                                     // u8
    header.push(KDF_ID_ARGON2ID);                             // u8
    header.extend_from_slice(&opts.t_cost.to_le_bytes());     // u32
    header.extend_from_slice(&opts.m_cost_kib.to_le_bytes()); // u32
    header.push(opts.p_cost);                                 // u8
    header.push(salt.len() as u8);                            // u8
    header.extend_from_slice(&salt);                          // salt
    header.push(nonce.len() as u8);                           // u8
    header.extend_from_slice(&nonce);                         // nonce

    // 5) Encrypt (AAD = header)
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt((&nonce).into(), Payload { aad: &header, msg: payload_pretty.as_bytes() })
        .map_err(|e| io_err(format!("encrypt error: {e}")))?;

    // 6) Resolve output path & write file: [header || ciphertext] with unique filename
    let provided = Path::new(opts.file_path);

    // Determine base_dir and filename_to_use
    let (base_dir, filename_to_use): (PathBuf, String) = if provided.file_name().is_some() {
        // A filename was provided
        let parent = provided.parent().unwrap_or_else(|| Path::new("."));
        (
            parent.to_path_buf(),
            provided.file_name().unwrap().to_string_lossy().into_owned(),
        )
    } else {
        // Only a directory was provided — derive a default from nickname
        let base = provided.to_path_buf();
        let safe_nickname: String = opts
            .key_pair_nickname
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let safe_nickname =
            if safe_nickname.is_empty() { "Keypair".to_string() } else { safe_nickname };
        let derived = format!("{}_Private_Key.inkan", safe_nickname);
        (base, derived)
    };

    // ensure directory exists, with mode 0o700 so only the owner
    // can list / probe the encrypted-key files inside
    crate::core::secure_write::create_secret_dir_all(&base_dir)
        .map_err(|e| io_err(format!("create dir {}: {e}", base_dir.display())))?;

    // Build the on-disk bytes (header || ciphertext) and write through
    // `write_secret_atomic` so the file lands with mode 0o600 (owner-only),
    // is fsync-ed, and is atomically renamed into place. `unique_path`
    // picks the first non-existing variant ("foo (1).enc", …) so a re-run
    // doesn't refuse to overwrite via persist_noclobber.
    let target = unique_path(&base_dir.join(&filename_to_use))
        .map_err(|e| io_err(format!("{e:#}")))?;
    let mut blob = Vec::with_capacity(header.len() + ciphertext.len());
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&ciphertext);
    let final_path = write_secret_atomic(&target, &blob)
        .map_err(|e| io_err(format!("write {}: {e}", target.display())))?;

    // 7) Zeroize sensitive buffers. `key` and `sk_bytes` are `Zeroizing`
    // and wipe themselves on Drop (all paths); the password is wiped
    // here on success and by the caller's `Zeroizing` wrapper on error
    // paths. The salt is public (it's in the file header) but wiping it
    // is harmless.
    salt.zeroize();
    opts.password_utf8.zeroize();

    // 8) Return the actual final path for UI display
    Ok(final_path)
}

fn io_err<M: Into<String>>(msg: M) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}
