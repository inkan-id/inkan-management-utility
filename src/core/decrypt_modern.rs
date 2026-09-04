use anyhow::{anyhow, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const VERSION_EXPECTED: u8 = 1;
const KDF_ID_ARGON2ID: u8 = 1;

#[derive(Debug)]
struct Header {
    header_full: Vec<u8>,  // EXACT bytes used as AAD (includes optional 8B noise)
    _version: u8,
    _kdf_id: u8,
    t_cost: u32,
    m_cost_kib: u32,
    p_cost: u8,
    salt: Vec<u8>,
    nonce: Vec<u8>,        // must be 24 bytes for XChaCha20-Poly1305
    offset_after_header: usize,
}

/// Attempt to parse a header at the given offset (0 or 8).
fn try_parse_header_at(buf: &[u8], off: usize) -> Option<Header> {
    if buf.len() < off + 2 { return None; }

    let version = buf[off];
    let kdf_id  = buf[off + 1];
    if version != VERSION_EXPECTED || kdf_id != KDF_ID_ARGON2ID {
        return None;
    }

    let mut i = off + 2;

    // u32 t_cost (LE)
    if buf.len() < i + 4 { return None; }
    let t_cost = u32::from_le_bytes(buf[i..i + 4].try_into().ok()?);
    i += 4;

    // u32 m_cost_kib (LE)
    if buf.len() < i + 4 { return None; }
    let m_cost_kib = u32::from_le_bytes(buf[i..i + 4].try_into().ok()?);
    i += 4;

    // u8 p_cost
    if buf.len() < i + 1 { return None; }
    let p_cost = buf[i];
    i += 1;

    // u8 salt_len, then salt. The exact-length requirement here (not
    // just a bounds check) is load-bearing: the format always writes
    // salt_len = 16 and nonce_len = 24, and rejecting anything else at
    // parse time is what lets `parse_header` fall through to offset 8
    // when the 8 random noise bytes of a noise-prefixed file happen to
    // start with [VERSION, KDF_ID] (~1 in 65,536 encryptions). In that
    // collision the offset-0 misparse reads salt_len from a high byte
    // of the real t_cost — always 0, never 16 — so it can never be
    // mistaken for a valid header once the length is enforced. Without
    // this, the misparse "won" and a legitimately encrypted file was
    // reported as wrong-password forever.
    if buf.len() < i + 1 { return None; }
    let salt_len = buf[i] as usize;
    i += 1;
    if salt_len != SALT_LEN_EXPECTED { return None; }
    if buf.len() < i + salt_len { return None; }
    let salt = buf[i..i + salt_len].to_vec();
    i += salt_len;

    // u8 nonce_len, then nonce (exact length required — see above).
    if buf.len() < i + 1 { return None; }
    let nonce_len = buf[i] as usize;
    i += 1;
    if nonce_len != NONCE_LEN_EXPECTED { return None; }
    if buf.len() < i + nonce_len { return None; }
    let nonce = buf[i..i + nonce_len].to_vec();
    i += nonce_len;

    let header_full = buf[..i].to_vec(); // AAD is *entire* prefix up to end of parsed header

    Some(Header {
        header_full,
        _version: version,
        _kdf_id: kdf_id,
        t_cost,
        m_cost_kib,
        p_cost,
        salt,
        nonce,
        offset_after_header: i,
    })
}

/// Parse the header, trying without noise first, then with 8-byte noise.
/// `try_parse_header_at` only accepts a candidate with the exact
/// salt/nonce lengths the format writes, so a noise prefix that
/// happens to collide with [VERSION, KDF_ID] misparses at offset 0,
/// is rejected there, and the real header at offset 8 still wins.
fn parse_header(buf: &[u8]) -> Option<Header> {
    if let Some(h) = try_parse_header_at(buf, 0) {
        return Some(h);
    }
    if buf.len() >= 10 {
        if let Some(h) = try_parse_header_at(buf, 8) {
            return Some(h);
        }
    }
    None
}

// Defensive bounds on Argon2 params taken from a malicious file. The
// modern format always writes salt_len = 16, nonce_len = 24, and Argon2
// params well inside these caps; rejecting outliers prevents an attacker
// from crafting a file that causes the decrypt path to allocate
// gigabytes of memory or run for hours before failing the AEAD tag.
const SALT_LEN_EXPECTED: usize = 16;
const NONCE_LEN_EXPECTED: usize = 24;
/// 1 GiB cap on Argon2id memory cost (parameter is in KiB).
const ARGON2_M_COST_KIB_MAX: u32 = 1024 * 1024;
/// Cap on Argon2id time-cost iterations.
const ARGON2_T_COST_MAX: u32 = 64;
/// Cap on Argon2id parallelism. The format encodes p_cost as a u8 (so
/// physically capped at 255), but realistic values are tiny (1-4).
const ARGON2_P_COST_MAX: u32 = 16;

/// Cap on encrypted-file size we'll read into memory. Encryption is
/// itself capped at 50 MiB plaintext (see
/// `encrypt_file_auto::MAX_ENCRYPT_INPUT_BYTES`); a legitimately-
/// produced file is therefore ≤ 50 MiB plaintext + ~52 B header +
/// 16 B AEAD tag. 64 MiB gives comfortable headroom and rejects
/// pathological inputs that would otherwise sit in RAM during
/// decryption.
const MAX_DECRYPT_INPUT_BYTES: u64 = 64 * 1024 * 1024;

pub fn try_decrypt_modern(
    input_path: &Path,
    password_utf8: &mut Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>> {
    let input_size = fs::metadata(input_path)
        .with_context(|| format!("statting {}", input_path.display()))?
        .len();
    if input_size > MAX_DECRYPT_INPUT_BYTES {
        return Err(anyhow!(
            "encrypted file is {} bytes; decryption cap is {} bytes — \
             refusing to read",
            input_size,
            MAX_DECRYPT_INPUT_BYTES
        ));
    }
    let data = fs::read(input_path)
        .with_context(|| format!("reading {}", input_path.display()))?;

    let header = parse_header(&data)
        .ok_or_else(|| anyhow!("Not a recognized modern header (version/kdf/structure mismatch)."))?;

    if header.salt.len() != SALT_LEN_EXPECTED {
        return Err(anyhow!(
            "Unexpected salt length {} (expected {}).",
            header.salt.len(),
            SALT_LEN_EXPECTED
        ));
    }
    if header.nonce.len() != NONCE_LEN_EXPECTED {
        return Err(anyhow!(
            "Unexpected nonce length {} (expected {}).",
            header.nonce.len(),
            NONCE_LEN_EXPECTED
        ));
    }
    if header.m_cost_kib > ARGON2_M_COST_KIB_MAX {
        return Err(anyhow!(
            "Argon2 m_cost {} KiB exceeds defensive cap {} KiB; refusing to decrypt.",
            header.m_cost_kib,
            ARGON2_M_COST_KIB_MAX
        ));
    }
    if header.t_cost > ARGON2_T_COST_MAX {
        return Err(anyhow!(
            "Argon2 t_cost {} exceeds defensive cap {}; refusing to decrypt.",
            header.t_cost,
            ARGON2_T_COST_MAX
        ));
    }
    if (header.p_cost as u32) > ARGON2_P_COST_MAX {
        return Err(anyhow!(
            "Argon2 p_cost {} exceeds defensive cap {}; refusing to decrypt.",
            header.p_cost,
            ARGON2_P_COST_MAX
        ));
    }

    // Derive key via Argon2id (p_cost is u8 in this format)
    let params = Params::new(header.m_cost_kib, header.t_cost, header.p_cost as u32, None)
        .map_err(|e| anyhow!("invalid Argon2 params: {e}"))?;

    let argon = Argon2::new_with_secret(
        &[], // no secret
        Algorithm::Argon2id,
        Version::V0x13,
        params,
    ).map_err(|e| anyhow!("Argon2 ctor failed: {e}"))?;

    let _password_lock = crate::core::harden::LockedPages::lock(password_utf8);

    // Wrap `key` in `Zeroizing` so that EVERY exit path — including
    // wrong-password, tampered-ciphertext, and any future ?-based
    // early return after the KDF — wipes the derived AEAD key on Drop.
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password_utf8, &header.salt, key.as_mut_slice())
        .map_err(|e| anyhow!("Argon2 hash_password_into failed: {e}"))?;
    let _key_lock = crate::core::harden::LockedPages::lock(key.as_slice());

    // Decrypt with AAD = exact header bytes (including optional noise prefix).
    // `(&*key).into()` derefs Zeroizing<[u8; 32]> to &[u8; 32] and uses the
    // same `From<&[u8; 32]> for &Key<XChaCha20Poly1305>` impl the previous
    // (non-Zeroizing) code path did — byte-identical conversion.
    let cipher = XChaCha20Poly1305::new((&*key).into());
    // The 24-byte XChaCha20 nonce is fixed-size; we asserted nonce_len == 24
    // upstream, so a try_into into a [u8; 24] cannot fail.
    let nonce_arr: [u8; 24] = header
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("internal: nonce length is not 24 after parse"))?;
    let nonce = chacha20poly1305::XNonce::from(nonce_arr);
    let nonce_ref = &nonce;

    let ciphertext = &data[header.offset_after_header..];
    if ciphertext.len() < 16 {
        // `key` Drops, zeroizing. `password_utf8` is wiped explicitly
        // here (we still own it via `&mut`) for symmetry.
        password_utf8.zeroize();
        return Err(anyhow!("ciphertext too short (missing tag)"));
    }

    let decrypt_result = cipher.decrypt(
        nonce_ref,
        Payload {
            aad: &header.header_full,
            msg: ciphertext,
        },
    );

    // Whatever the outcome, the password buffer no longer needs to
    // exist. Zeroize before returning Ok or Err.
    password_utf8.zeroize();

    let plaintext = decrypt_result.map_err(|_| {
        anyhow!("Modern decrypt failed (wrong password? tampered? params mismatch?).")
    })?;

    // `key` Zeroizing<[u8; 32]> Drops at end of scope.
    Ok(Zeroizing::new(plaintext))
}
