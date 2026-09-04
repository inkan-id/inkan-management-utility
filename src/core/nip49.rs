//! NIP-49 private-key encryption ("ncryptsec").
//!
//! Used by the key-QR flow: instead of transferring the whole hot-signer
//! file as a BC-UR stream, the app displays a single static QR whose
//! payload is the bech32 `ncryptsec1…` string — the 32-byte private key
//! encrypted under a passphrase. That string is scanned DIRECTLY by
//! Amber (whose login field accepts nsec/hex/ncryptsec from a QR and
//! prompts for the password) and by the Inkan QR reader, which can also
//! regenerate the full key file from the decrypted key.
//!
//! Construction (per NIP-49):
//!   symmetric_key = scrypt(password_nfkc, salt16, N = 2^log_n, r = 8, p = 1)
//!   ciphertext    = XChaCha20-Poly1305(key, nonce24, AAD = [key_security_byte],
//!                                      plaintext = privkey32)
//!   payload       = 0x02 || log_n || salt16 || nonce24 || key_security_byte || ct48
//!                   (91 bytes)  → bech32("ncryptsec")
//!
//! The password is Unicode-normalized to NFKC before key derivation so
//! the same passphrase typed on another device (Amber, the reader)
//! derives the same key regardless of the platform's composition form.
//!
//! `decrypt` exists primarily so the round-trip and the NIP-49 spec
//! test vector can be verified against the same code the QR uses; the
//! management utility itself only ever encrypts.

use anyhow::{anyhow, Context, Result};
use bech32::{FromBase32, ToBase32, Variant};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use rand::RngCore;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

pub const HRP: &str = "ncryptsec";
const VERSION: u8 = 0x02;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
/// version(1) + log_n(1) + salt(16) + nonce(24) + security byte(1) +
/// ciphertext(32 + 16-byte Poly1305 tag) = 91.
const PAYLOAD_LEN: usize = 1 + 1 + SALT_LEN + NONCE_LEN + 1 + 32 + 16;

/// scrypt work factor 2^16 (r = 8 → 64 MiB, well under a second on a
/// phone). This is the NIP-49 test-vector value and what the wider
/// ecosystem (including Amber's own ncryptsec exports) interoperates
/// on; raising it slows the *scanning* device, not this one.
pub const DEFAULT_LOG_N: u8 = 16;

/// Defensive ceiling on log_n when DECRYPTING (untrusted input):
/// 2^20 × 128 × 8 = 1 GiB scrypt memory — same 1 GiB bound the app
/// applies to Argon2 params from hostile files (decrypt_modern.rs).
const MAX_LOG_N: u8 = 20;

/// NIP-49 key-security byte. The keys this app exports were read from
/// (or are also written to) plaintext hot-signer files on disk, which
/// is exactly the spec's definition of 0x00 — "the key has been known
/// to have been handled insecurely (stored unencrypted, cut and paste
/// unencrypted, etc)". Be honest about that rather than claiming 0x01.
pub const KEY_SECURITY_HANDLED_INSECURELY: u8 = 0x00;

fn derive_key(password: &str, salt: &[u8], log_n: u8) -> Result<Zeroizing<[u8; 32]>> {
    // NFKC per spec, in a wiped buffer (it is password material).
    let normalized: Zeroizing<String> = Zeroizing::new(password.nfkc().collect());
    let params = scrypt::Params::new(log_n, 8, 1)
        .map_err(|e| anyhow!("invalid scrypt params (log_n={log_n}): {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(normalized.as_bytes(), salt, &params, &mut key[..])
        .map_err(|e| anyhow!("scrypt failed: {e}"))?;
    Ok(key)
}

/// Encrypt a 32-byte secp256k1 private key into an `ncryptsec1…`
/// string. Fresh random salt and nonce per call.
pub fn encrypt(
    privkey: &[u8; 32],
    password: &str,
    log_n: u8,
    key_security: u8,
) -> Result<Zeroizing<String>> {
    if password.is_empty() {
        anyhow::bail!("NIP-49 password must not be empty");
    }
    if log_n == 0 || log_n > MAX_LOG_N {
        anyhow::bail!("log_n {log_n} out of range 1..={MAX_LOG_N}");
    }
    if key_security > 0x02 {
        anyhow::bail!("key security byte must be 0x00, 0x01 or 0x02");
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let key = derive_key(password, &salt, log_n)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let aad = [key_security];
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: privkey,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("NIP-49 encryption failed"))?;

    let mut payload = Vec::with_capacity(PAYLOAD_LEN);
    payload.push(VERSION);
    payload.push(log_n);
    payload.extend_from_slice(&salt);
    payload.extend_from_slice(&nonce);
    payload.push(key_security);
    payload.extend_from_slice(&ciphertext);
    debug_assert_eq!(payload.len(), PAYLOAD_LEN);

    let encoded = bech32::encode(HRP, payload.to_base32(), Variant::Bech32)
        .context("bech32 encoding of ncryptsec failed")?;
    Ok(Zeroizing::new(encoded))
}

/// Decrypt an `ncryptsec1…` string back to the 32-byte private key.
pub fn decrypt(ncryptsec: &str, password: &str) -> Result<Zeroizing<[u8; 32]>> {
    let (hrp, data, variant) =
        bech32::decode(ncryptsec.trim()).context("ncryptsec: bech32 decode failed")?;
    if hrp.to_ascii_lowercase() != HRP {
        anyhow::bail!("not an ncryptsec (human-readable part '{hrp}')");
    }
    if variant != Variant::Bech32 {
        anyhow::bail!("ncryptsec: invalid bech32 variant");
    }
    let mut payload =
        Vec::<u8>::from_base32(&data).context("ncryptsec: invalid bech32 payload")?;
    let result = decrypt_payload(&payload, password);
    // The payload is ciphertext + public params (not secret), but wipe
    // for symmetry with the rest of the key-handling code.
    payload.zeroize();
    result
}

fn decrypt_payload(payload: &[u8], password: &str) -> Result<Zeroizing<[u8; 32]>> {
    if payload.len() != PAYLOAD_LEN {
        anyhow::bail!(
            "ncryptsec payload is {} bytes; expected {PAYLOAD_LEN}",
            payload.len()
        );
    }
    if payload[0] != VERSION {
        anyhow::bail!("unsupported ncryptsec version {:#04x}", payload[0]);
    }
    let log_n = payload[1];
    if log_n == 0 || log_n > MAX_LOG_N {
        // Unbounded log_n from a hostile string would tie up gigabytes
        // of memory in scrypt before the Poly1305 tag ever gets checked.
        anyhow::bail!("ncryptsec log_n {log_n} out of accepted range 1..={MAX_LOG_N}");
    }
    let salt = &payload[2..2 + SALT_LEN];
    let nonce_bytes: [u8; NONCE_LEN] = payload[18..18 + NONCE_LEN]
        .try_into()
        .expect("fixed slice");
    let key_security = payload[42];
    let ciphertext = &payload[43..];

    let key = derive_key(password, salt, log_n)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let aad = [key_security];
    let plaintext = cipher
        .decrypt(
            (&nonce_bytes).into(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("NIP-49 decryption failed (wrong password or corrupt data)"))?;
    let mut plaintext = Zeroizing::new(plaintext);
    if plaintext.len() != 32 {
        anyhow::bail!("decrypted key is {} bytes; expected 32", plaintext.len());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The NIP-49 spec test vector: validates the whole stack (bech32,
    /// scrypt params, NFKC path, XChaCha20-Poly1305, layout) against
    /// what the rest of the ecosystem — Amber included — implements.
    #[test]
    fn spec_test_vector_decrypts() {
        let ncryptsec = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";
        let key = decrypt(ncryptsec, "nostr").expect("spec vector must decrypt");
        assert_eq!(
            hex::encode(&key[..]),
            "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683"
        );
    }

    #[test]
    fn spec_test_vector_rejects_wrong_password() {
        let ncryptsec = "ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p";
        assert!(decrypt(ncryptsec, "not-nostr").is_err());
    }

    #[test]
    fn round_trip() {
        let privkey: [u8; 32] = [0x42; 32];
        // log_n 12 keeps the test fast; the QR path uses DEFAULT_LOG_N.
        let enc = encrypt(&privkey, "correct horse", 12, KEY_SECURITY_HANDLED_INSECURELY)
            .expect("encrypt");
        assert!(enc.starts_with("ncryptsec1"));
        let dec = decrypt(&enc, "correct horse").expect("decrypt");
        assert_eq!(&dec[..], &privkey[..]);
        assert!(decrypt(&enc, "wrong").is_err());
    }

    #[test]
    fn round_trip_uppercase_bech32_accepted() {
        let privkey: [u8; 32] = [0x07; 32];
        let enc = encrypt(&privkey, "pw", 12, 0x02).expect("encrypt");
        // QR alphanumeric mode and some scanners uppercase; bech32
        // defines all-upper as equivalent.
        let dec = decrypt(&enc.to_uppercase(), "pw").expect("uppercase decrypt");
        assert_eq!(&dec[..], &privkey[..]);
    }

    /// NFKC: a decomposed password (e + combining acute) must derive the
    /// same key as its composed form (é).
    #[test]
    fn password_is_nfkc_normalized() {
        let privkey: [u8; 32] = [0x11; 32];
        let composed = "caf\u{00e9}"; // café, composed é
        let decomposed = "cafe\u{0301}"; // café, e + combining acute
        let enc = encrypt(&privkey, composed, 12, 0x02).expect("encrypt");
        let dec = decrypt(&enc, decomposed).expect("NFKC-equivalent password must work");
        assert_eq!(&dec[..], &privkey[..]);
    }

    #[test]
    fn tampered_payload_rejected() {
        let privkey: [u8; 32] = [0x99; 32];
        let enc = encrypt(&privkey, "pw", 12, 0x01).expect("encrypt");
        // Flip the key-security byte inside the payload: it is AAD, so
        // the Poly1305 tag must fail.
        let (hrp, data, variant) = bech32::decode(&enc).unwrap();
        let mut payload = Vec::<u8>::from_base32(&data).unwrap();
        payload[42] ^= 0x01;
        let tampered = bech32::encode(&hrp, payload.to_base32(), variant).unwrap();
        assert!(
            decrypt(&tampered, "pw").is_err(),
            "AAD flip must break the tag"
        );
    }

    #[test]
    fn hostile_log_n_rejected_before_kdf() {
        // A crafted string advertising log_n 31 (256 GiB of scrypt
        // memory) must be rejected by the bound, not attempted.
        let privkey: [u8; 32] = [0x01; 32];
        let enc = encrypt(&privkey, "pw", 12, 0x02).expect("encrypt");
        let (hrp, data, variant) = bech32::decode(&enc).unwrap();
        let mut payload = Vec::<u8>::from_base32(&data).unwrap();
        payload[1] = 31;
        let hostile = bech32::encode(&hrp, payload.to_base32(), variant).unwrap();
        let err = decrypt(&hostile, "pw").unwrap_err().to_string();
        assert!(err.contains("log_n"), "got: {err}");
    }

    /// Generator for the frozen cross-language vectors in
    /// `ur-reader/test/nip49.test.mjs`. Run with
    /// `cargo test --features parity-tests nip49::tests::print -- --ignored --nocapture`
    /// and paste the output when regenerating the reader's fixtures.
    #[test]
    #[ignore = "vector generator; run with --ignored --nocapture"]
    fn print_reader_interop_vectors() {
        use crate::core::crypto::payload::build_payload_pretty_from_sk;
        use crate::core::keygen::key_record_from_private_key_hex;

        // The NIP-49 spec-vector private key: derive every public form
        // the reader must be able to regenerate.
        let priv_hex = "3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683";
        let rec = key_record_from_private_key_hex(priv_hex).unwrap();
        println!("privkey_hex: 0x{priv_hex}");
        println!("pub_uncompressed: {}", rec.publicKeyUncompressed0x04);
        println!("pub_compressed: {}", rec.publicKeyCompressed);
        println!("eth_address: {}", rec.address);
        println!("npub: {}", rec.npub);
        println!("nsec: {}", rec.nsec);

        // Full 7-field key-file JSON (payload.rs format) for byte-exact
        // regeneration tests.
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&hex::decode(priv_hex).unwrap());
        let json = build_payload_pretty_from_sk("interop", &sk).unwrap();
        println!("--- key file JSON ---\n{}\n---", json.as_str());

        // Fixed-input XChaCha20-Poly1305 vector (RustCrypto output —
        // the same code the NIP-49 spec vector just validated) for the
        // reader's cipher test.
        {
            let key = [0x42u8; 32];
            let nonce = [0x24u8; 24];
            let cipher = XChaCha20Poly1305::new((&key).into());
            let ct = cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: b"inkan xchacha interop vector",
                        aad: &[0x01u8],
                    },
                )
                .unwrap();
            println!("xchacha_key: {}", hex::encode(key));
            println!("xchacha_nonce: {}", hex::encode(nonce));
            println!("xchacha_aad: 01");
            println!(
                "xchacha_pt: {}",
                hex::encode(b"inkan xchacha interop vector")
            );
            println!("xchacha_ct_tag: {}", hex::encode(&ct));
        }

        // A Rust-produced ncryptsec of that key (random salt/nonce, so
        // freeze ONE output; the reader test decrypts it).
        let enc = encrypt(&sk, "inkan-interop", DEFAULT_LOG_N, KEY_SECURITY_HANDLED_INSECURELY)
            .unwrap();
        println!("rust_ncryptsec (password 'inkan-interop'): {}", enc.as_str());
    }

    #[test]
    fn encrypt_rejects_empty_password_and_bad_params() {
        let privkey: [u8; 32] = [0x01; 32];
        assert!(encrypt(&privkey, "", 12, 0x00).is_err());
        assert!(encrypt(&privkey, "pw", 0, 0x00).is_err());
        assert!(encrypt(&privkey, "pw", 21, 0x00).is_err());
        assert!(encrypt(&privkey, "pw", 12, 0x03).is_err());
    }
}
