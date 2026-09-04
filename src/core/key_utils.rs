use anyhow::{anyhow, Context, Result};
use bech32::{decode as bech32_decode, FromBase32, Variant};
use ethers_signers::{LocalWallet, Signer};
use k256::ecdsa::SigningKey;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::PublicKey as KPub;
use zeroize::Zeroize;

/// Parse a secret key input as either:
/// - hex (64 hex chars, optional 0x/0X prefix), or
/// - bech32 "nsec1..." (payload must be exactly 32 bytes).
///
/// Returns the raw 32-byte secret key.
pub fn privkey_bytes_from_input(input: &str) -> Result<[u8; 32]> {
    let s = input.trim();

    // Try nsec first if it looks like one (case-insensitive match on prefix)
    if s.to_ascii_lowercase().starts_with("nsec1") {
        let (hrp, data, variant) = bech32_decode(s).context("nsec: bech32 decode failed")?;
        if variant != Variant::Bech32 {
            return Err(anyhow!("nsec: invalid bech32 variant"));
        }
        if hrp.to_ascii_lowercase() != "nsec" {
            return Err(anyhow!("nsec: invalid human-readable part '{hrp}'"));
        }
        let mut bytes = Vec::<u8>::from_base32(&data).context("nsec: invalid bech32 payload")?;
        if bytes.len() != 32 {
            // Wipe any partial-length buffer too — it could legitimately
            // hold privkey-shaped material if the caller mistyped.
            bytes.zeroize();
            return Err(anyhow!(
                "nsec: payload must be exactly 32 bytes (got {})",
                bytes.len()
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        // The decoded bech32 payload IS the raw private key. Scrub the
        // temporary Vec before drop so it doesn't sit on the heap
        // free-list in plaintext form.
        bytes.zeroize();
        return Ok(out);
    }

    // Otherwise, treat as hex (optionally 0x/0X-prefixed).
    let pk = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let mut bytes = hex::decode(pk)?; // preserves nice hex errors like "Odd number of digits"
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err(anyhow!(
            "hex secret key must be exactly 32 bytes (got {})",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    // Scrub the hex-decoded private-key bytes before drop.
    bytes.zeroize();
    Ok(out)
}

/// Normalize any pubkey input to canonical uncompressed 65-byte hex with 0x04 prefix (lowercase).
///
/// Accepts:
/// - 33-byte compressed (02/03...) → expands to uncompressed.
/// - 65-byte uncompressed (04...) → returns as-is normalized.
/// - 64-byte (missing 04 prefix) → adds 04 prefix.
///
/// Note: this helper is intentionally generic. UI code can enforce a stricter
/// “uncompressed only” policy if desired by rejecting 33-byte inputs before
/// calling this.
pub fn normalize_pubkey_to_uncompressed_0x04(input_hex: &str) -> Result<String> {
    let t = input_hex.trim();
    let no0x = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    let bytes = hex::decode(no0x)?; // preserves nice hex errors

    match bytes.len() {
        33 => {
            let first = bytes[0];
            if first != 0x02 && first != 0x03 {
                return Err(anyhow!("compressed pubkey must start with 02 or 03"));
            }
            let pk = KPub::from_sec1_bytes(&bytes)
                .map_err(|_| anyhow!("compressed pubkey parse failed"))?;
            let uncompressed = pk.to_encoded_point(false);
            Ok(format!("0x{}", hex::encode(uncompressed.as_bytes())))
        }
        65 => {
            if bytes[0] != 0x04 {
                return Err(anyhow!("65-byte pubkey must start with 04 (uncompressed)"));
            }
            Ok(format!("0x{}", hex::encode(bytes)))
        }
        64 => {
            let mut with_prefix = Vec::with_capacity(65);
            with_prefix.push(0x04);
            with_prefix.extend_from_slice(&bytes);
            Ok(format!("0x{}", hex::encode(with_prefix)))
        }
        _ => Err(anyhow!(
            "unsupported pubkey length: {} (expected 33 compressed, 65 uncompressed, or 64 without 04)",
            bytes.len()
        )),
    }
}

/// Canonicalize any 0x/0X/no-prefix hex string into 0x + lowercase.
pub fn normalize_0x_lower(s: &str) -> String {
    let t = s.trim();
    let no0x = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    format!("0x{}", no0x.to_ascii_lowercase())
}

/// NIP-19 npub for a 32-byte private key — shown next to the key QR so
/// the operator can match it against what Amber displays after import.
pub fn npub_from_privkey32(sk: &[u8; 32]) -> Result<String> {
    let signing = SigningKey::from_slice(sk)
        .map_err(|_| anyhow!("Invalid secp256k1 secret key (out of range or zero)"))?;
    let compressed = signing.verifying_key().to_encoded_point(true);
    let x: [u8; 32] = compressed.as_bytes()[1..33]
        .try_into()
        .expect("compressed point is 33 bytes");
    Ok(crate::core::crypto::nostr_utils::npub_from_xonly32(&x))
}

/// Ethereum address (0x-prefixed) for a parsed private key, for UI labels.
pub fn eth_address_string_from_priv_input(input: &str) -> Result<String> {
    let mut sk_bytes = privkey_bytes_from_input(input)?;
    let sk = SigningKey::from_slice(&sk_bytes)
        .map_err(|_| anyhow!("Invalid secp256k1 secret key (out of range or zero)"))?;
    let wallet = LocalWallet::from(sk);
    sk_bytes.zeroize();
    Ok(format!("{:?}", wallet.address()))
}

/// Dynamic label for the sponsor `pendingAccountNonce` field (7702 signer EOA).
/// Friendly wording — explains what the operator should look up.
pub fn eoa_pending_account_nonce_field_label(_signer_priv_input: &str) -> String {
    "Account's next transaction number (nonce)".to_string()
}

/// Dynamic label for the sponsor intent nonce field (same signer EOA as `pendingAccountNonce`).
pub fn intent_nonce_field_label(_signer_priv_input: &str) -> String {
    "Account's next Inkan intent number (nonce)".to_string()
}

/// One-line summary "Account address (derived): 0xABC...123" suitable for
/// display directly under the relevant private-key field. Returns None when
/// the input does not parse to a valid private key (e.g., the field is empty
/// or malformed).
pub fn eth_address_summary_line(signer_priv_input: &str) -> Option<String> {
    let t = signer_priv_input.trim();
    if t.is_empty() {
        return None;
    }
    eth_address_string_from_priv_input(t)
        .ok()
        .map(|addr| format!("Account address (derived): {addr}"))
}

