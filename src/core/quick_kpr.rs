//! Quick Key Pair Replacement pipeline (pure data, no UI).

use anyhow::{anyhow, Result};
use chrono::Local;
use std::path::PathBuf;

use crate::core::hot_signer_plaintext::write_hot_signer_plaintext;
use crate::core::key_save::{emit_encrypted_one_modern, EncryptedSaveOptions};
use crate::core::keygen::{self, KeyRecord};
use crate::core::secure_write::write_secret_atomic;
use crate::core::sponsored_identity_bundle::build_key_pair_replacement_instruction_doc;

/// User-supplied inputs for the Quick KPR flow. `revokee_priv` is
/// optional — the file the user loads might contain only the pubkey.
/// The private-key fields are `Zeroizing` so every clone of this
/// struct held across the view stack wipes its key material on drop.
#[derive(Clone, Default)]
pub struct QuickKprInputs {
    pub revoker_priv: zeroize::Zeroizing<String>,
    pub revokee_priv: zeroize::Zeroizing<String>,
    pub revokee_pub: String,
    pub pending_account_nonce: u64,
    pub delegate_intent_nonce: u64,
}

/// Final filenames produced by the Quick KPR flow.
#[derive(Clone, Debug)]
pub struct QuickKeyPairReplacementResult {
    pub tx_dir: PathBuf,
    pub send_to_sponsor: PathBuf,
    /// Plaintext file when `for_everyday_signing` is true, encrypted
    /// file otherwise.
    pub new_delegatee: PathBuf,
    pub for_everyday_signing: bool,
    pub next_steps: PathBuf,
}

/// Driver. Generates a fresh new-delegatee key, builds the
/// instruction doc, writes SEND_TO_SPONSOR.json, writes the new key
/// (encrypted or plaintext), writes NEXT_STEPS.txt.
pub async fn run_quick_key_pair_replacement(
    inputs: &QuickKprInputs,
    new_delegatee: &KeyRecord,
    encrypt: bool,
    encryption_password: &str,
) -> Result<QuickKeyPairReplacementResult> {
    if inputs.revoker_priv.is_empty() {
        return Err(anyhow!("Revoker private key is missing."));
    }
    if inputs.revokee_pub.is_empty() {
        return Err(anyhow!(
            "Revokee public key is missing — the revokee file must contain at least a pubkey."
        ));
    }
    if encrypt && encryption_password.is_empty() {
        return Err(anyhow!(
            "Encryption password missing for the encrypted output path."
        ));
    }

    if !inputs.revokee_priv.is_empty() {
        let derived_pub = derive_uncompressed_pubkey_from_priv(&inputs.revokee_priv)?;
        if !pubkeys_equal(&derived_pub, &inputs.revokee_pub) {
            return Err(anyhow!(
                "Revokee file is inconsistent: its private key does not match its public key."
            ));
        }
    }

    let new_delegatee_priv = new_delegatee.privateKeyHex.clone();

    let doc = build_key_pair_replacement_instruction_doc(
        &inputs.revoker_priv,
        &inputs.revokee_priv,
        &inputs.revokee_pub,
        &new_delegatee_priv,
        inputs.pending_account_nonce,
        inputs.delegate_intent_nonce,
    )
    .await?;

    let revoker_x_only = x_only_hex_from_uncompressed_0x04(
        &derive_uncompressed_pubkey_from_priv(&inputs.revoker_priv)?,
    )?;
    let revokee_x_only = x_only_hex_from_uncompressed_0x04(&inputs.revokee_pub)?;
    let new_x_only = new_delegatee.publicKeyHexNostrFormat.as_str();
    let new_delegatee_base = replacement_filename_base(new_x_only, &revoker_x_only);

    let timestamp = Local::now().format("%Y_%m_%d_%H_%M_%S").to_string();
    let tx_dir = PathBuf::from(format!("./Inkan_Key_Pair_Replacement_Unpaid_{timestamp}"));
    crate::core::secure_write::create_secret_dir_all(&tx_dir)?;

    let send_filename = format!(
        "{}..._replaces_{}..._with_{}..._SEND_TO_SPONSOR.json",
        pubkey_prefix(&revoker_x_only),
        pubkey_prefix(&revokee_x_only),
        pubkey_prefix(new_x_only),
    );
    let send_path = tx_dir.join(send_filename);
    write_secret_atomic(&send_path, serde_json::to_string_pretty(&doc)?.as_bytes())?;

    let new_delegatee_path = if !encrypt {
        // Plaintext "use for everyday signing" file. Canonical 7-field
        // JSON payload (nickname, npub, both pubkey hex forms, nsec,
        // privkey hex, eth address) — same shape as Quick Identity's
        // hot-signer plaintext file and as the JSON inside an encrypted
        // .enc. Previously this path emitted an abbreviated 2-field
        // JSON (privkey + uncompressed pubkey only); fixed here so the
        // encrypted and unencrypted variants produce equivalent payloads.
        let path = tx_dir.join(format!("{new_delegatee_base}_USE_FOR_SIGNING.txt"));
        write_hot_signer_plaintext(&path, &new_delegatee_base, new_delegatee)?;
        path
    } else {
        let path = tx_dir.join(format!("{new_delegatee_base}_KEEP_SECRET.enc"));
        let mut password_bytes = encryption_password.as_bytes().to_vec();
        let opts = EncryptedSaveOptions {
            out_path: path
                .to_str()
                .ok_or_else(|| anyhow!("invalid output path"))?,
            nickname: &new_delegatee_base,
            password_utf8: &mut password_bytes,
            argon_t_cost: 10,
            argon_m_cost_kib: 262_144,
            argon_p_cost: 1,
            add_noise_prefix: true,
        };
        emit_encrypted_one_modern(new_delegatee, opts)?
    };

    let next_path = tx_dir.join("key_pair_replacement_NEXT_STEPS.txt");

    let result = QuickKeyPairReplacementResult {
        tx_dir,
        send_to_sponsor: send_path,
        new_delegatee: new_delegatee_path,
        for_everyday_signing: !encrypt,
        next_steps: next_path.clone(),
    };

    write_secret_atomic(&next_path, build_next_steps_file(&result).as_bytes())?;
    Ok(result)
}

/// Generate a fresh new-delegatee KeyRecord. Convenience for the
/// caller — the GUI form generates this keystroke-free at submit time.
pub fn generate_new_delegatee() -> Result<KeyRecord> {
    let mut keys = keygen::generate(1)?;
    keys.pop()
        .ok_or_else(|| anyhow!("internal: keygen::generate(1) returned no keys"))
}

fn x_only_hex_from_uncompressed_0x04(uncompressed: &str) -> Result<String> {
    let raw = uncompressed.trim().trim_start_matches("0x");
    if raw.len() != 130 {
        return Err(anyhow!(
            "uncompressed pubkey is the wrong length ({} hex chars, expected 130)",
            raw.len()
        ));
    }
    // Validate before byte-slicing: a 130-byte string containing
    // multi-byte characters would otherwise panic on the slice below.
    if !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow!("uncompressed pubkey contains non-hex characters"));
    }
    Ok(raw[2..2 + 64].to_ascii_lowercase())
}

const PUBKEY_PREFIX_LEN: usize = 8;

fn pubkey_prefix(hex: &str) -> &str {
    // See `identity_artifacts::pubkey_prefix` — boundary-safe slicing.
    hex.get(..PUBKEY_PREFIX_LEN.min(hex.len())).unwrap_or("")
}

fn replacement_filename_base(new_x_only_hex: &str, revoker_x_only_hex: &str) -> String {
    format!(
        "{}...(new_delegatee_of_{}...)",
        pubkey_prefix(new_x_only_hex),
        pubkey_prefix(revoker_x_only_hex),
    )
}

fn file_name_str(p: &std::path::Path) -> String {
    p.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

pub fn build_next_steps_file(r: &QuickKeyPairReplacementResult) -> String {
    let mut out = String::new();
    out.push_str("Your key pair replacement is ready.\n");
    out.push_str(&format!("Output folder: {}\n\n", r.tx_dir.display()));
    out.push_str("Next steps:\n\n");

    out.push_str("1. Send this file to a sponsor for fee payment.\n");
    out.push_str(&format!("     {}\n", file_name_str(&r.send_to_sponsor)));
    out.push_str(
        "     Once a sponsor broadcasts it, the replacement is live on-chain.\n\n",
    );

    if r.for_everyday_signing {
        out.push_str("2. Use this key for everyday signing.\n");
        out.push_str(&format!("     {}\n", file_name_str(&r.new_delegatee)));
        out.push_str(
            "     This file holds the new signer's private key for signing Nostr events. Load the key into a browser extension or signing tool, and keep it secret like any private key or password.\n",
        );
    } else {
        out.push_str("2. Keep this file top-secret.\n");
        out.push_str(&format!("     {}\n", file_name_str(&r.new_delegatee)));
        out.push_str(
            "     This is the encrypted private key for the new delegatee. Keep it on offline storage (e.g. a USB drive) and remember the password — you'll need it the next time you use this key.\n",
        );
    }

    out
}

pub fn derive_uncompressed_pubkey_from_priv(priv_hex_with_0x: &str) -> Result<String> {
    use ethers_signers::LocalWallet;
    use zeroize::Zeroize;

    let raw = priv_hex_with_0x.trim().trim_start_matches("0x");
    let mut bytes = hex::decode(raw).map_err(|e| anyhow!("private key hex is invalid: {e}"))?;
    if bytes.len() != 32 {
        // Scrub even the wrong-length buffer — the user could have
        // pasted truncated privkey material.
        bytes.zeroize();
        return Err(anyhow!("private key must be 32 bytes (got {})", bytes.len()));
    }
    let wallet =
        LocalWallet::from_bytes(&bytes).map_err(|e| anyhow!("invalid private key bytes: {e}"))?;
    let out = crate::core::key::uncompressed_pubkey_0x04(&wallet);
    // Scrub the hex-decoded private-key bytes before drop.
    bytes.zeroize();
    Ok(out)
}

fn pubkeys_equal(a: &str, b: &str) -> bool {
    a.trim().trim_start_matches("0x").to_ascii_lowercase()
        == b.trim().trim_start_matches("0x").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pollster::block_on;

    fn dummy_inputs() -> QuickKprInputs {
        QuickKprInputs::default()
    }

    fn dummy_key() -> KeyRecord {
        keygen::generate(1).unwrap().pop().unwrap()
    }

    #[test]
    fn missing_revoker_priv_rejected() {
        let inputs = dummy_inputs();
        let r = block_on(run_quick_key_pair_replacement(
            &inputs,
            &dummy_key(),
            false,
            "",
        ));
        let e = r.expect_err("missing revoker priv must be rejected");
        assert!(format!("{e}").contains("Revoker private key is missing"));
    }

    #[test]
    fn missing_revokee_pub_rejected() {
        let mut inputs = dummy_inputs();
        // Provide a valid revoker priv (any 32-byte hex), leave revokee
        // empty.
        let dummy = dummy_key();
        inputs.revoker_priv = dummy.privateKeyHex.clone().into();
        let r = block_on(run_quick_key_pair_replacement(
            &inputs,
            &dummy_key(),
            false,
            "",
        ));
        let e = r.expect_err("missing revokee pub must be rejected");
        assert!(format!("{e}").contains("Revokee public key is missing"));
    }

    #[test]
    fn encrypt_with_empty_password_rejected() {
        let mut inputs = dummy_inputs();
        let revoker = dummy_key();
        let revokee = dummy_key();
        inputs.revoker_priv = revoker.privateKeyHex.clone().into();
        inputs.revokee_pub = revokee.publicKeyUncompressed0x04.clone();
        let r = block_on(run_quick_key_pair_replacement(
            &inputs,
            &dummy_key(),
            true,
            "",
        ));
        let e = r.expect_err("empty password with encrypt=true must be rejected");
        assert!(format!("{e}").contains("Encryption password missing"));
    }

    #[test]
    fn revokee_priv_must_match_revokee_pub() {
        // Build inputs where revokee_priv and revokee_pub are unrelated.
        let mut inputs = dummy_inputs();
        let revoker = dummy_key();
        let revokee_a = dummy_key();
        let revokee_b = dummy_key();
        inputs.revoker_priv = revoker.privateKeyHex.clone().into();
        inputs.revokee_priv = revokee_a.privateKeyHex.clone().into();
        inputs.revokee_pub = revokee_b.publicKeyUncompressed0x04.clone();
        let r = block_on(run_quick_key_pair_replacement(
            &inputs,
            &dummy_key(),
            false,
            "",
        ));
        let e = r.expect_err("mismatched revokee priv/pub must be rejected");
        assert!(format!("{e}").contains("inconsistent"));
    }
}
