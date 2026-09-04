//! Quick Identity Setup pipeline (pure data, no UI).

use anyhow::{anyhow, Result};
use std::fs;
use std::path::PathBuf;

use crate::core::hot_signer_plaintext::build_hot_signer_plaintext_filename;
use crate::core::identity_artifacts::{
    identity_creation_unpaid_filename, sanitize_filename, validate_user_filename, DraftIdentity,
};
use crate::core::identity_writer::{write_all_identity_files, IdentityCreationOutput};
use crate::core::keygen;

/// Final filenames produced by the Quick Identity flow. Held by the
/// result view so the same filenames the user reads on screen also
/// appear in the on-disk `<name>_NEXT_STEPS.txt`.
#[derive(Clone, Debug)]
pub struct QuickIdentityResult {
    pub identity_name: String,
    pub tx_dir: PathBuf,
    pub send_to_sponsor: PathBuf,
    pub keep_top_secret: PathBuf,
    pub use_for_signing: PathBuf,
    pub next_steps: PathBuf,
}

/// Driver for the Quick Identity flow.
///
/// 1. Validates the identity name (typed-error path).
/// 2. Allocates a fresh `./<name>-Inkan-ID/` directory.
/// 3. Generates three keypairs (Master / Intermediate / Signer).
/// 4. Calls the standard write pipeline (which builds the sponsored
///    EIP-7702 delegation envelope).
/// 5. Renames artifacts to the Quick-flow user-facing filenames.
/// 6. Writes the `NEXT_STEPS.txt` summary.
pub async fn run_quick_identity(name: &str, password: &str) -> Result<QuickIdentityResult> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Identity name cannot be empty."));
    }
    validate_user_filename(trimmed).map_err(|m| anyhow!("Identity name: {m}"))?;

    let sanitized = sanitize_filename(trimmed);
    if sanitized.is_empty() {
        return Err(anyhow!(
            "Identity name has no usable characters. Please use letters, numbers, dashes, or underscores."
        ));
    }

    let tx_dir_str = format!("./{}-Inkan-ID", sanitized);
    if std::path::Path::new(&tx_dir_str).exists() {
        return Err(anyhow!(
            "A directory for this identity name already exists. Please use a different name."
        ));
    }

    // Three fresh keypairs (default chain length). The sponsored
    // EIP-7702 envelope (the only on-chain artifact this flow emits)
    // is built inside `write_all_identity_files`; nothing else needs
    // to sign with these keys here.
    let keys = keygen::generate(3)?;

    let key_dir = format!("{}/generated_private_keys", tx_dir_str);
    let draft = DraftIdentity {
        identity_name: trimmed.to_string(),
        key_records: keys,
        use_same_password: true,
        delegation_single_batch_file: true,
        argon_t_cost: 10,
        key_out_dir: key_dir,
        tx_out_dir: tx_dir_str.clone(),
    };

    write_all_identity_files(&draft, password, &IdentityCreationOutput::Unpaid).await?;

    let tx_dir = PathBuf::from(&tx_dir_str);
    let result = match finalise_quick_artifacts(&tx_dir, trimmed, &sanitized) {
        Ok(r) => r,
        Err(e) => {
            let _ = fs::remove_dir_all(&tx_dir);
            return Err(e);
        }
    };

    Ok(result)
}

fn finalise_quick_artifacts(
    tx_dir: &std::path::Path,
    identity_name: &str,
    sanitized: &str,
) -> Result<QuickIdentityResult> {
    let needs_payment = tx_dir.join(identity_creation_unpaid_filename(identity_name));
    let zip_orig = tx_dir.join(format!("{}_encrypted_key_pair_files.zip", sanitized));
    let signing_orig =
        tx_dir.join(build_hot_signer_plaintext_filename(Some("C"), identity_name));
    let readme_orig = tx_dir.join("README_next_steps.txt");

    for src in [&needs_payment, &zip_orig, &signing_orig] {
        if !src.exists() {
            return Err(anyhow!(
                "internal: expected pipeline output {} not found",
                src.display()
            ));
        }
    }

    let send_path = tx_dir.join(crate::core::identity_artifacts::quick_identity_send_to_sponsor_filename(identity_name));
    let keep_path = tx_dir.join(format!("{}_KEEP_SECRET.zip", sanitized));
    let signing_path = tx_dir.join(format!("{}_USE_FOR_SIGNING.txt", sanitized));
    let next_path = tx_dir.join(format!("{}_NEXT_STEPS.txt", sanitized));

    fs::rename(&needs_payment, &send_path)?;
    fs::rename(&zip_orig, &keep_path)?;
    fs::rename(&signing_orig, &signing_path)?;
    if readme_orig.exists() {
        fs::remove_file(&readme_orig)?;
    }

    let result = QuickIdentityResult {
        identity_name: identity_name.to_string(),
        tx_dir: tx_dir.to_path_buf(),
        send_to_sponsor: send_path,
        keep_top_secret: keep_path,
        use_for_signing: signing_path,
        next_steps: next_path.clone(),
    };

    crate::core::secure_write::write_secret_atomic(
        &next_path,
        build_next_steps_file(&result).as_bytes(),
    )?;

    Ok(result)
}

fn file_name_str(p: &std::path::Path) -> String {
    p.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

pub fn build_next_steps_file(r: &QuickIdentityResult) -> String {
    let mut out = String::new();
    out.push_str(&format!("Your \"{}\" identity is ready.\n", r.identity_name));
    out.push_str(&format!("Output folder: {}\n\n", r.tx_dir.display()));
    out.push_str("Next steps:\n\n");

    out.push_str("1. Send this file to a sponsor for fee payment.\n");
    out.push_str(&format!("     {}\n", file_name_str(&r.send_to_sponsor)));
    out.push_str("     Once a sponsor broadcasts it, your identity is live on-chain.\n\n");

    out.push_str("2. Keep this file secret — ideally on offline storage.\n");
    out.push_str(&format!("     {}\n", file_name_str(&r.keep_top_secret)));
    out.push_str(
        "     You'll need it later if you ever revoke and replace a signing key or otherwise modify this identity. Keep the file on a USB drive or other storage that's not connected to the internet. Never share it with anyone.\n\n",
    );

    out.push_str("3. Use this key for everyday signing.\n");
    out.push_str(&format!("     {}\n", file_name_str(&r.use_for_signing)));
    out.push_str(
        "     This file holds the signer's private key for signing Nostr events. Load the key into a browser extension or signing tool, and keep it secret like any private key or password.\n\n",
    );

    out.push_str("4. Remember your password.\n");
    out.push_str("     Without it, the encrypted files in the zip above are useless.\n");

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pollster::block_on;

    #[test]
    fn empty_name_rejected() {
        let r = block_on(run_quick_identity("", "pw"));
        let e = r.expect_err("empty name must be rejected");
        assert!(format!("{e}").contains("cannot be empty"));
    }

    #[test]
    fn dotdot_name_rejected() {
        let r = block_on(run_quick_identity("..", "pw"));
        let e = r.expect_err("'..' must be rejected");
        let msg = format!("{e}");
        assert!(msg.contains("'.' or '..'"), "got: {msg}");
    }

    #[test]
    fn slash_name_rejected() {
        let r = block_on(run_quick_identity("foo/bar", "pw"));
        let e = r.expect_err("name with slash must be rejected");
        let msg = format!("{e}");
        assert!(msg.contains("'/' or '\\'"), "got: {msg}");
    }
}
