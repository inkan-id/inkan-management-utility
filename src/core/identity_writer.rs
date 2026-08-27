//! Identity-bundle writing helpers — the offline write pipeline for
//! an identity-creation `DraftIdentity`:
//!
//! - Writes encrypted key files, one per key in the chain.
//! - Writes a delegation chain summary file alongside them.
//! - Zips the encrypted key files into a single bundle.
//! - Writes the unencrypted hot-signer plaintext file.
//! - Generates the per-flow README via the embedded asset template.
//! - Calls `sponsored_identity_bundle::generate_sponsored_bundle_artifacts`
//!   to emit the unpaid JSON instruction document.
//!
//! Both `IdentityCreationOutput::Unpaid` (used by the Quick flow and
//! the Build Identity sponsor branch) and
//! `IdentityCreationOutput::Paid { signed_batch }` (used by the Build
//! Identity self-pay branch) are supported.

use anyhow::{Context, Result};
use chrono::Local;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use crate::core::hot_signer_plaintext::{
    build_hot_signer_plaintext_filename, write_hot_signer_plaintext,
};
use crate::core::identity_artifacts::{
    identity_creation_paid_filename, identity_creation_unpaid_filename, index_to_label,
    sanitize_filename, DraftIdentity, PaidMode,
};
use crate::core::key_save::{emit_encrypted_one_modern, EncryptedSaveOptions};

const README_UNPAID_IDENTITY_FILES_TEMPLATE: &str =
    include_str!("../assets/README_identity_creation_needs_payment.txt");
const README_PAID_IDENTITY_FILES_TEMPLATE: &str =
    include_str!("../assets/README_identity_creation_self_paid_ready_to_broadcast.txt");

/// Substitute `{ONCHAIN_FILENAME}` / `{ZIP_FILENAME}` / `{HOT_FILENAME}`
/// in an identity-creation README template.
fn render_identity_readme(
    template: &str,
    onchain_filename: &str,
    zip_filename: &str,
    hot_filename: &str,
) -> String {
    template
        .replace("{ONCHAIN_FILENAME}", onchain_filename)
        .replace("{ZIP_FILENAME}", zip_filename)
        .replace("{HOT_FILENAME}", hot_filename)
}

/// Output mode for `write_all_identity_files`. The Quick flow and
/// the Build Identity sponsor branch use `Unpaid`; the Build Identity
/// self-pay branch supplies the signed sponsor tx batch via `Paid`.
#[derive(Clone)]
pub enum IdentityCreationOutput {
    Unpaid,
    Paid { signed_batch: Value },
}

/// Summary data returned by [`write_all_identity_files`].
#[derive(Clone)]
pub struct FinalIdentitySummaryData {
    pub identity_name: String,
    pub key_dir: String,
    pub tx_dir: String,
    pub onchain_file_label: String,

    pub master_uncompressed: String,
    pub master_nostr_hex_0x: String,
    pub master_npub: String,

    pub signer_uncompressed: String,
    pub signer_nostr_hex_0x: String,
    pub signer_npub: String,

    pub signer_priv_hex_0x: String,
    pub signer_nsec: String,

    pub all_uncompressed: Vec<String>,
    pub all_eth_addresses: Vec<String>,

    /// Path to the on-chain instruction JSON (unpaid `NEEDS_PAYMENT` or paid
    /// `READY_TO_BROADCAST`). Used by the result screen's QR-transfer
    /// affordance. The identity bundle always lands in a freshly created
    /// directory, so this is the exact written path.
    pub onchain_json_path: std::path::PathBuf,
    /// Path to the unencrypted hot-signer `.txt` (the leaf signing key).
    pub hot_signer_path: std::path::PathBuf,

    /// Non-fatal warning surfaced from the sponsored-bundle generator
    /// (e.g. the unpaid instruction JSON failed to render). The keys
    /// themselves are still written; the result screen renders this
    /// string in an error banner so the user knows the bundle is
    /// incomplete and what the failure mode was.
    pub warning: Option<String>,
}

fn build_key_pair_nickname(identity_name: &str, idx: usize, _total: usize) -> String {
    let label = index_to_label(idx);
    format!("{}_{}", identity_name, label)
}

fn planned_key_filename_for_index(draft: &DraftIdentity, idx: usize) -> String {
    let n = draft.key_records.len();
    let label = index_to_label(idx);
    let nick_sanitized = sanitize_filename(&draft.identity_name);
    let ext = "enc";

    let suffix = if idx + 1 == n {
        "HOT_PRIVKEY_FOR_SIGNING_KEEP_PROTECTED"
    } else {
        "COLD_STORAGE_PRIVKEY_KEEP_AIRGAPPED"
    };

    if idx == 0 {
        format!("{}_{}_Master_{}.{}", label, nick_sanitized, suffix, ext)
    } else if idx + 1 == n {
        format!("{}_{}_Signer_{}.{}", label, nick_sanitized, suffix, ext)
    } else {
        format!(
            "{}_{}_Intermediate_{}.{}",
            label, nick_sanitized, suffix, ext
        )
    }
}

fn build_delegation_chain_summary(draft: &DraftIdentity) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let identity = &draft.identity_name;
    let keys = &draft.key_records;
    let n = keys.len();

    if n == 0 {
        return out;
    }
    let master = &keys[0];

    let thin = "------------------------------------------------------------";

    writeln!(out, "============================================================").ok();
    writeln!(out, "           Inkan Identity Delegation Chain Summary          ").ok();
    writeln!(out, "============================================================").ok();
    writeln!(out).ok();

    writeln!(out, "{}", thin).ok();
    writeln!(out, "Identity name : {}", identity).ok();
    writeln!(out, "{}", thin).ok();
    writeln!(out).ok();

    let master_label = index_to_label(0);
    writeln!(
        out,
        "Identity \"{}\" is represented by Master PubKey {}:",
        identity, master_label
    )
    .ok();
    writeln!(out).ok();
    writeln!(out, "  Uncompressed:  {}", master.publicKeyUncompressed0x04).ok();
    writeln!(out, "  Hex (32-Byte): 0x{}", master.publicKeyHexNostrFormat).ok();
    writeln!(out, "  Bech32 (npub): {}", master.npub).ok();
    writeln!(out).ok();

    writeln!(out, "{}", thin).ok();
    writeln!(out).ok();

    writeln!(
        out,
        "Identity \"{}\" has delegated signing authority as follows:",
        identity
    )
    .ok();
    writeln!(out).ok();

    writeln!(out, "Delegation chain overview:").ok();
    writeln!(out).ok();

    write!(out, "  ").ok();
    for i in 0..n {
        let label = index_to_label(i);
        let role = if i == 0 {
            "Master"
        } else if i + 1 == n {
            "Signer"
        } else {
            "Intermediate"
        };

        if i > 0 {
            write!(out, "  ──>  ").ok();
        }
        write!(out, "{} ({})", label, role).ok();
    }
    writeln!(out).ok();
    writeln!(out).ok();

    writeln!(out, "{}", thin).ok();
    writeln!(out).ok();

    writeln!(out, "Detailed delegation path:").ok();
    writeln!(out).ok();

    for i in 0..n {
        let label = index_to_label(i);
        let role = if i == 0 {
            "Master PubKey"
        } else if i + 1 == n {
            "Signer PubKey"
        } else {
            "Intermediate PubKey"
        };

        let k = &keys[i];

        writeln!(out, "{} {}:", role, label).ok();
        writeln!(out, "  Uncompressed:  {}", k.publicKeyUncompressed0x04).ok();
        writeln!(out, "  Hex (32-Byte): 0x{}", k.publicKeyHexNostrFormat).ok();
        writeln!(out, "  Bech32 (npub): {}", k.npub).ok();

        if i + 1 < n {
            writeln!(out).ok();
            writeln!(out, "      │").ok();
            writeln!(out, "      └── delegates to").ok();
            writeln!(out).ok();
        } else {
            writeln!(out).ok();
        }
    }

    writeln!(out, "============================================================").ok();

    out
}

fn build_key_zip_filename(identity_name: &str) -> String {
    format!(
        "{}_encrypted_key_pair_files.zip",
        sanitize_filename(identity_name)
    )
}

fn zip_directory_files(source_dir: &std::path::Path, zip_path: &std::path::Path) -> Result<()> {
    // Build the zip in memory, then route through `write_secret_atomic`
    // so the on-disk file lands with mode 0o600 (not umask), is fsync-ed,
    // and is atomically renamed (no clobber, no symlink-follow).
    use std::io::Cursor;
    let buf: Vec<u8> = Vec::new();
    let mut zip = zip::ZipWriter::new(Cursor::new(buf));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    for entry in fs::read_dir(source_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
            anyhow::anyhow!("invalid utf-8 file name in {}", source_dir.display())
        })?;
        zip.start_file(file_name, options)?;
        let bytes = fs::read(&path)?;
        zip.write_all(&bytes)?;
    }
    let cursor = zip.finish()?;
    crate::core::secure_write::write_secret_atomic(zip_path, &cursor.into_inner())
        .with_context(|| format!("writing {}", zip_path.display()))?;
    Ok(())
}

/// Per-key-password version of the writer. `passwords.len()` must
/// equal `draft.key_records.len()`.
pub async fn write_all_identity_files_with_passwords(
    draft: &DraftIdentity,
    passwords: &[zeroize::Zeroizing<String>],
    output: &IdentityCreationOutput,
) -> Result<FinalIdentitySummaryData> {
    if passwords.len() != draft.key_records.len() {
        return Err(anyhow::anyhow!(
            "internal error: passwords length does not match number of key records"
        ));
    }

    let key_dir = PathBuf::from(&draft.key_out_dir);
    let tx_dir = PathBuf::from(&draft.tx_out_dir);

    // Create both directories with strict (mkdir(2)-backed) semantics
    // so an attacker who raced into the user-picked parent dir between
    // `populate_dirs`' existence check and this writer can't have
    // pre-prepared the bundle directory with looser permissions. Order
    // matters: tx_dir is created first (its parent is the user-picked
    // dir, which exists by precondition); then key_dir (its parent is
    // tx_dir, which we just created). Either call fails atomically
    // with EEXIST if anything is at the path.
    crate::core::secure_write::create_secret_dir_strict(&tx_dir)?;
    crate::core::secure_write::create_secret_dir_strict(&key_dir)?;

    // The guard cleans up the WHOLE bundle (tx_dir, which contains
    // key_dir + everything else) on Drop unless explicitly disarmed.
    // Tracking tx_dir collapses any partial-failure case in the
    // strict-create sequence to "bundle is all-or-nothing on disk".
    struct StagingDirGuard {
        path: PathBuf,
        disarmed: bool,
    }
    impl StagingDirGuard {
        fn disarm(&mut self) {
            self.disarmed = true;
        }
    }
    impl Drop for StagingDirGuard {
        fn drop(&mut self) {
            if !self.disarmed {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }
    let mut staging_guard = StagingDirGuard {
        path: tx_dir.clone(),
        disarmed: false,
    };

    // Non-fatal warning accumulated during writing (currently only the
    // sponsored-bundle-generation path uses this — keys are still
    // written even if the instruction JSON can't be rendered).
    let mut warning: Option<String> = None;

    let zip_filename = build_key_zip_filename(&draft.identity_name);
    let signer_label = index_to_label(draft.key_records.len() - 1);
    let hot_filename =
        build_hot_signer_plaintext_filename(Some(&signer_label), &draft.identity_name);

    let onchain_json_path: std::path::PathBuf = match output {
        IdentityCreationOutput::Unpaid => {
            let onchain_filename = identity_creation_unpaid_filename(&draft.identity_name);
            let readme_body = render_identity_readme(
                README_UNPAID_IDENTITY_FILES_TEMPLATE,
                &onchain_filename,
                &zip_filename,
                &hot_filename,
            );
            let tx_readme_path =
                crate::core::util::unique_path(&tx_dir.join("README_next_steps.txt"))?;
            crate::core::secure_write::write_secret_atomic(
                &tx_readme_path,
                readme_body.as_bytes(),
            )?;

            if let Err(e) =
                crate::core::sponsored_identity_bundle::generate_sponsored_bundle_artifacts(draft)
                    .await
            {
                // Non-fatal: the keys themselves were written above and
                // a sponsor-payment-needed README was emitted next to
                // them. Surface the failure through the result-screen
                // warning banner instead of stderr (which on the
                // Windows GUI build would land in nowhere visible, and
                // on Linux would land in whatever terminal launched
                // the AppImage — a leak channel either way).
                warning = Some(format!(
                    "Could not generate the on-chain instruction envelope: {e:#}"
                ));
            }
            tx_dir.join(&onchain_filename)
        }
        IdentityCreationOutput::Paid { signed_batch } => {
            // Use the prefixed helper so the self-pay branch's
            // filename includes `<sanitized_identity_name>_` like
            // the sponsor branch's already does. Closes the
            // asymmetry that previously made it impossible to keep
            // multiple self-paid identities side-by-side in one
            // directory without `(1)`, `(2)` disambiguation.
            let onchain_filename =
                identity_creation_paid_filename(&draft.identity_name, PaidMode::SelfPaid);
            let readme_body = render_identity_readme(
                README_PAID_IDENTITY_FILES_TEMPLATE,
                &onchain_filename,
                &zip_filename,
                &hot_filename,
            );
            let tx_readme_path =
                crate::core::util::unique_path(&tx_dir.join("README_next_steps.txt"))?;
            crate::core::secure_write::write_secret_atomic(
                &tx_readme_path,
                readme_body.as_bytes(),
            )?;

            // Write the signed sponsor tx batch as the on-chain JSON.
            let onchain_path =
                crate::core::util::unique_path(&tx_dir.join(&onchain_filename))?;
            crate::core::secure_write::write_secret_atomic(
                &onchain_path,
                serde_json::to_string_pretty(signed_batch)?.as_bytes(),
            )?;
            onchain_path
        }
    };

    let n = draft.key_records.len();

    for (i, rec) in draft.key_records.iter().enumerate() {
        let fname = planned_key_filename_for_index(draft, i);
        let path = key_dir.join(fname);

        let key_nickname = build_key_pair_nickname(&draft.identity_name, i, n);
        let mut pwd_bytes = passwords[i].as_bytes().to_vec();

        let opts = EncryptedSaveOptions {
            out_path: path
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("invalid output path"))?,
            nickname: &key_nickname,
            password_utf8: &mut pwd_bytes,
            argon_t_cost: draft.argon_t_cost,
            argon_m_cost_kib: 262_144,
            argon_p_cost: 1,
            add_noise_prefix: true,
        };
        emit_encrypted_one_modern(rec, opts)?;
    }

    let ts = Local::now().format("%Y-%m-%d_%H-%M-%S").to_string();
    let chain_filename = format!(
        "zz_{}_delegation_chain_created_{}.txt",
        sanitize_filename(&draft.identity_name),
        ts
    );
    let chain_path = key_dir.join(chain_filename);
    crate::core::secure_write::write_secret_atomic(
        &chain_path,
        build_delegation_chain_summary(draft).as_bytes(),
    )?;

    let key_zip_path =
        crate::core::util::unique_path(&tx_dir.join(build_key_zip_filename(&draft.identity_name)))?;
    zip_directory_files(&key_dir, &key_zip_path)?;
    fs::remove_dir_all(&key_dir)?;
    staging_guard.disarm();

    let signer = &draft.key_records[n - 1];
    let signer_nickname = build_key_pair_nickname(&draft.identity_name, n - 1, n);
    let hot_path = crate::core::util::unique_path(&tx_dir.join(
        build_hot_signer_plaintext_filename(Some(&signer_label), &draft.identity_name),
    ))?;
    write_hot_signer_plaintext(&hot_path, &signer_nickname, signer)?;

    let master = &draft.key_records[0];

    let all_uncompressed: Vec<String> = draft
        .key_records
        .iter()
        .map(|k| k.publicKeyUncompressed0x04.clone())
        .collect();

    let all_eth_addresses: Vec<String> = draft
        .key_records
        .iter()
        .map(|k| k.address.clone())
        .collect();

    let onchain_file_label = match output {
        IdentityCreationOutput::Unpaid => "on-chain identity creation instruction envelope",
        IdentityCreationOutput::Paid { .. } => {
            "ready-to-broadcast on-chain identity creation file"
        }
    }
    .to_string();

    Ok(FinalIdentitySummaryData {
        identity_name: draft.identity_name.clone(),
        key_dir: draft.tx_out_dir.clone(),
        tx_dir: draft.tx_out_dir.clone(),
        onchain_file_label,

        master_uncompressed: master.publicKeyUncompressed0x04.clone(),
        master_nostr_hex_0x: format!("0x{}", master.publicKeyHexNostrFormat),
        master_npub: master.npub.clone(),

        signer_uncompressed: signer.publicKeyUncompressed0x04.clone(),
        signer_nostr_hex_0x: format!("0x{}", signer.publicKeyHexNostrFormat),
        signer_npub: signer.npub.clone(),

        signer_priv_hex_0x: signer.privateKeyHex.clone(),
        signer_nsec: signer.nsec.clone(),

        all_uncompressed,
        all_eth_addresses,
        onchain_json_path,
        hot_signer_path: hot_path.clone(),
        warning,
    })
}

/// Same-password-for-all variant.
pub async fn write_all_identity_files(
    draft: &DraftIdentity,
    password: &str,
    output: &IdentityCreationOutput,
) -> Result<FinalIdentitySummaryData> {
    let n = draft.key_records.len();
    let passwords: Vec<zeroize::Zeroizing<String>> =
        std::iter::repeat_with(|| zeroize::Zeroizing::new(password.to_string()))
            .take(n)
            .collect();
    write_all_identity_files_with_passwords(draft, &passwords, output)
        .await
        .context("write_all_identity_files")
}
