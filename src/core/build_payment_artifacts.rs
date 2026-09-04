//! Shared write helpers for the standalone Build-* flows (Build
//! Delegation, Build Revocation, Build Re-delegation, Build Permanent
//! Invalidation, and Build Inkan Identity when used outside the Quick
//! pipeline).
//!
//! After a Build flow has assembled an instruction document in
//! memory, the GUI's payment-choice screen calls one of these to
//! drop the JSON + a paired `README_next_steps.txt` into the user's
//! chosen output directory.

use anyhow::{Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::core::identity_artifacts::{
    delegation_paid_filename, delegation_unpaid_filename, identity_creation_paid_filename,
    identity_creation_unpaid_filename, permanent_invalidation_paid_filename,
    permanent_invalidation_unpaid_filename, redelegation_paid_filename,
    redelegation_unpaid_filename, revocation_paid_filename, revocation_unpaid_filename,
    x_only_hex_from_uncompressed_0x04, PaidMode,
};
use crate::core::abi::load_abi;
use crate::core::decoder::decode_calldata_to_json;
use crate::core::secure_write::write_secret_atomic;
use crate::core::types::DecodedOne;
use crate::core::util::unique_path;

const README_DELEGATION_READY_TO_BROADCAST: &str =
    include_str!("../assets/README_delegation_ready_to_broadcast.txt");
const README_REVOCATION_READY_TO_BROADCAST: &str =
    include_str!("../assets/README_revocation_ready_to_broadcast.txt");
const README_REDELEGATION_READY_TO_BROADCAST: &str =
    include_str!("../assets/README_redelegation_ready_to_broadcast.txt");
const README_PI_READY_TO_BROADCAST: &str =
    include_str!("../assets/README_permanent_invalidation_ready_to_broadcast.txt");
// Identity creation has two distinct paid-side READMEs because the
// Build self-pay branch writes the keys alongside (so the README
// includes a "How to handle key files" section, plus {ZIP_FILENAME}
// and {HOT_FILENAME} placeholders that `render_identity_readme`
// substitutes), while the Pay-for-On-Chain-Deployment flow only
// writes the signed transactions (no keys alongside, so a shorter
// template without the key-handling section is used).
const README_IDENTITY_CREATION_SPONSOR_PAID_READY_TO_BROADCAST: &str =
    include_str!("../assets/README_identity_creation_sponsor_paid_ready_to_broadcast.txt");

/// Configuration shared across the payment-choice / pay-now screens
/// for one Build-* operation. The `unpaid_*` strings are used when
/// the user picks "Have a sponsor pay"; the `paid_*` strings are
/// used when the user picks "Pay now" and the signed batch is
/// written.
#[derive(Clone)]
pub struct BuildOpConfig {
    /// Short label like "Permanent invalidation" / "Delegation" —
    /// used in screen headers when the payment-choice / unpaid-result
    /// screens want to mention the operation name.
    pub op_label: String,
    /// The in-memory instruction document. Same shape as the unpaid
    /// JSON file the existing Pay-for-On-Chain-Deployment menu
    /// accepts as input.
    pub doc: Value,
    /// Filename for the unpaid intent (used on the sponsor branch).
    /// Computed by the calling form via the helpers in
    /// `core/identity_artifacts.rs` so the filename embeds the
    /// 8-char x-only pubkey prefixes of the keys involved in the
    /// operation. Owned `String` (not `&'static str`) because the
    /// content depends on which keys the user loaded.
    pub unpaid_filename: String,
    /// Filename for the signed sponsor tx batch (used on the pay-now
    /// branch). Same construction notes as `unpaid_filename`.
    pub paid_filename: String,
    /// `README_next_steps.txt` body for the sponsor branch. The body
    /// may contain the `{ONCHAIN_FILENAME}` placeholder, which is
    /// substituted with `unpaid_filename` by `write_unpaid_artifacts`.
    pub unpaid_readme: &'static str,
    /// `README_next_steps.txt` body for the pay-now branch. Same
    /// substitution rule, against `paid_filename`.
    pub paid_readme: &'static str,
    /// Subfolder base name for the sponsor / unpaid branch — the
    /// writer creates `<unpaid_folder_basename>_<YYYY_MM_DD_HH_MM_SS>`
    /// inside the user-picked parent directory and drops both the
    /// instruction envelope JSON and README into that subfolder.
    /// Example: `"Inkan_Build_Delegation_Unpaid"`.
    pub unpaid_folder_basename: String,
    /// Subfolder base name for the pay-now branch. Same shape as
    /// `unpaid_folder_basename`. Build self-pay sets it to
    /// `"Inkan_Build_<Op>_Self_Paid"`; the Pay-for-On-Chain-Deployment
    /// reconstructor sets it to `"Inkan_Pay_For_On_Chain_Deployment"`
    /// regardless of envelope kind.
    pub paid_folder_basename: String,
}

/// Substitute the `{ONCHAIN_FILENAME}` placeholder in a `README_*.txt`
/// asset body with the live filename of the JSON being written. The
/// `Build-*` asset READMEs use this placeholder so a user opening the
/// README next to the JSON sees the actual filename they're looking
/// for. Used by both the production writers below and the test-only
/// `write_*_instruction_artifacts` helpers in
/// `sponsored_identity_bundle.rs`.
pub fn render_op_readme(template: &str, onchain_filename: &str) -> String {
    template.replace("{ONCHAIN_FILENAME}", onchain_filename)
}

/// Build a timestamped subfolder name from a basename. The timestamp
/// uses underscores throughout (`YYYY_MM_DD_HH_MM_SS`) to match the
/// pattern Quick KPR has used since the first GUI release.
fn timestamped_subfolder_name(basename: &str) -> String {
    let ts = chrono::Local::now()
        .format("%Y_%m_%d_%H_%M_%S")
        .to_string();
    format!("{basename}_{ts}")
}

/// Write the unpaid instruction envelope + the sponsor-branch README
/// into a fresh timestamped subfolder under `out_parent`. The
/// subfolder is named `<unpaid_folder_basename>_<YYYY_MM_DD_HH_MM_SS>`
/// (e.g. `Inkan_Build_Delegation_Unpaid_2026_05_11_14_30_45`).
/// Returns the JSON file's path. Files are `unique_path`-protected
/// inside the subfolder, though collisions are essentially impossible
/// since every run gets its own freshly-created folder.
pub fn write_unpaid_artifacts(out_parent: &Path, config: &BuildOpConfig) -> Result<PathBuf> {
    let subfolder = unique_path(
        &out_parent.join(timestamped_subfolder_name(&config.unpaid_folder_basename)),
    )?;
    crate::core::secure_write::create_secret_dir_strict(&subfolder)
        .with_context(|| format!("create {}", subfolder.display()))?;
    let path = unique_path(&subfolder.join(&config.unpaid_filename))?;
    write_secret_atomic(&path, serde_json::to_string_pretty(&config.doc)?.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let readme = unique_path(&subfolder.join("README_next_steps.txt"))?;
    let readme_body = render_op_readme(config.unpaid_readme, &config.unpaid_filename);
    write_secret_atomic(&readme, readme_body.as_bytes())
        .with_context(|| format!("write {}", readme.display()))?;
    Ok(path)
}

/// Reconstruct a `BuildOpConfig` from a Build-emitted instruction
/// envelope so the standalone Pay-for-On-Chain-Deployment flow can
/// produce a self-describing `*_SPONSOR_PAID_READY_TO_BROADCAST.json`
/// instead of falling back to the timestamped batch filename.
///
/// Returns `None` when the envelope's `kind` is unknown or when the
/// expected pubkey fields can't be extracted — the caller then routes
/// to the generic timestamped writer.
///
/// `unpaid_filename`/`unpaid_readme` aren't read on the Pay path but
/// are populated for symmetry with the Build-side construction.
pub fn op_config_for_pay_from_envelope(env: &Value) -> Option<BuildOpConfig> {
    let kind = env.get("kind")?.as_str()?;

    let to_x = |s: &str| x_only_hex_from_uncompressed_0x04(s).ok();
    // SECURITY: derive the operation's participants by re-decoding the
    // SIGNED bytes in `calldata.raw` — never by reading the envelope's
    // self-declared `calldata.decoded` JSON. The offline verifier binds
    // `raw` to the user's signatures and checks the decoded FUNCTION
    // NAME against metadata.operation, but nothing binds `decoded`'s
    // field values to `raw`; a hostile counterparty could otherwise put
    // truthful bytes in `raw` (which is what actually gets funded
    // on-chain) while `decoded` names different pubkeys — and the
    // filenames built below are the sponsor's only statement of WHOSE
    // operation they paid for. Re-decoding is behavior-identical for
    // honest envelopes: the producer generates `decoded` with this same
    // `decode_calldata_to_json` on these same bytes
    // (sponsored_identity_bundle.rs). Any decode failure — or a decode
    // whose shape doesn't match the envelope kind — returns None, which
    // the pay flow treats as a refusal.
    let decode_first_step_raw = || -> Option<(Option<DecodedOne>, Option<DecodedOne>)> {
        let raw = env
            .get("steps")?
            .as_array()?
            .first()?
            .get("calldata")?
            .get("raw")?
            .as_str()?;
        let bytes = hex::decode(raw.strip_prefix("0x")?).ok()?;
        let abi = load_abi().ok()?;
        let (_func_name, first, second) = decode_calldata_to_json(&abi, &bytes).ok()?;
        Some((first, second))
    };

    match kind {
        "inkan_sponsored_identity_creation_file_v1" => {
            let name = env.get("identityName")?.as_str()?;
            Some(BuildOpConfig {
                op_label: "Identity creation".into(),
                doc: env.clone(),
                unpaid_filename: identity_creation_unpaid_filename(name),
                paid_filename: identity_creation_paid_filename(name, PaidMode::SponsorPaid),
                unpaid_readme: "",
                paid_readme: README_IDENTITY_CREATION_SPONSOR_PAID_READY_TO_BROADCAST,
                unpaid_folder_basename: String::new(),
                paid_folder_basename: PAY_FLOW_FOLDER_BASENAME.into(),
            })
        }
        "inkan_sponsored_delegation_file_v1" => {
            let d = match decode_first_step_raw()? {
                (Some(DecodedOne::Delegation(d)), None) => d,
                _ => return None,
            };
            let dx = to_x(&d.delegatorPubkey)?;
            let ex = to_x(&d.delegateePubkey)?;
            Some(BuildOpConfig {
                op_label: "Delegation".into(),
                doc: env.clone(),
                unpaid_filename: delegation_unpaid_filename(&dx, &ex),
                paid_filename: delegation_paid_filename(&dx, &ex, PaidMode::SponsorPaid),
                unpaid_readme: "",
                paid_readme: README_DELEGATION_READY_TO_BROADCAST,
                unpaid_folder_basename: String::new(),
                paid_folder_basename: PAY_FLOW_FOLDER_BASENAME.into(),
            })
        }
        "inkan_sponsored_revocation_file_v1" => {
            let r = match decode_first_step_raw()? {
                (Some(DecodedOne::Revocation(r)), None) => r,
                _ => return None,
            };
            let rx = to_x(&r.revokerPubkey)?;
            let ex = to_x(&r.revokeePubkey)?;
            Some(BuildOpConfig {
                op_label: "Revocation".into(),
                doc: env.clone(),
                unpaid_filename: revocation_unpaid_filename(&rx, &ex),
                paid_filename: revocation_paid_filename(&rx, &ex, PaidMode::SponsorPaid),
                unpaid_readme: "",
                paid_readme: README_REVOCATION_READY_TO_BROADCAST,
                unpaid_folder_basename: String::new(),
                paid_folder_basename: PAY_FLOW_FOLDER_BASENAME.into(),
            })
        }
        "inkan_sponsored_redelegation_file_v1" => {
            // The combo decode returns (delegation, revocation) in that
            // order — see `decode_calldata_to_json`.
            let (d, r) = match decode_first_step_raw()? {
                (Some(DecodedOne::Delegation(d)), Some(DecodedOne::Revocation(r))) => (d, r),
                _ => return None,
            };
            let rx = to_x(&r.revokerPubkey)?;
            let ex = to_x(&r.revokeePubkey)?;
            let nx = to_x(&d.delegateePubkey)?;
            Some(BuildOpConfig {
                op_label: "Re-delegation".into(),
                doc: env.clone(),
                unpaid_filename: redelegation_unpaid_filename(&rx, &ex, &nx),
                paid_filename: redelegation_paid_filename(&rx, &ex, &nx, PaidMode::SponsorPaid),
                unpaid_readme: "",
                paid_readme: README_REDELEGATION_READY_TO_BROADCAST,
                unpaid_folder_basename: String::new(),
                paid_folder_basename: PAY_FLOW_FOLDER_BASENAME.into(),
            })
        }
        "inkan_sponsored_permanent_invalidation_file_v1" => {
            let inv = match decode_first_step_raw()? {
                (Some(DecodedOne::Invalidation(inv)), None) => inv,
                _ => return None,
            };
            let kx = to_x(&inv.invalidatedPubkey)?;
            Some(BuildOpConfig {
                op_label: "Permanent invalidation".into(),
                doc: env.clone(),
                unpaid_filename: permanent_invalidation_unpaid_filename(&kx),
                paid_filename: permanent_invalidation_paid_filename(&kx, PaidMode::SponsorPaid),
                unpaid_readme: "",
                paid_readme: README_PI_READY_TO_BROADCAST,
                unpaid_folder_basename: String::new(),
                paid_folder_basename: PAY_FLOW_FOLDER_BASENAME.into(),
            })
        }
        _ => None,
    }
}

/// Folder basename for the Pay-for-On-Chain-Deployment flow. The
/// envelope kind doesn't affect the folder name — only the JSON
/// filename inside it varies.
const PAY_FLOW_FOLDER_BASENAME: &str = "Inkan_Pay_For_On_Chain_Deployment";

/// Write the signed sponsor tx batch + the pay-now-branch README
/// into a fresh timestamped subfolder under `out_parent`. The
/// subfolder is named `<paid_folder_basename>_<YYYY_MM_DD_HH_MM_SS>`
/// (e.g. `Inkan_Build_Delegation_Self_Paid_2026_05_11_14_30_45` for
/// the Build self-pay branch or `Inkan_Pay_For_On_Chain_Deployment_…`
/// for the Pay flow).
pub fn write_paid_artifacts(
    out_parent: &Path,
    config: &BuildOpConfig,
    batch: &Value,
) -> Result<PathBuf> {
    let subfolder = unique_path(
        &out_parent.join(timestamped_subfolder_name(&config.paid_folder_basename)),
    )?;
    crate::core::secure_write::create_secret_dir_strict(&subfolder)
        .with_context(|| format!("create {}", subfolder.display()))?;
    let path = unique_path(&subfolder.join(&config.paid_filename))?;
    write_secret_atomic(&path, serde_json::to_string_pretty(batch)?.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    let readme = unique_path(&subfolder.join("README_next_steps.txt"))?;
    let readme_body = render_op_readme(config.paid_readme, &config.paid_filename);
    write_secret_atomic(&readme, readme_body.as_bytes())
        .with_context(|| format!("write {}", readme.display()))?;
    Ok(path)
}
