//! Pure-data helpers used by the identity-creation flows. The validate
//! / sanitize functions and the `DraftIdentity` shape are shared
//! across Build-Identity and Quick-Identity.

use crate::core::keygen::KeyRecord;

/// Input envelope to `passwords::write_all_identity_files` (and to the
/// sponsor-bundle builder).
#[derive(Clone)]
pub struct DraftIdentity {
    pub identity_name: String,
    pub key_records: Vec<KeyRecord>,
    pub use_same_password: bool,
    /// Sponsor flow always uses `true`.
    pub delegation_single_batch_file: bool,
    pub argon_t_cost: u32,
    pub key_out_dir: String,
    pub tx_out_dir: String,
}

/// Surface a human-readable error if the user-typed name would be a
/// path-traversal vector (`.`, `..`) or contains a path separator.
/// Form submit handlers should call this BEFORE [`sanitize_filename`].
pub fn validate_user_filename(name: &str) -> Result<(), &'static str> {
    let trimmed = name.trim();
    if trimmed == "." || trimmed == ".." {
        return Err("Name cannot be '.' or '..'.");
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err("Name cannot contain '/' or '\\'.");
    }
    Ok(())
}

/// Strip everything that's not ASCII alphanumeric / dash / underscore
/// / dot. Whitespace becomes underscore. If the result is empty or
/// reduces to `.` / `..`, fall back to a literal `inkan_identity`.
/// Defense-in-depth backstop for inputs that pass the typed validation
/// path; called second.
pub fn sanitize_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push('_');
        }
    }
    if out.is_empty()
        || out == "."
        || out == ".."
        || out.contains('/')
        || out.contains('\\')
    {
        return "inkan_identity".to_string();
    }
    out
}

// ─── Self-describing JSON-output filename helpers ────────────────────
//
// Every Build-* and Quick-* flow that emits a JSON file uses one of
// the helpers below. Two naming families:
//
// 1. Identity-creation flows are name-prefixed (the user picks an
//    identity name, so use it):
//      `<sanitized_name>_identity_creation_<STATE>.json`
//
// 2. Operations on existing keys (delegation / revocation /
//    re-delegation / permanent-invalidation) use 8-character x-only
//    pubkey prefixes joined by an active verb so the filename
//    records who the operation is between:
//      `<delegator>..._delegates_to_<delegatee>..._<STATE>.json`
//      `<revoker>..._revokes_<revokee>..._<STATE>.json`
//      `<revoker>..._replaces_<revokee>..._with_<new>..._<STATE>.json`
//      `<key>..._permanently_invalidates_self_<STATE>.json`
//
// `<STATE>` is one of:
//   `SEND_TO_SPONSOR`     — Quick-flow user-friendly banner
//   `NEEDS_PAYMENT`       — Build-* sponsor branch
//   `READY_TO_BROADCAST`  — Build-* self-pay branch (and the
//                           Pay-for-On-Chain-Deployment standalone
//                           branch when its loaded envelope was
//                           produced by a Build-* flow)
//
// The pubkey-prefix and JSON-state suffixes are stable across flows.

/// Length of the hex pubkey prefix used in self-describing
/// filenames. 8 hex chars = 32 bits of entropy — collision-resistant
/// for any realistic per-user filename set, and short enough that
/// the resulting filenames stay readable.
pub const PUBKEY_PREFIX_LEN: usize = 8;

/// First `PUBKEY_PREFIX_LEN` hex characters of a hex string.
pub fn pubkey_prefix(hex: &str) -> &str {
    // Byte-indexed slicing panics if the index lands inside a
    // multi-byte character; legitimate inputs are ASCII hex, so fall
    // back to an empty prefix on anything else instead of crashing.
    hex.get(..PUBKEY_PREFIX_LEN.min(hex.len())).unwrap_or("")
}

/// Convert an uncompressed `0x04 || X || Y` pubkey hex (130 hex
/// characters, with or without the `0x` prefix) to its x-only hex
/// form (64 hex chars, lowercase). Returns the same value Quick
/// flows use to derive their filename prefixes.
pub fn x_only_hex_from_uncompressed_0x04(uncompressed_0x04_hex: &str) -> Result<String, String> {
    let raw = uncompressed_0x04_hex
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    if raw.len() != 130 {
        return Err(format!(
            "uncompressed pubkey is the wrong length ({} hex chars, expected 130)",
            raw.len()
        ));
    }
    // Validate before byte-slicing: a 130-byte string containing
    // multi-byte characters would otherwise panic on the slice below.
    if !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("uncompressed pubkey contains non-hex characters".to_string());
    }
    Ok(raw[2..2 + 64].to_ascii_lowercase())
}

// Quick Identity setup — the only user-friendly variant. Renamed
// after the underlying writer (which uses the canonical NEEDS_PAYMENT
// suffix) finishes; see `quick_identity::finalise_quick_artifacts`.
pub fn quick_identity_send_to_sponsor_filename(identity_name: &str) -> String {
    format!(
        "{}_identity_creation_SEND_TO_SPONSOR.json",
        sanitize_filename(identity_name)
    )
}

/// Distinguishes the two paid-side production paths so the filename
/// records who covered the gas: the user themselves (Build flow's
/// "Pay now" branch) or a sponsor (Pay-for-On-Chain-Deployment flow
/// loading a Build-emitted envelope).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaidMode {
    SelfPaid,
    SponsorPaid,
}

impl PaidMode {
    fn token(self) -> &'static str {
        match self {
            PaidMode::SelfPaid => "SELF_PAID",
            PaidMode::SponsorPaid => "SPONSOR_PAID",
        }
    }
}

/// `<sanitized>_identity_creation_NEEDS_PAYMENT.json`
pub fn identity_creation_unpaid_filename(identity_name: &str) -> String {
    format!(
        "{}_identity_creation_NEEDS_PAYMENT.json",
        sanitize_filename(identity_name)
    )
}

/// `<sanitized>_identity_creation_<SELF|SPONSOR>_PAID_READY_TO_BROADCAST.json`
pub fn identity_creation_paid_filename(identity_name: &str, mode: PaidMode) -> String {
    format!(
        "{}_identity_creation_{}_READY_TO_BROADCAST.json",
        sanitize_filename(identity_name),
        mode.token(),
    )
}

/// `<delegator>..._delegates_to_<delegatee>..._NEEDS_PAYMENT.json`
pub fn delegation_unpaid_filename(delegator_x_only: &str, delegatee_x_only: &str) -> String {
    format!(
        "{}..._delegates_to_{}..._NEEDS_PAYMENT.json",
        pubkey_prefix(delegator_x_only),
        pubkey_prefix(delegatee_x_only),
    )
}

/// `<delegator>..._delegates_to_<delegatee>..._<SELF|SPONSOR>_PAID_READY_TO_BROADCAST.json`
pub fn delegation_paid_filename(
    delegator_x_only: &str,
    delegatee_x_only: &str,
    mode: PaidMode,
) -> String {
    format!(
        "{}..._delegates_to_{}..._{}_READY_TO_BROADCAST.json",
        pubkey_prefix(delegator_x_only),
        pubkey_prefix(delegatee_x_only),
        mode.token(),
    )
}

/// `<revoker>..._revokes_<revokee>..._NEEDS_PAYMENT.json`
pub fn revocation_unpaid_filename(revoker_x_only: &str, revokee_x_only: &str) -> String {
    format!(
        "{}..._revokes_{}..._NEEDS_PAYMENT.json",
        pubkey_prefix(revoker_x_only),
        pubkey_prefix(revokee_x_only),
    )
}

/// `<revoker>..._revokes_<revokee>..._<SELF|SPONSOR>_PAID_READY_TO_BROADCAST.json`
pub fn revocation_paid_filename(
    revoker_x_only: &str,
    revokee_x_only: &str,
    mode: PaidMode,
) -> String {
    format!(
        "{}..._revokes_{}..._{}_READY_TO_BROADCAST.json",
        pubkey_prefix(revoker_x_only),
        pubkey_prefix(revokee_x_only),
        mode.token(),
    )
}

/// `<revoker>..._replaces_<revokee>..._with_<new>..._NEEDS_PAYMENT.json`
pub fn redelegation_unpaid_filename(
    revoker_x_only: &str,
    revokee_x_only: &str,
    new_delegatee_x_only: &str,
) -> String {
    format!(
        "{}..._replaces_{}..._with_{}..._NEEDS_PAYMENT.json",
        pubkey_prefix(revoker_x_only),
        pubkey_prefix(revokee_x_only),
        pubkey_prefix(new_delegatee_x_only),
    )
}

/// `<revoker>..._replaces_<revokee>..._with_<new>..._<SELF|SPONSOR>_PAID_READY_TO_BROADCAST.json`
pub fn redelegation_paid_filename(
    revoker_x_only: &str,
    revokee_x_only: &str,
    new_delegatee_x_only: &str,
    mode: PaidMode,
) -> String {
    format!(
        "{}..._replaces_{}..._with_{}..._{}_READY_TO_BROADCAST.json",
        pubkey_prefix(revoker_x_only),
        pubkey_prefix(revokee_x_only),
        pubkey_prefix(new_delegatee_x_only),
        mode.token(),
    )
}

/// Permanent invalidation is reflexive — the key signs an
/// instruction permanently invalidating itself, so only one prefix
/// appears in the filename.
///
/// `<key>..._permanently_invalidates_self_NEEDS_PAYMENT.json`
pub fn permanent_invalidation_unpaid_filename(key_x_only: &str) -> String {
    format!(
        "{}..._permanently_invalidates_self_NEEDS_PAYMENT.json",
        pubkey_prefix(key_x_only),
    )
}

/// `<key>..._permanently_invalidates_self_<SELF|SPONSOR>_PAID_READY_TO_BROADCAST.json`
pub fn permanent_invalidation_paid_filename(key_x_only: &str, mode: PaidMode) -> String {
    format!(
        "{}..._permanently_invalidates_self_{}_READY_TO_BROADCAST.json",
        pubkey_prefix(key_x_only),
        mode.token(),
    )
}

/// Convert index 0,1,2,… into A,B,C,…,Z,AA,AB,… for chain-leg labels.
pub fn index_to_label(mut idx: usize) -> String {
    let mut s = String::new();
    idx += 1; // 1-based
    while idx > 0 {
        let rem = (idx - 1) % 26;
        s.insert(0, (b'A' + rem as u8) as char);
        idx = (idx - 1) / 26;
    }
    s
}
