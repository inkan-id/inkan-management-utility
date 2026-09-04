//! Central place for all default values.
//! Update these and the whole app picks them up.

pub struct Defaults;

impl Defaults {
    /* Build-* operation output directories.
     *
     * Pattern: `<prefix>-<YYYY-MM-DD_HH-MM-SS>`. The timestamp is appended at
     * screen construction time so each run goes into a fresh directory. The
     * user can edit the path before submitting if they want a different name.
     */
    pub const BUILD_DELEGATION_OUT_DIR_PREFIX: &'static str = "./Inkan-Delegation";
    pub const BUILD_REVOCATION_OUT_DIR_PREFIX: &'static str = "./Inkan-Revocation";
    pub const BUILD_REDELEGATION_OUT_DIR_PREFIX: &'static str = "./Inkan-Redelegation";
    pub const BUILD_PERMANENT_INVALIDATION_OUT_DIR_PREFIX: &'static str =
        "./Inkan-Permanent-Invalidation";
    pub const BUILD_KEY_PAIR_REPLACEMENT_OUT_DIR_PREFIX: &'static str =
        "./Inkan-Key-Pair-Replacement";

    /* Decryption — fallback default when the input file has no parent
     * (e.g. `/foo.enc` at filesystem root). The DecryptFileDetails screen
     * normally derives the output dir from the input file's location. */
    pub const DECRYPT_OUTPUT_DIR: &'static str = "./decrypted_files";

    /* Global chain/tx defaults (used by contract tx pages and elsewhere) */
    pub const CHAIN_ID: u64 = 1; // 31337 for hardhat, 1 for Ethereum mainnet
    /// **Inkan v1.3** Ethereum mainnet deployment (must match delegate `INKAN` pin).
    pub const CONTRACT_ADDRESS: &'static str = "0x385C0A272b1f44687cb360557b25827bD7CdB7eb";
    pub const GAS_LIMIT: &'static str = "200000"; // generic cap for contract calls
    pub const MAX_FEE_PER_GAS: &'static str = "30000000000"; // 30 gwei
    pub const MAX_PRIORITY_FEE_PER_GAS: &'static str = "2000000000"; // 2 gwei

    // ── Sponsor EIP-7702 bundle (sole source for bundle metadata in the sponsored utility) ──
    //
    // Aligns with `inkan-contract-sponsor-payment-system` (EIP-712 `Inkan7702Sponsor` / v1,
    // `SponsoredInkanCall`, Inkan v1.3 ABI). For **local Anvil rehearsal**, replace the two
    // addresses below with values from your `config/anvil.json` (or rehearsal deploy output).
    //
    // `SPONSOR_DELEGATE_7702_ADDRESS` must not be zero or bundle generation is refused
    // (same rule as the JSON configs).
    pub const SPONSOR_BUNDLE_NETWORK_NAME: &'static str = "ethereum-mainnet";
    pub const SPONSOR_BUNDLE_CHAIN_ID: u64 = 1;
    pub const SPONSOR_INKAN_CONTRACT_ADDRESS: &'static str = Self::CONTRACT_ADDRESS;
    /// **Inkan7702Delegate** Ethereum mainnet deployment.
    pub const SPONSOR_DELEGATE_7702_ADDRESS: &'static str =
        "0x2FA1E63438BEcaBF245201BdE3Ecc460c3fB1Cf1";
    pub const SPONSOR_EIP712_DOMAIN_NAME: &'static str = "Inkan7702Sponsor";
    pub const SPONSOR_EIP712_DOMAIN_VERSION: &'static str = "1";
    /// `createDelegationEvent` selector for **Inkan v1.3** (must match `src/abi.rs` embedded ABI;
    /// declaration selectors are byte-identical across v1.1 / v1.2 / v1.3).
    pub const SPONSOR_CREATE_DELEGATION_SELECTOR: &'static str = "0x676f22c0";
    pub const SPONSOR_CREATE_REVOCATION_SELECTOR: &'static str = "0xcc64e861";
    pub const SPONSOR_CREATE_REVOCATION_THEN_DELEGATION_SELECTOR: &'static str = "0x98ca738c";
    pub const SPONSOR_CREATE_PERMANENT_INVALIDATION_SELECTOR: &'static str = "0xdfe626bb";
    // ── Output filenames ──────────────────────────────────────────────────────
    //
    // Filename construction for every Build-* and Quick-* flow's
    // JSON output is now centralized in
    // `core::identity_artifacts` — see the helpers there
    // (`identity_creation_unpaid_filename`,
    // `delegation_unpaid_filename`, etc.). The README's "JSON
    // output filenames — by flow" section documents the resulting
    // patterns end-to-end. The bare per-op constants that used to
    // live here (e.g. `DELEGATION_NEEDS_PAYMENT_FILENAME` =
    // `"onchain_delegation_needs_payment.json"`) were removed when
    // filenames switched to self-describing pubkey-prefix and
    // identity-name-prefix forms; the constants had no remaining
    // callers.
    /// Internal debug toggle. Keep false for normal operator UX.
    ///
    /// SECURITY: when true, identity creation writes
    /// `sponsor_bundle_inputs/*.json` containing PLAINTEXT PRIVATE
    /// KEYS into the same output tree as the file the README tells the
    /// user to send to a sponsor. Never ship a build with this on.
    pub const SPONSOR_EMIT_INPUT_FILES: bool = false;
    /// Internal debug toggle. Keep false for normal operator UX.
    pub const SPONSOR_EMIT_PER_LEG_FILES: bool = false;

    /* Offline sponsor tx batch builder.
     *
     * `SPONSOR_TX_BATCH_OUT_DIR` is the fallback default for the Pay-for-
     * On-Chain-Deployment output directory. The screen normally derives
     * the output dir from the chosen instruction file's parent; this
     * constant is only used when that derivation has nothing to work
     * with (e.g. the user enters the screen without picking a file). */
    pub const SPONSOR_TX_BATCH_OUT_DIR: &'static str = "./generated_sponsor_transactions";
    // Gas-limit budget: empirical worst-case measured against mainnet-fork Inkan v1.3
    // (sponsor-payment-system rehearsal, 2026-05-22) — the most expensive op,
    // `createRevocationEventFollowedByDelegationEvent` (combo, used by Quick KPR),
    // consumed 319,441 gasUsed on TxA; single-op `createDelegationEvent` was 249,943.
    // 400,000 gives ~1.25× headroom over the combo worst case (cold-storage variance,
    // future minor ABI-additive changes) without overshooting.
    pub const SPONSOR_GAS_LIMIT_PER_TX_DEFAULT: &'static str = "400000";
    pub const SPONSOR_MAX_FEE_PER_GAS_DEFAULT: &'static str = "8000000000";
    pub const SPONSOR_MAX_PRIORITY_FEE_PER_GAS_DEFAULT: &'static str = "2000000000";
    pub const SPONSOR_GAS_LIMIT_PER_TX_CAP: u64 = 400000;
    pub const SPONSOR_MAX_FEE_PER_GAS_CAP: u64 = 8000000000;
    pub const SPONSOR_MAX_PRIORITY_FEE_PER_GAS_CAP: u64 = 2000000000;
}
