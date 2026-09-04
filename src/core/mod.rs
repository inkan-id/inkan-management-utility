//! GUI-independent core.
//!
//! Invariant: this module and its submodules MUST NOT import from
//! `crate::ui`. Enforced by code review.

pub mod abi;
pub mod build_payment_artifacts;
pub mod crypto;
pub mod decoder;
pub mod decrypt_auto;
pub mod decrypt_modern;
pub mod defaults;
pub mod disclaimer_text;
pub mod encoding;
pub mod encrypt_file_auto;
pub mod harden;
pub mod hot_signer_plaintext;
pub mod key;
pub mod key_save;
pub mod key_utils;
pub mod keygen;
pub mod nip49;
pub mod process;
pub mod read_key_file;
pub mod secure_write;
pub mod signing;
pub mod sponsor_batch_builder;
pub mod sponsor_offline_verify;
pub mod sponsored_identity_bundle;
pub mod types;
pub mod util;

/// Zip extraction helper used by the in-app file picker.
pub mod zip_util;

/// Pure-data helpers used by the Quick flows: filename derivations
/// and non-UI write logic.
pub mod identity_artifacts;

/// Identity-bundle write pipeline shared by all quick flows.
pub mod identity_writer;

/// Quick Identity end-to-end pipeline.
pub mod quick_identity;

/// Quick Key Pair Replacement pipeline.
pub mod quick_kpr;
