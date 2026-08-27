//! Build Inkan Identity — first screen of the customizable identity
//! creation flow.
//!
//! Form inputs:
//!   - Identity name (text).
//!   - Length of delegation chain (text, integer ≥ 2; default 3).
//!   - "Same password for all keys" checkbox (default on).
//!   - Argon2 time cost (text, integer 1..=64; default 10).
//!
//! On Continue:
//!   1. Validate inputs.
//!   2. Generate `chain_length` fresh keypairs.
//!   3. Build `chain_length - 1` in-memory delegations (A→B, B→C, …).
//!   4. Construct a `DraftIdentity` (with empty output-dir strings —
//!      the dirs are picked at the end-of-flow folder picker).
//!   5. Push `BuildIdentityPasswords` with the draft.

use crate::core::abi::load_abi;
use crate::core::defaults::Defaults;
use crate::core::identity_artifacts::{sanitize_filename, validate_user_filename, DraftIdentity};
use crate::core::keygen;
use crate::core::process::{process_item, BatchOpts};
use crate::core::types::{BatchEntryOut, Item};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::{build_identity_passwords, Transition, View};

pub struct State {
    pub identity_name: String,
    pub chain_length: String,
    pub use_same_password: bool,
    pub argon_t_cost: String,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            identity_name: String::new(),
            chain_length: "3".to_string(),
            use_same_password: true,
            argon_t_cost: "10".to_string(),
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Build Inkan Identity");
        components::paragraph(
            ui,
            "Create a new identity by generating (i) a set of key pairs and \
             (ii) a chain of delegations that runs through these keys.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        components::form_row(ui, "Identity name", |ui| {
            let resp = ui.add(
                components::dark_text_input(&mut state.identity_name).desired_width(400.0),
            );
            if request_focus {
                resp.request_focus();
            }
        });
        components::form_row(ui, "Length of delegation chain (≥ 2)", |ui| {
            ui.add(components::dark_text_input(&mut state.chain_length).desired_width(120.0));
        });
        components::form_row(ui, "Argon2 time cost (iterations)", |ui| {
            ui.add(components::dark_text_input(&mut state.argon_t_cost).desired_width(120.0));
        });
        ui.checkbox(
            &mut state.use_same_password,
            "Use the same password for all keys (uncheck for per-key passwords)",
        );
        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Continue") {
                match validate_and_generate(state) {
                    Ok(draft) => {
                        transition = Transition::Push(View::BuildIdentityPasswords(
                            build_identity_passwords::State::new(draft),
                        ));
                    }
                    Err(msg) => state.error = Some(msg),
                }
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "Back") {
                transition = Transition::Pop;
            }
        });
    });

    transition
}

fn validate_and_generate(state: &State) -> Result<DraftIdentity, String> {
    let trimmed_name = state.identity_name.trim();
    if trimmed_name.is_empty() {
        return Err("Identity name cannot be empty.".to_string());
    }
    validate_user_filename(trimmed_name).map_err(|m| format!("Identity name: {m}"))?;
    let sanitized = sanitize_filename(trimmed_name);
    if sanitized.is_empty() {
        return Err(
            "Identity name has no usable characters. Use letters, numbers, dashes, or underscores."
                .to_string(),
        );
    }

    let chain_length: usize = state
        .chain_length
        .trim()
        .parse()
        .map_err(|_| "Length of delegation chain must be a positive integer.".to_string())?;
    if chain_length < 2 {
        return Err("Length of delegation chain must be at least 2.".to_string());
    }
    if chain_length > 16 {
        return Err("Length of delegation chain must be at most 16.".to_string());
    }

    let t_cost: u32 = state
        .argon_t_cost
        .trim()
        .parse()
        .map_err(|_| "Argon2 time cost must be a non-negative integer.".to_string())?;
    if !(1..=64).contains(&t_cost) {
        return Err("Argon2 time cost must be between 1 and 64.".to_string());
    }

    let keys = keygen::generate(chain_length as u32)
        .map_err(|e| format!("Could not generate keys: {e:#}"))?;

    let abi = load_abi().map_err(|e| format!("Could not load ABI: {e:#}"))?;
    let opts = BatchOpts {
        gas_limit: Defaults::GAS_LIMIT.to_string(),
        max_fee_per_gas: Defaults::MAX_FEE_PER_GAS.to_string(),
        max_priority_fee_per_gas: Defaults::MAX_PRIORITY_FEE_PER_GAS.to_string(),
    };

    let mut delegations: Vec<BatchEntryOut> = Vec::with_capacity(keys.len() - 1);
    for i in 0..(keys.len() - 1) {
        let item = Item {
            function_to_call: "createDelegationEvent".to_string(),
            nonce: Some(0),
            chain_id: Some(Defaults::CHAIN_ID),
            contract_address: Defaults::CONTRACT_ADDRESS.to_string(),

            type_a_privkey_x: Some(keys[i].privateKeyHex.clone()),
            type_a_privkey_y: Some(keys[i + 1].privateKeyHex.clone()),
            type_a_pubkey_y: Some("".to_string()),
            type_a_uint_x: None,
            type_a_uint_y: None,
            type_a_boolean: Some("false".to_string()),

            type_b_privkey_x: None,
            type_b_privkey_y: None,
            type_b_pubkey_y: None,
            type_b_uint_x: None,
            type_b_uint_y: None,
            type_c_privkey_x: None,

            amount_wei: None,
            amount_eth: None,
            ..Default::default()
        };
        let entry = pollster::block_on(process_item(&abi, &opts, &item))
            .map_err(|e| format!("Could not build delegation {i}→{}: {e:#}", i + 1))?;
        delegations.push(entry);
    }

    Ok(DraftIdentity {
        identity_name: trimmed_name.to_string(),
        key_records: keys,
        delegations,
        use_same_password: state.use_same_password,
        delegation_single_batch_file: true,
        argon_t_cost: t_cost,
        // Output dirs are filled in at the end-of-flow folder picker.
        key_out_dir: String::new(),
        tx_out_dir: String::new(),
    })
}
