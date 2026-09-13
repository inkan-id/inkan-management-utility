//! Build delegation form.
//!
//! Inputs:
//!   - Delegator key file (zip-aware picker; password modal pops if
//!     the file is encrypted).
//!   - Delegatee key file (same).
//!   - "Require delegatee signature for revocation" checkbox.
//!   - "Custom avowal period" checkbox; when checked, reveals the
//!     "Avowal start time" and "Avowal end time" fields (unix
//!     seconds; empty means 0, the contract's sentinel).
//!   - Delegator's pending account nonce (text).
//!   - Delegator's intent nonce (text).
//!
//! On Continue: builds the instruction document via
//! `core::sponsored_identity_bundle::build_delegation_instruction_doc`
//! (async, bridged via pollster) and pushes
//! `BuildPaymentChoice` configured for delegation.

use tempfile::TempDir;

use crate::core::build_payment_artifacts::BuildOpConfig;
use crate::core::identity_artifacts::{
    delegation_paid_filename, delegation_unpaid_filename, x_only_hex_from_uncompressed_0x04,
    PaidMode,
};
use crate::core::key_utils::{eoa_pending_account_nonce_field_label, eth_address_string_from_priv_input};
use crate::core::quick_kpr::derive_uncompressed_pubkey_from_priv;
use crate::core::read_key_file::{read_key_from_file, KeyKind};
use crate::core::sponsored_identity_bundle::build_delegation_instruction_doc;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{build_payment_choice, Transition, View};

const README_NEEDS_PAYMENT: &str =
    include_str!("../../assets/README_delegation_needs_payment.txt");
const README_READY_TO_BROADCAST: &str =
    include_str!("../../assets/README_delegation_ready_to_broadcast.txt");

#[derive(Default)]
pub struct State {
    pub delegator_path: String,
    pub delegator_loaded: Option<KeyLoaded>,
    pub delegator_load_error: Option<String>,

    pub delegatee_path: String,
    pub delegatee_loaded: Option<KeyLoaded>,
    pub delegatee_load_error: Option<String>,

    pub require_delegatee_sig_revocation: bool,
    pub custom_avowal_period: bool,
    pub avowal_start_time: String,
    pub avowal_end_time: String,
    pub pending_account_nonce: String,
    pub delegate_intent_nonce: String,

    pub error: Option<String>,
    pub temp_dirs: Vec<TempDir>,
    pub password_prompt: Option<PasswordPromptState>,
    pub last_drawn_frame: Option<u64>,
}

#[derive(Clone)]
pub struct KeyLoaded {
    pub source_filename: String,
    pub privkey_hex: zeroize::Zeroizing<String>,
    pub address: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PromptTarget {
    Delegator,
    Delegatee,
}

pub struct PasswordPromptState {
    pub target: PromptTarget,
    pub path: String,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
    pub error: Option<String>,
    pub focus_set: bool,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        match result.purpose {
            PickPurpose::BuildDelegationDelegator => {
                state.delegator_path = result.path.to_string_lossy().into_owned();
                if let Some(td) = result.temp_dir {
                    state.temp_dirs.push(td);
                }
                // Picker validated the password — load with it directly.
                match load_key_file(&state.delegator_path, &result.password) {
                    Ok(loaded) => {
                        state.delegator_loaded = Some(loaded);
                        state.delegator_load_error = None;
                    }
                    Err(msg) => {
                        state.delegator_loaded = None;
                        state.delegator_load_error = Some(msg);
                    }
                }
            }
            PickPurpose::BuildDelegationDelegatee => {
                state.delegatee_path = result.path.to_string_lossy().into_owned();
                if let Some(td) = result.temp_dir {
                    state.temp_dirs.push(td);
                }
                match load_key_file(&state.delegatee_path, &result.password) {
                    Ok(loaded) => {
                        state.delegatee_loaded = Some(loaded);
                        state.delegatee_load_error = None;
                    }
                    Err(msg) => {
                        state.delegatee_loaded = None;
                        state.delegatee_load_error = Some(msg);
                    }
                }
            }
            _ => {}
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Build delegation");
        components::paragraph(
            ui,
            "Build an Inkan delegation instruction envelope. The delegator \
             delegates signing authority to the delegatee.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

            ui.label(egui::RichText::new("Delegator key file").strong());
            ui.add_space(theme::ITEM_SPACING);
            ui.horizontal(|ui| {
                ui.label("Path:");
                let path_resp = ui.add(
                    components::dark_text_input(&mut state.delegator_path)
                        .desired_width(360.0),
                );
                if request_focus {
                    path_resp.request_focus();
                }
                if components::monospace_button(ui, "Load from file") {
                    if state.delegator_path.trim().is_empty() {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_open_file(
                                "Pick the delegator key file",
                                PickPurpose::BuildDelegationDelegator,
                            ),
                        ));
                    } else {
                        try_load(state, PromptTarget::Delegator);
                    }
                }
            });
            if let Some(err) = &state.delegator_load_error {
                components::error_banner(ui, err);
            }
            if let Some(loaded) = &state.delegator_loaded {
                show_loaded(ui, "build_delegation_delegator_loaded", loaded);
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.label(egui::RichText::new("Delegatee key file").strong());
            ui.add_space(theme::ITEM_SPACING);
            ui.horizontal(|ui| {
                ui.label("Path:");
                ui.add(
                    components::dark_text_input(&mut state.delegatee_path)
                        .desired_width(360.0),
                );
                if components::monospace_button(ui, "Load from file") {
                    if state.delegatee_path.trim().is_empty() {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_open_file(
                                "Pick the delegatee key file",
                                PickPurpose::BuildDelegationDelegatee,
                            ),
                        ));
                    } else {
                        try_load(state, PromptTarget::Delegatee);
                    }
                }
            });
            if let Some(err) = &state.delegatee_load_error {
                components::error_banner(ui, err);
            }
            if let Some(loaded) = &state.delegatee_loaded {
                show_loaded(ui, "build_delegation_delegatee_loaded", loaded);
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.checkbox(
                &mut state.require_delegatee_sig_revocation,
                "Require delegatee signature for revocation",
            );
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.checkbox(&mut state.custom_avowal_period, "Custom avowal period");
            ui.add_space(theme::PARAGRAPH_SPACING);
            if state.custom_avowal_period {
                components::form_row(ui, "Avowal start time", |ui| {
                    ui.add(
                        components::dark_text_input(&mut state.avowal_start_time)
                            .desired_width(160.0),
                    );
                });
                components::form_row(ui, "Avowal end time", |ui| {
                    ui.add(
                        components::dark_text_input(&mut state.avowal_end_time)
                            .desired_width(160.0),
                    );
                });
                ui.add_space(theme::PARAGRAPH_SPACING);
            }

            let nonce_label = state
                .delegator_loaded
                .as_ref()
                .map(|l| eoa_pending_account_nonce_field_label(&l.privkey_hex))
                .unwrap_or_else(|| {
                    "Delegator's next transaction number (nonce)".to_string()
                });
            components::form_row(ui, &nonce_label, |ui| {
                ui.add(
                    components::dark_text_input(&mut state.pending_account_nonce)
                        .desired_width(160.0),
                );
            });
            components::form_row(ui, "Delegator's next Inkan intent number", |ui| {
                ui.add(
                    components::dark_text_input(&mut state.delegate_intent_nonce)
                        .desired_width(160.0),
                );
            });

            ui.add_space(theme::PARAGRAPH_SPACING);
            ui.horizontal(|ui| {
                if components::monospace_button(ui, "Continue") {
                    match validate_and_build(state) {
                        Ok(config) => {
                            transition = Transition::Push(View::BuildPaymentChoice(
                                build_payment_choice::State::new(config, None),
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

    draw_password_modal(state, ctx);

    transition
}

fn show_loaded(ui: &mut egui::Ui, id: &str, loaded: &KeyLoaded) {
    ui.indent(id, |ui| {
        ui.label(format!("Loaded from: {}", loaded.source_filename));
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("ETH address: ").strong());
            ui.label(&loaded.address);
        });
    });
}

fn validate_and_build(state: &State) -> Result<BuildOpConfig, String> {
    let delegator = state
        .delegator_loaded
        .as_ref()
        .ok_or_else(|| "Load the delegator key file first.".to_string())?;
    let delegatee = state
        .delegatee_loaded
        .as_ref()
        .ok_or_else(|| "Load the delegatee key file first.".to_string())?;
    let pending_nonce: u64 = state
        .pending_account_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Delegator's next transaction number (nonce) must be a non-negative integer."
                .to_string()
        })?;
    let intent_nonce: u64 = state
        .delegate_intent_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Delegator's next Inkan intent number must be a non-negative integer.".to_string()
        })?;
    let (avowal_start, avowal_end) = avowal_period_values(state)?;

    let doc = pollster::block_on(build_delegation_instruction_doc(
        &delegator.privkey_hex,
        &delegatee.privkey_hex,
        state.require_delegatee_sig_revocation,
        avowal_start,
        avowal_end,
        pending_nonce,
        intent_nonce,
    ))
    .map_err(|e| format!("Could not build delegation instruction envelope: {e:#}"))?;

    // Self-describing filenames embed the first 8 hex chars of each
    // key's x-only pubkey so multiple delegations into the same
    // directory don't collide and the filename itself records who
    // delegates to whom.
    let delegator_uncompressed = derive_uncompressed_pubkey_from_priv(&delegator.privkey_hex)
        .map_err(|e| format!("derive delegator pubkey: {e:#}"))?;
    let delegatee_uncompressed = derive_uncompressed_pubkey_from_priv(&delegatee.privkey_hex)
        .map_err(|e| format!("derive delegatee pubkey: {e:#}"))?;
    let delegator_x = x_only_hex_from_uncompressed_0x04(&delegator_uncompressed)?;
    let delegatee_x = x_only_hex_from_uncompressed_0x04(&delegatee_uncompressed)?;

    Ok(BuildOpConfig {
        op_label: "Delegation".to_string(),
        doc,
        unpaid_filename: delegation_unpaid_filename(&delegator_x, &delegatee_x),
        paid_filename: delegation_paid_filename(&delegator_x, &delegatee_x, PaidMode::SelfPaid),
        unpaid_readme: README_NEEDS_PAYMENT,
        paid_readme: README_READY_TO_BROADCAST,
        unpaid_folder_basename: "Inkan_Build_Delegation_Unpaid".to_string(),
        paid_folder_basename: "Inkan_Build_Delegation_Self_Paid".to_string(),
    })
}

/// Resolve the custom-avowal-period inputs to the two u64 values the
/// core builder takes. Checkbox unchecked and empty fields both mean
/// 0, the contract's sentinel — identical transaction either way.
fn avowal_period_values(state: &State) -> Result<(u64, u64), String> {
    if !state.custom_avowal_period {
        return Ok((0, 0));
    }
    let start = parse_period_field(&state.avowal_start_time, "Avowal start time")?;
    let end = parse_period_field(&state.avowal_end_time, "Avowal end time")?;
    Ok((start, end))
}

fn parse_period_field(value: &str, label: &str) -> Result<u64, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| format!("{label} must be a non-negative integer."))
}

fn try_load(state: &mut State, target: PromptTarget) {
    let path = match target {
        PromptTarget::Delegator => state.delegator_path.clone(),
        PromptTarget::Delegatee => state.delegatee_path.clone(),
    };
    if path.trim().is_empty() {
        let err = Some("Key file path cannot be empty.".to_string());
        match target {
            PromptTarget::Delegator => state.delegator_load_error = err,
            PromptTarget::Delegatee => state.delegatee_load_error = err,
        }
        return;
    }
    match target {
        PromptTarget::Delegator => state.delegator_load_error = None,
        PromptTarget::Delegatee => state.delegatee_load_error = None,
    }
    match load_key_file(&path, "") {
        Ok(loaded) => match target {
            PromptTarget::Delegator => state.delegator_loaded = Some(loaded),
            PromptTarget::Delegatee => state.delegatee_loaded = Some(loaded),
        },
        Err(_) => {
            match target {
                PromptTarget::Delegator => state.delegator_loaded = None,
                PromptTarget::Delegatee => state.delegatee_loaded = None,
            }
            state.password_prompt = Some(PasswordPromptState {
                target,
                path,
                password: zeroize::Zeroizing::new(String::new()),
                password_visible: false,
                error: None,
                focus_set: false,
            });
        }
    }
}

fn load_key_file(path: &str, password: &str) -> Result<KeyLoaded, String> {
    let p = std::path::Path::new(path.trim());
    let loaded = read_key_from_file(p, KeyKind::Private, password)
        .map_err(|e| format!("Could not load key file: {e:#}"))?;
    let address = eth_address_string_from_priv_input(&loaded.value)
        .map_err(|e| format!("Could not derive ETH address: {e:#}"))?;
    Ok(KeyLoaded {
        source_filename: loaded.source_filename,
        privkey_hex: loaded.value,
        address,
    })
}

fn draw_password_modal(state: &mut State, ctx: &egui::Context) {
    enum ModalAction {
        Submit,
        Cancel,
    }
    let mut action: Option<ModalAction> = None;

    if let Some(prompt) = state.password_prompt.as_mut() {
        // Esc closes the modal — consume the key so the
        // App-level Esc→Pop handler doesn't also fire.
        if ctx.input_mut(|i| {
            i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
        }) {
            state.password_prompt = None;
            return;
        }
        let filename = std::path::Path::new(&prompt.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(prompt.path.as_str())
            .to_string();
        let request_focus = !prompt.focus_set;
        components::dark_modal(ctx, "build_delegation_password_modal", |ui| {
            ui.label("Enter password for");
            ui.add_space(theme::PARAGRAPH_SPACING);
            components::filename_label(ui, &filename);
            ui.add_space(theme::ITEM_SPACING);
            if components::password_field_with_focus(
                ui,
                &mut *prompt.password,
                &mut prompt.password_visible,
                280.0,
                request_focus,
            ) {

                action = Some(ModalAction::Submit);

            }
            if let Some(err) = &prompt.error {
                ui.add_space(theme::ITEM_SPACING);
                components::error_banner(ui, err);
            }
            ui.add_space(theme::PARAGRAPH_SPACING);
            ui.horizontal(|ui| {
                if components::monospace_button(ui, "OK") {
                    action = Some(ModalAction::Submit);
                }
                ui.add_space(8.0);
                if components::monospace_button(ui, "Cancel") {
                    action = Some(ModalAction::Cancel);
                }
            });
        });
        prompt.focus_set = true;
    }

    let Some(a) = action else { return };
    match a {
        ModalAction::Cancel => state.password_prompt = None,
        ModalAction::Submit => {
            let (target, path, password) = {
                let p = state
                    .password_prompt
                    .as_ref()
                    .expect("submit only fires while prompt is Some");
                (p.target, p.path.clone(), p.password.clone())
            };
            match load_key_file(&path, &password) {
                Ok(loaded) => {
                    match target {
                        PromptTarget::Delegator => {
                            state.delegator_loaded = Some(loaded);
                            state.delegator_load_error = None;
                        }
                        PromptTarget::Delegatee => {
                            state.delegatee_loaded = Some(loaded);
                            state.delegatee_load_error = None;
                        }
                    }
                    state.password_prompt = None;
                }
                Err(msg) => {
                    if let Some(p) = state.password_prompt.as_mut() {
                        p.error = Some(msg);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchecked_checkbox_yields_zeros_even_with_junk_buffers() {
        assert_eq!(avowal_period_values(&State::default()), Ok((0, 0)));
        // Buffers are ignored entirely while the checkbox is off, so a
        // checked-then-unchecked form builds the same transaction as
        // one that was never checked.
        let state = State {
            avowal_start_time: "not a number".into(),
            avowal_end_time: "999".into(),
            ..State::default()
        };
        assert_eq!(avowal_period_values(&state), Ok((0, 0)));
    }

    #[test]
    fn checked_empty_fields_mean_zero() {
        let state = State {
            custom_avowal_period: true,
            ..State::default()
        };
        assert_eq!(avowal_period_values(&state), Ok((0, 0)));
        let state = State {
            custom_avowal_period: true,
            avowal_start_time: "   ".into(),
            avowal_end_time: "\t".into(),
            ..State::default()
        };
        assert_eq!(avowal_period_values(&state), Ok((0, 0)));
    }

    #[test]
    fn explicit_zero_equals_empty() {
        let state = State {
            custom_avowal_period: true,
            avowal_start_time: "0".into(),
            avowal_end_time: "0".into(),
            ..State::default()
        };
        assert_eq!(avowal_period_values(&state), Ok((0, 0)));
    }

    #[test]
    fn values_are_trimmed_and_parsed() {
        let state = State {
            custom_avowal_period: true,
            avowal_start_time: " 1700000001 ".into(),
            avowal_end_time: "1800000002".into(),
            ..State::default()
        };
        assert_eq!(
            avowal_period_values(&state),
            Ok((1_700_000_001, 1_800_000_002))
        );
    }

    #[test]
    fn non_numeric_input_yields_exact_label_error() {
        let state = State {
            custom_avowal_period: true,
            avowal_start_time: "soon".into(),
            ..State::default()
        };
        assert_eq!(
            avowal_period_values(&state),
            Err("Avowal start time must be a non-negative integer.".to_string())
        );

        let state = State {
            custom_avowal_period: true,
            avowal_end_time: "-5".into(),
            ..State::default()
        };
        assert_eq!(
            avowal_period_values(&state),
            Err("Avowal end time must be a non-negative integer.".to_string())
        );

        // u64 overflow is the same hard error, not a silent clamp.
        let state = State {
            custom_avowal_period: true,
            avowal_start_time: "99999999999999999999999999".into(),
            ..State::default()
        };
        assert_eq!(
            avowal_period_values(&state),
            Err("Avowal start time must be a non-negative integer.".to_string())
        );
    }
}
