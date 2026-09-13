//! Build re-delegation form. Same shape as Revocation plus a
//! new-delegatee slot and a "require delegatee signature for
//! revocation" checkbox; the underlying calldata is the
//! `createRevocationEventFollowedByDelegationEvent` combo selector.
//!
//! Inputs:
//!   - Revoker / re-delegator key file (private, required).
//!   - Revokee key file (private, public, or both — at least one).
//!   - New delegatee key file (private, required).
//!   - "Require delegatee signature for revocation" checkbox.
//!   - "Custom (dis)avowal periods" checkbox; when checked, reveals
//!     the "Disavowal start time", "Disavowal end time", "Avowal
//!     start time" and "Avowal end time" fields, disavowal pair
//!     first — the transaction's internal revoke-then-delegate order
//!     (unix seconds; empty means 0, the contract's sentinel).
//!   - Revoker's pending account nonce + intent nonce.

use tempfile::TempDir;

use crate::core::build_payment_artifacts::BuildOpConfig;
use crate::core::identity_artifacts::{
    redelegation_paid_filename, redelegation_unpaid_filename, x_only_hex_from_uncompressed_0x04,
    PaidMode,
};
use crate::core::key_utils::{eoa_pending_account_nonce_field_label, eth_address_string_from_priv_input};
use crate::core::quick_kpr::derive_uncompressed_pubkey_from_priv;
use crate::core::read_key_file::{read_key_from_file, read_key_pair_from_file, KeyKind};
use crate::core::sponsored_identity_bundle::build_redelegation_instruction_doc;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{build_payment_choice, Transition, View};

const README_NEEDS_PAYMENT: &str =
    include_str!("../../assets/README_redelegation_needs_payment.txt");
const README_READY_TO_BROADCAST: &str =
    include_str!("../../assets/README_redelegation_ready_to_broadcast.txt");

#[derive(Default)]
pub struct State {
    pub revoker_path: String,
    pub revoker_loaded: Option<PrivKeyLoaded>,
    pub revoker_load_error: Option<String>,

    pub revokee_path: String,
    pub revokee_loaded: Option<PairLoaded>,
    pub revokee_load_error: Option<String>,

    pub new_delegatee_path: String,
    pub new_delegatee_loaded: Option<PrivKeyLoaded>,
    pub new_delegatee_load_error: Option<String>,

    pub require_delegatee_sig_revocation: bool,
    pub custom_periods: bool,
    pub disavowal_start_time: String,
    pub disavowal_end_time: String,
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
pub struct PrivKeyLoaded {
    pub source_filename: String,
    pub privkey_hex: zeroize::Zeroizing<String>,
    pub address: String,
}

#[derive(Clone)]
pub struct PairLoaded {
    pub source_filename: String,
    pub privkey_hex: Option<zeroize::Zeroizing<String>>,
    pub pubkey_uncompressed: String,
    pub address: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PromptTarget {
    Revoker,
    Revokee,
    NewDelegatee,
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
            PickPurpose::BuildRedelegationRevoker => {
                state.revoker_path = result.path.to_string_lossy().into_owned();
                if let Some(td) = result.temp_dir {
                    state.temp_dirs.push(td);
                }
                match load_priv_file(&state.revoker_path, &result.password) {
                    Ok(loaded) => {
                        state.revoker_loaded = Some(loaded);
                        state.revoker_load_error = None;
                    }
                    Err(msg) => {
                        state.revoker_loaded = None;
                        state.revoker_load_error = Some(msg);
                    }
                }
            }
            PickPurpose::BuildRedelegationRevokee => {
                state.revokee_path = result.path.to_string_lossy().into_owned();
                if let Some(td) = result.temp_dir {
                    state.temp_dirs.push(td);
                }
                match load_pair_file(&state.revokee_path, &result.password) {
                    Ok(loaded) => {
                        state.revokee_loaded = Some(loaded);
                        state.revokee_load_error = None;
                    }
                    Err(msg) => {
                        state.revokee_loaded = None;
                        state.revokee_load_error = Some(msg);
                    }
                }
            }
            PickPurpose::BuildRedelegationNewDelegatee => {
                state.new_delegatee_path = result.path.to_string_lossy().into_owned();
                if let Some(td) = result.temp_dir {
                    state.temp_dirs.push(td);
                }
                match load_priv_file(&state.new_delegatee_path, &result.password) {
                    Ok(loaded) => {
                        state.new_delegatee_loaded = Some(loaded);
                        state.new_delegatee_load_error = None;
                    }
                    Err(msg) => {
                        state.new_delegatee_loaded = None;
                        state.new_delegatee_load_error = Some(msg);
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
        components::header(ui, "Build re-delegation");
        components::paragraph(
            ui,
            "Build an Inkan re-delegation instruction envelope: revoke the \
             existing delegation in one transaction and re-delegate \
             signing authority to a new delegatee in the same call.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

            ui.label(egui::RichText::new("Revoker / re-delegator key file").strong());
            ui.add_space(theme::ITEM_SPACING);
            ui.horizontal(|ui| {
                ui.label("Path:");
                let path_resp = ui.add(
                    components::dark_text_input(&mut state.revoker_path)
                        .desired_width(360.0),
                );
                if request_focus {
                    path_resp.request_focus();
                }
                if components::monospace_button(ui, "Load from file") {
                    if state.revoker_path.trim().is_empty() {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_open_file(
                                "Pick the revoker / re-delegator key file",
                                PickPurpose::BuildRedelegationRevoker,
                            ),
                        ));
                    } else {
                        try_load(state, PromptTarget::Revoker);
                    }
                }
            });
            if let Some(err) = &state.revoker_load_error {
                components::error_banner(ui, err);
            }
            if let Some(loaded) = &state.revoker_loaded {
                show_priv_loaded(ui, "build_redel_revoker_loaded", loaded);
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.label(egui::RichText::new("Revokee key file").strong());
            ui.add_space(theme::ITEM_SPACING);
            components::paragraph(
                ui,
                "May be a private-key file or a public-key-only file.",
            );
            ui.horizontal(|ui| {
                ui.label("Path:");
                ui.add(
                    components::dark_text_input(&mut state.revokee_path)
                        .desired_width(360.0),
                );
                if components::monospace_button(ui, "Load from file") {
                    if state.revokee_path.trim().is_empty() {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_open_file(
                                "Pick the revokee key file",
                                PickPurpose::BuildRedelegationRevokee,
                            ),
                        ));
                    } else {
                        try_load(state, PromptTarget::Revokee);
                    }
                }
            });
            if let Some(err) = &state.revokee_load_error {
                components::error_banner(ui, err);
            }
            if let Some(loaded) = &state.revokee_loaded {
                show_pair_loaded(ui, "build_redel_revokee_loaded", loaded);
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.label(egui::RichText::new("New delegatee key file").strong());
            ui.add_space(theme::ITEM_SPACING);
            ui.horizontal(|ui| {
                ui.label("Path:");
                ui.add(
                    components::dark_text_input(&mut state.new_delegatee_path)
                        .desired_width(360.0),
                );
                if components::monospace_button(ui, "Load from file") {
                    if state.new_delegatee_path.trim().is_empty() {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_open_file(
                                "Pick the new delegatee key file",
                                PickPurpose::BuildRedelegationNewDelegatee,
                            ),
                        ));
                    } else {
                        try_load(state, PromptTarget::NewDelegatee);
                    }
                }
            });
            if let Some(err) = &state.new_delegatee_load_error {
                components::error_banner(ui, err);
            }
            if let Some(loaded) = &state.new_delegatee_loaded {
                show_priv_loaded(ui, "build_redel_new_delegatee_loaded", loaded);
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.checkbox(
                &mut state.require_delegatee_sig_revocation,
                "Require delegatee signature for revocation",
            );
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.checkbox(&mut state.custom_periods, "Custom (dis)avowal periods");
            ui.add_space(theme::PARAGRAPH_SPACING);
            if state.custom_periods {
                components::form_row(ui, "Disavowal start time", |ui| {
                    ui.add(
                        components::dark_text_input(&mut state.disavowal_start_time)
                            .desired_width(160.0),
                    );
                });
                components::form_row(ui, "Disavowal end time", |ui| {
                    ui.add(
                        components::dark_text_input(&mut state.disavowal_end_time)
                            .desired_width(160.0),
                    );
                });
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
                .revoker_loaded
                .as_ref()
                .map(|l| eoa_pending_account_nonce_field_label(&l.privkey_hex))
                .unwrap_or_else(|| {
                    "Revoker's next transaction number (nonce)".to_string()
                });
            components::form_row(ui, &nonce_label, |ui| {
                ui.add(
                    components::dark_text_input(&mut state.pending_account_nonce)
                        .desired_width(160.0),
                );
            });
            components::form_row(ui, "Revoker's next Inkan intent number", |ui| {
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

fn show_priv_loaded(ui: &mut egui::Ui, id: &str, loaded: &PrivKeyLoaded) {
    ui.indent(id, |ui| {
        ui.label(format!("Loaded from: {}", loaded.source_filename));
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("ETH address: ").strong());
            ui.label(&loaded.address);
        });
    });
}

fn show_pair_loaded(ui: &mut egui::Ui, id: &str, loaded: &PairLoaded) {
    ui.indent(id, |ui| {
        ui.label(format!("Loaded from: {}", loaded.source_filename));
        if let Some(addr) = &loaded.address {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("ETH address: ").strong());
                ui.label(addr);
            });
        } else {
            ui.label("(public key only — no derivable ETH address)");
        }
    });
}

fn validate_and_build(state: &State) -> Result<BuildOpConfig, String> {
    let revoker = state
        .revoker_loaded
        .as_ref()
        .ok_or_else(|| "Load the revoker / re-delegator key file first.".to_string())?;
    let revokee = state
        .revokee_loaded
        .as_ref()
        .ok_or_else(|| "Load the revokee key file first.".to_string())?;
    let new_delegatee = state
        .new_delegatee_loaded
        .as_ref()
        .ok_or_else(|| "Load the new delegatee key file first.".to_string())?;
    let pending_nonce: u64 = state
        .pending_account_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Revoker's next transaction number (nonce) must be a non-negative integer."
                .to_string()
        })?;
    let intent_nonce: u64 = state.delegate_intent_nonce.trim().parse().map_err(|_| {
        "Revoker's next Inkan intent number must be a non-negative integer.".to_string()
    })?;
    let (disavowal_start, disavowal_end, avowal_start, avowal_end) = period_values(state)?;

    let revokee_priv = revokee.privkey_hex.clone().unwrap_or_default();
    let doc = pollster::block_on(build_redelegation_instruction_doc(
        &revoker.privkey_hex,
        &revokee_priv,
        &revokee.pubkey_uncompressed,
        &new_delegatee.privkey_hex,
        state.require_delegatee_sig_revocation,
        disavowal_start,
        disavowal_end,
        avowal_start,
        avowal_end,
        pending_nonce,
        intent_nonce,
    ))
    .map_err(|e| format!("Could not build re-delegation instruction envelope: {e:#}"))?;

    // Self-describing filenames:
    // <revoker>..._replaces_<revokee>..._with_<new>...
    let revoker_uncompressed = derive_uncompressed_pubkey_from_priv(&revoker.privkey_hex)
        .map_err(|e| format!("derive revoker pubkey: {e:#}"))?;
    let new_uncompressed = derive_uncompressed_pubkey_from_priv(&new_delegatee.privkey_hex)
        .map_err(|e| format!("derive new-delegatee pubkey: {e:#}"))?;
    let revoker_x = x_only_hex_from_uncompressed_0x04(&revoker_uncompressed)?;
    let revokee_x = x_only_hex_from_uncompressed_0x04(&revokee.pubkey_uncompressed)?;
    let new_x = x_only_hex_from_uncompressed_0x04(&new_uncompressed)?;

    Ok(BuildOpConfig {
        op_label: "Re-delegation".to_string(),
        doc,
        unpaid_filename: redelegation_unpaid_filename(&revoker_x, &revokee_x, &new_x),
        paid_filename: redelegation_paid_filename(&revoker_x, &revokee_x, &new_x, PaidMode::SelfPaid),
        unpaid_readme: README_NEEDS_PAYMENT,
        paid_readme: README_READY_TO_BROADCAST,
        unpaid_folder_basename: "Inkan_Build_Redelegation_Unpaid".to_string(),
        paid_folder_basename: "Inkan_Build_Redelegation_Self_Paid".to_string(),
    })
}

/// Resolve the custom-(dis)avowal-period inputs to the four u64
/// values the core builder takes, disavowal (revocation) pair first —
/// the transaction's internal revoke-then-delegate order. Checkbox
/// unchecked and empty fields both mean 0, the contract's sentinel —
/// identical transaction either way.
fn period_values(state: &State) -> Result<(u64, u64, u64, u64), String> {
    if !state.custom_periods {
        return Ok((0, 0, 0, 0));
    }
    let disavowal_start = parse_period_field(&state.disavowal_start_time, "Disavowal start time")?;
    let disavowal_end = parse_period_field(&state.disavowal_end_time, "Disavowal end time")?;
    let avowal_start = parse_period_field(&state.avowal_start_time, "Avowal start time")?;
    let avowal_end = parse_period_field(&state.avowal_end_time, "Avowal end time")?;
    Ok((disavowal_start, disavowal_end, avowal_start, avowal_end))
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
        PromptTarget::Revoker => state.revoker_path.clone(),
        PromptTarget::Revokee => state.revokee_path.clone(),
        PromptTarget::NewDelegatee => state.new_delegatee_path.clone(),
    };
    if path.trim().is_empty() {
        let err = Some("Key file path cannot be empty.".to_string());
        match target {
            PromptTarget::Revoker => state.revoker_load_error = err,
            PromptTarget::Revokee => state.revokee_load_error = err,
            PromptTarget::NewDelegatee => state.new_delegatee_load_error = err,
        }
        return;
    }
    match target {
        PromptTarget::Revoker => state.revoker_load_error = None,
        PromptTarget::Revokee => state.revokee_load_error = None,
        PromptTarget::NewDelegatee => state.new_delegatee_load_error = None,
    }
    let result = match target {
        PromptTarget::Revoker => load_priv_file(&path, "").map(LoadedAny::Priv),
        PromptTarget::Revokee => load_pair_file(&path, "").map(LoadedAny::Pair),
        PromptTarget::NewDelegatee => load_priv_file(&path, "").map(LoadedAny::Priv),
    };
    match result {
        Ok(LoadedAny::Priv(l)) => match target {
            PromptTarget::Revoker => state.revoker_loaded = Some(l),
            PromptTarget::NewDelegatee => state.new_delegatee_loaded = Some(l),
            PromptTarget::Revokee => unreachable!(),
        },
        Ok(LoadedAny::Pair(l)) => state.revokee_loaded = Some(l),
        Err(_) => {
            match target {
                PromptTarget::Revoker => state.revoker_loaded = None,
                PromptTarget::Revokee => state.revokee_loaded = None,
                PromptTarget::NewDelegatee => state.new_delegatee_loaded = None,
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

enum LoadedAny {
    Priv(PrivKeyLoaded),
    Pair(PairLoaded),
}

fn load_priv_file(path: &str, password: &str) -> Result<PrivKeyLoaded, String> {
    let p = std::path::Path::new(path.trim());
    let loaded = read_key_from_file(p, KeyKind::Private, password)
        .map_err(|e| format!("Could not load key file: {e:#}"))?;
    let address = eth_address_string_from_priv_input(&loaded.value)
        .map_err(|e| format!("Could not derive ETH address: {e:#}"))?;
    Ok(PrivKeyLoaded {
        source_filename: loaded.source_filename,
        privkey_hex: loaded.value,
        address,
    })
}

fn load_pair_file(path: &str, password: &str) -> Result<PairLoaded, String> {
    let p = std::path::Path::new(path.trim());
    let pair = read_key_pair_from_file(p, password)
        .map_err(|e| format!("Could not load key file: {e:#}"))?;
    let pubkey = match pair.pubkey.clone() {
        Some(pk) => pk,
        None => match pair.privkey.as_deref() {
            Some(pk_priv) => derive_uncompressed_pubkey_from_priv(pk_priv)
                .map_err(|e| format!("Could not derive pubkey from privkey: {e:#}"))?,
            None => {
                return Err(
                    "Revokee key file contains neither a public key nor a private key."
                        .to_string(),
                )
            }
        },
    };
    let address = pair
        .privkey
        .as_deref()
        .and_then(|p| eth_address_string_from_priv_input(p).ok());
    Ok(PairLoaded {
        source_filename: pair.source_filename,
        privkey_hex: pair.privkey,
        pubkey_uncompressed: pubkey,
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
        components::dark_modal(ctx, "build_redelegation_password_modal", |ui| {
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
            let result = match target {
                PromptTarget::Revoker => load_priv_file(&path, &password).map(LoadedAny::Priv),
                PromptTarget::Revokee => load_pair_file(&path, &password).map(LoadedAny::Pair),
                PromptTarget::NewDelegatee => {
                    load_priv_file(&path, &password).map(LoadedAny::Priv)
                }
            };
            match result {
                Ok(LoadedAny::Priv(l)) => {
                    match target {
                        PromptTarget::Revoker => {
                            state.revoker_loaded = Some(l);
                            state.revoker_load_error = None;
                        }
                        PromptTarget::NewDelegatee => {
                            state.new_delegatee_loaded = Some(l);
                            state.new_delegatee_load_error = None;
                        }
                        PromptTarget::Revokee => unreachable!(),
                    }
                    state.password_prompt = None;
                }
                Ok(LoadedAny::Pair(l)) => {
                    state.revokee_loaded = Some(l);
                    state.revokee_load_error = None;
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
        assert_eq!(period_values(&State::default()), Ok((0, 0, 0, 0)));
        let state = State {
            disavowal_start_time: "not a number".into(),
            disavowal_end_time: "1".into(),
            avowal_start_time: "2".into(),
            avowal_end_time: "junk".into(),
            ..State::default()
        };
        assert_eq!(period_values(&state), Ok((0, 0, 0, 0)));
    }

    #[test]
    fn checked_empty_fields_mean_zero() {
        let state = State {
            custom_periods: true,
            ..State::default()
        };
        assert_eq!(period_values(&state), Ok((0, 0, 0, 0)));
        let state = State {
            custom_periods: true,
            disavowal_start_time: "   ".into(),
            disavowal_end_time: "\t".into(),
            avowal_start_time: String::new(),
            avowal_end_time: " ".into(),
            ..State::default()
        };
        assert_eq!(period_values(&state), Ok((0, 0, 0, 0)));
    }

    #[test]
    fn explicit_zero_equals_empty() {
        let state = State {
            custom_periods: true,
            disavowal_start_time: "0".into(),
            disavowal_end_time: "0".into(),
            avowal_start_time: "0".into(),
            avowal_end_time: "0".into(),
            ..State::default()
        };
        assert_eq!(period_values(&state), Ok((0, 0, 0, 0)));
    }

    #[test]
    fn values_are_trimmed_and_ordered_disavowal_first() {
        let state = State {
            custom_periods: true,
            disavowal_start_time: " 10 ".into(),
            disavowal_end_time: "20".into(),
            avowal_start_time: "30".into(),
            avowal_end_time: " 40".into(),
            ..State::default()
        };
        assert_eq!(period_values(&state), Ok((10, 20, 30, 40)));
    }

    #[test]
    fn non_numeric_input_yields_exact_label_error() {
        for (field, label) in [
            (0, "Disavowal start time"),
            (1, "Disavowal end time"),
            (2, "Avowal start time"),
            (3, "Avowal end time"),
        ] {
            let mut state = State {
                custom_periods: true,
                ..State::default()
            };
            *match field {
                0 => &mut state.disavowal_start_time,
                1 => &mut state.disavowal_end_time,
                2 => &mut state.avowal_start_time,
                _ => &mut state.avowal_end_time,
            } = "soon".into();
            assert_eq!(
                period_values(&state),
                Err(format!("{label} must be a non-negative integer."))
            );
        }

        let state = State {
            custom_periods: true,
            disavowal_end_time: "-5".into(),
            ..State::default()
        };
        assert_eq!(
            period_values(&state),
            Err("Disavowal end time must be a non-negative integer.".to_string())
        );

        let state = State {
            custom_periods: true,
            avowal_start_time: "99999999999999999999999999".into(),
            ..State::default()
        };
        assert_eq!(
            period_values(&state),
            Err("Avowal start time must be a non-negative integer.".to_string())
        );
    }
}
