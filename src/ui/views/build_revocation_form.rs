//! Build revocation form.
//!
//! Inputs:
//!   - Revoker key file (zip-aware picker; password modal pops if
//!     encrypted). Must contain a private key.
//!   - Revokee key file (same picker). May contain a private key, a
//!     public key, or both. At least one is required.
//!   - "Custom disavowal period" checkbox; when checked, reveals the
//!     "Disavowal start time" and "Disavowal end time" fields (unix
//!     seconds; empty means 0, the contract's sentinel).
//!   - Revoker's pending account nonce (text).
//!   - Revoker's intent nonce (text).
//!
//! On Continue: if the revokee file gave us only a privkey, the
//! pubkey is derived; if only a pubkey, the privkey passed to the
//! doc-builder is the empty string. The instruction document is
//! built via
//! `core::sponsored_identity_bundle::build_revocation_instruction_doc`
//! (async, bridged via pollster) and `BuildPaymentChoice` is pushed
//! configured for revocation.

use tempfile::TempDir;

use crate::core::build_payment_artifacts::BuildOpConfig;
use crate::core::identity_artifacts::{
    revocation_paid_filename, revocation_unpaid_filename, x_only_hex_from_uncompressed_0x04,
    PaidMode,
};
use crate::core::key_utils::{eoa_pending_account_nonce_field_label, eth_address_string_from_priv_input};
use crate::core::quick_kpr::derive_uncompressed_pubkey_from_priv;
use crate::core::read_key_file::{read_key_from_file, read_key_pair_from_file, KeyKind};
use crate::core::sponsored_identity_bundle::build_revocation_instruction_doc;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{build_payment_choice, Transition, View};

const README_NEEDS_PAYMENT: &str =
    include_str!("../../assets/README_revocation_needs_payment.txt");
const README_READY_TO_BROADCAST: &str =
    include_str!("../../assets/README_revocation_ready_to_broadcast.txt");

#[derive(Default)]
pub struct State {
    pub revoker_path: String,
    pub revoker_loaded: Option<RevokerLoaded>,
    pub revoker_load_error: Option<String>,

    pub revokee_path: String,
    pub revokee_loaded: Option<RevokeeLoaded>,
    pub revokee_load_error: Option<String>,

    pub custom_disavowal_period: bool,
    pub disavowal_start_time: String,
    pub disavowal_end_time: String,
    pub pending_account_nonce: String,
    pub delegate_intent_nonce: String,

    pub error: Option<String>,
    pub temp_dirs: Vec<TempDir>,
    pub password_prompt: Option<PasswordPromptState>,
    pub last_drawn_frame: Option<u64>,
}

#[derive(Clone)]
pub struct RevokerLoaded {
    pub source_filename: String,
    pub privkey_hex: zeroize::Zeroizing<String>,
    pub address: String,
}

#[derive(Clone)]
pub struct RevokeeLoaded {
    pub source_filename: String,
    pub privkey_hex: Option<zeroize::Zeroizing<String>>,
    pub pubkey_uncompressed: String,
    pub address: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PromptTarget {
    Revoker,
    Revokee,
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
            PickPurpose::BuildRevocationRevoker => {
                state.revoker_path = result.path.to_string_lossy().into_owned();
                if let Some(td) = result.temp_dir {
                    state.temp_dirs.push(td);
                }
                match load_revoker_file(&state.revoker_path, &result.password) {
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
            PickPurpose::BuildRevocationRevokee => {
                state.revokee_path = result.path.to_string_lossy().into_owned();
                if let Some(td) = result.temp_dir {
                    state.temp_dirs.push(td);
                }
                match load_revokee_file(&state.revokee_path, &result.password) {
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
            _ => {}
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Build revocation");
        components::paragraph(
            ui,
            "Build an Inkan revocation instruction envelope. The revoker \
             revokes the signing authority previously delegated to the \
             revokee.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

            ui.label(egui::RichText::new("Revoker key file").strong());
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
                                "Pick the revoker key file",
                                PickPurpose::BuildRevocationRevoker,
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
                ui.indent("build_rev_revoker_loaded", |ui| {
                    ui.label(format!("Loaded from: {}", loaded.source_filename));
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("ETH address: ").strong());
                        ui.label(&loaded.address);
                    });
                });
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
                                PickPurpose::BuildRevocationRevokee,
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
                ui.indent("build_rev_revokee_loaded", |ui| {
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
            ui.add_space(theme::PARAGRAPH_SPACING);

            ui.checkbox(&mut state.custom_disavowal_period, "Custom disavowal period");
            ui.add_space(theme::PARAGRAPH_SPACING);
            if state.custom_disavowal_period {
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

fn validate_and_build(state: &State) -> Result<BuildOpConfig, String> {
    let revoker = state
        .revoker_loaded
        .as_ref()
        .ok_or_else(|| "Load the revoker key file first.".to_string())?;
    let revokee = state
        .revokee_loaded
        .as_ref()
        .ok_or_else(|| "Load the revokee key file first.".to_string())?;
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
    let (disavowal_start, disavowal_end) = disavowal_period_values(state)?;

    let revokee_priv = revokee.privkey_hex.clone().unwrap_or_default();
    let doc = pollster::block_on(build_revocation_instruction_doc(
        &revoker.privkey_hex,
        &revokee_priv,
        &revokee.pubkey_uncompressed,
        disavowal_start,
        disavowal_end,
        pending_nonce,
        intent_nonce,
    ))
    .map_err(|e| format!("Could not build revocation instruction envelope: {e:#}"))?;

    // Self-describing filenames: <revoker>..._revokes_<revokee>...
    let revoker_uncompressed = derive_uncompressed_pubkey_from_priv(&revoker.privkey_hex)
        .map_err(|e| format!("derive revoker pubkey: {e:#}"))?;
    let revoker_x = x_only_hex_from_uncompressed_0x04(&revoker_uncompressed)?;
    // Revokee may have only the pubkey loaded (no privkey); use that
    // path when available, otherwise derive from the revokee privkey.
    let revokee_x = x_only_hex_from_uncompressed_0x04(&revokee.pubkey_uncompressed)?;

    Ok(BuildOpConfig {
        op_label: "Revocation".to_string(),
        doc,
        unpaid_filename: revocation_unpaid_filename(&revoker_x, &revokee_x),
        paid_filename: revocation_paid_filename(&revoker_x, &revokee_x, PaidMode::SelfPaid),
        unpaid_readme: README_NEEDS_PAYMENT,
        paid_readme: README_READY_TO_BROADCAST,
        unpaid_folder_basename: "Inkan_Build_Revocation_Unpaid".to_string(),
        paid_folder_basename: "Inkan_Build_Revocation_Self_Paid".to_string(),
    })
}

/// Resolve the custom-disavowal-period inputs to the two u64 values
/// the core builder takes. Checkbox unchecked and empty fields both
/// mean 0, the contract's sentinel — identical transaction either way.
fn disavowal_period_values(state: &State) -> Result<(u64, u64), String> {
    if !state.custom_disavowal_period {
        return Ok((0, 0));
    }
    let start = parse_period_field(&state.disavowal_start_time, "Disavowal start time")?;
    let end = parse_period_field(&state.disavowal_end_time, "Disavowal end time")?;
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
        PromptTarget::Revoker => state.revoker_path.clone(),
        PromptTarget::Revokee => state.revokee_path.clone(),
    };
    if path.trim().is_empty() {
        let err = Some("Key file path cannot be empty.".to_string());
        match target {
            PromptTarget::Revoker => state.revoker_load_error = err,
            PromptTarget::Revokee => state.revokee_load_error = err,
        }
        return;
    }
    match target {
        PromptTarget::Revoker => state.revoker_load_error = None,
        PromptTarget::Revokee => state.revokee_load_error = None,
    }
    let result = match target {
        PromptTarget::Revoker => load_revoker_file(&path, "").map(LoadedAny::Revoker),
        PromptTarget::Revokee => load_revokee_file(&path, "").map(LoadedAny::Revokee),
    };
    match result {
        Ok(LoadedAny::Revoker(l)) => state.revoker_loaded = Some(l),
        Ok(LoadedAny::Revokee(l)) => state.revokee_loaded = Some(l),
        Err(_) => {
            match target {
                PromptTarget::Revoker => state.revoker_loaded = None,
                PromptTarget::Revokee => state.revokee_loaded = None,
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
    Revoker(RevokerLoaded),
    Revokee(RevokeeLoaded),
}

fn load_revoker_file(path: &str, password: &str) -> Result<RevokerLoaded, String> {
    let p = std::path::Path::new(path.trim());
    let loaded = read_key_from_file(p, KeyKind::Private, password)
        .map_err(|e| format!("Could not load revoker key file: {e:#}"))?;
    let address = eth_address_string_from_priv_input(&loaded.value)
        .map_err(|e| format!("Could not derive ETH address: {e:#}"))?;
    Ok(RevokerLoaded {
        source_filename: loaded.source_filename,
        privkey_hex: loaded.value,
        address,
    })
}

fn load_revokee_file(path: &str, password: &str) -> Result<RevokeeLoaded, String> {
    let p = std::path::Path::new(path.trim());
    let pair = read_key_pair_from_file(p, password)
        .map_err(|e| format!("Could not load revokee key file: {e:#}"))?;
    let pubkey = match pair.pubkey.clone() {
        Some(pk) => pk,
        None => match pair.privkey.as_deref() {
            Some(pk_priv) => derive_uncompressed_pubkey_from_priv(pk_priv)
                .map_err(|e| format!("Could not derive pubkey from revokee privkey: {e:#}"))?,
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
    Ok(RevokeeLoaded {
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
        components::dark_modal(ctx, "build_revocation_password_modal", |ui| {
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
                PromptTarget::Revoker => load_revoker_file(&path, &password).map(LoadedAny::Revoker),
                PromptTarget::Revokee => load_revokee_file(&path, &password).map(LoadedAny::Revokee),
            };
            match result {
                Ok(LoadedAny::Revoker(l)) => {
                    state.revoker_loaded = Some(l);
                    state.revoker_load_error = None;
                    state.password_prompt = None;
                }
                Ok(LoadedAny::Revokee(l)) => {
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
        assert_eq!(disavowal_period_values(&State::default()), Ok((0, 0)));
        let state = State {
            disavowal_start_time: "not a number".into(),
            disavowal_end_time: "999".into(),
            ..State::default()
        };
        assert_eq!(disavowal_period_values(&state), Ok((0, 0)));
    }

    #[test]
    fn checked_empty_fields_mean_zero() {
        let state = State {
            custom_disavowal_period: true,
            ..State::default()
        };
        assert_eq!(disavowal_period_values(&state), Ok((0, 0)));
        let state = State {
            custom_disavowal_period: true,
            disavowal_start_time: "   ".into(),
            disavowal_end_time: "\t".into(),
            ..State::default()
        };
        assert_eq!(disavowal_period_values(&state), Ok((0, 0)));
    }

    #[test]
    fn explicit_zero_equals_empty() {
        let state = State {
            custom_disavowal_period: true,
            disavowal_start_time: "0".into(),
            disavowal_end_time: "0".into(),
            ..State::default()
        };
        assert_eq!(disavowal_period_values(&state), Ok((0, 0)));
    }

    #[test]
    fn values_are_trimmed_and_parsed() {
        let state = State {
            custom_disavowal_period: true,
            disavowal_start_time: " 1700000003 ".into(),
            disavowal_end_time: "1800000004".into(),
            ..State::default()
        };
        assert_eq!(
            disavowal_period_values(&state),
            Ok((1_700_000_003, 1_800_000_004))
        );
    }

    #[test]
    fn non_numeric_input_yields_exact_label_error() {
        let state = State {
            custom_disavowal_period: true,
            disavowal_start_time: "soon".into(),
            ..State::default()
        };
        assert_eq!(
            disavowal_period_values(&state),
            Err("Disavowal start time must be a non-negative integer.".to_string())
        );

        let state = State {
            custom_disavowal_period: true,
            disavowal_end_time: "-5".into(),
            ..State::default()
        };
        assert_eq!(
            disavowal_period_values(&state),
            Err("Disavowal end time must be a non-negative integer.".to_string())
        );

        let state = State {
            custom_disavowal_period: true,
            disavowal_start_time: "99999999999999999999999999".into(),
            ..State::default()
        };
        assert_eq!(
            disavowal_period_values(&state),
            Err("Disavowal start time must be a non-negative integer.".to_string())
        );
    }
}
