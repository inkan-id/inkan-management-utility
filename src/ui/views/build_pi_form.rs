//! Build Permanent Invalidation form.
//!
//! Inputs:
//!   - Private key file to invalidate (zip-aware picker; password
//!     modal pops automatically if the file is encrypted).
//!   - Pending account nonce (text).
//!   - Delegate intent nonce (text).
//!
//! Submit ("Continue"):
//!   1. Validate, derive privkey hex from loaded file.
//!   2. Build the instruction document via
//!      `core::sponsored_identity_bundle::build_permanent_invalidation_instruction_doc`
//!      (async, bridged via pollster).
//!   3. Push `BuildPaymentChoice` configured for permanent invalidation.

use tempfile::TempDir;

use crate::core::build_payment_artifacts::BuildOpConfig;
use crate::core::identity_artifacts::{
    permanent_invalidation_paid_filename, permanent_invalidation_unpaid_filename,
    x_only_hex_from_uncompressed_0x04, PaidMode,
};
use crate::core::quick_kpr::derive_uncompressed_pubkey_from_priv;
use crate::core::key_utils::{eoa_pending_account_nonce_field_label, eth_address_string_from_priv_input};
use crate::core::read_key_file::{read_key_from_file, KeyKind};
use crate::core::sponsored_identity_bundle::build_permanent_invalidation_instruction_doc;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{build_payment_choice, Transition, View};

const README_NEEDS_PAYMENT: &str =
    include_str!("../../assets/README_permanent_invalidation_needs_payment.txt");
const README_READY_TO_BROADCAST: &str =
    include_str!("../../assets/README_permanent_invalidation_ready_to_broadcast.txt");

#[derive(Default)]
pub struct State {
    pub key_path: String,
    pub key_loaded: Option<KeyLoaded>,
    pub key_load_error: Option<String>,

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

pub struct PasswordPromptState {
    pub path: String,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
    pub error: Option<String>,
    pub focus_set: bool,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::BuildPiKey) {
            state.key_path = result.path.to_string_lossy().into_owned();
            if let Some(td) = result.temp_dir {
                state.temp_dirs.push(td);
            }
            // Picker validated the password — load with it directly
            // and skip the form's own modal.
            match load_key_file(&state.key_path, &result.password) {
                Ok(loaded) => {
                    state.key_loaded = Some(loaded);
                    state.key_load_error = None;
                }
                Err(msg) => {
                    state.key_loaded = None;
                    state.key_load_error = Some(msg);
                }
            }
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Build Permanent Invalidation");
        components::paragraph(
            ui,
            "Build an Inkan permanent-invalidation instruction envelope. The \
             private key is irrevocably retired on-chain — no future \
             delegations from this key will be honored.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

            ui.label(egui::RichText::new("Private key to invalidate (file)").strong());
            ui.add_space(theme::ITEM_SPACING);
            ui.horizontal(|ui| {
                ui.label("Path:");
                let path_resp = ui.add(
                    components::dark_text_input(&mut state.key_path).desired_width(360.0),
                );
                if request_focus {
                    path_resp.request_focus();
                }
                if components::monospace_button(ui, "Load from file") {
                    if state.key_path.trim().is_empty() {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_open_file(
                                "Pick the private key file to invalidate",
                                PickPurpose::BuildPiKey,
                            ),
                        ));
                    } else {
                        try_load_key(state);
                    }
                }
            });
            if let Some(err) = &state.key_load_error {
                components::error_banner(ui, err);
            }
            if let Some(loaded) = &state.key_loaded {
                ui.indent("build_pi_loaded", |ui| {
                    ui.label(format!("Loaded from: {}", loaded.source_filename));
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("ETH address: ").strong());
                        ui.label(&loaded.address);
                    });
                });
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            let nonce_label = state
                .key_loaded
                .as_ref()
                .map(|l| eoa_pending_account_nonce_field_label(&l.privkey_hex))
                .unwrap_or_else(|| {
                    "Account's next transaction number (nonce)".to_string()
                });
            components::form_row(ui, &nonce_label, |ui| {
                ui.add(
                    components::dark_text_input(&mut state.pending_account_nonce)
                        .desired_width(160.0),
                );
            });
            components::form_row(ui, "Account's next Inkan intent number", |ui| {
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
    let loaded = state
        .key_loaded
        .as_ref()
        .ok_or_else(|| "Load the private key file first.".to_string())?;
    let pending_nonce: u64 = state
        .pending_account_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Account's next transaction number (nonce) must be a non-negative integer."
                .to_string()
        })?;
    let intent_nonce: u64 = state.delegate_intent_nonce.trim().parse().map_err(|_| {
        "Account's next Inkan intent number must be a non-negative integer.".to_string()
    })?;

    let doc = pollster::block_on(build_permanent_invalidation_instruction_doc(
        &loaded.privkey_hex,
        pending_nonce,
        intent_nonce,
    ))
    .map_err(|e| format!("Could not build permanent-invalidation instruction envelope: {e:#}"))?;

    // Self-describing filename: PI is reflexive (the key signs an
    // instruction permanently invalidating itself), so only one
    // pubkey prefix appears.
    let key_uncompressed = derive_uncompressed_pubkey_from_priv(&loaded.privkey_hex)
        .map_err(|e| format!("derive key pubkey: {e:#}"))?;
    let key_x = x_only_hex_from_uncompressed_0x04(&key_uncompressed)?;

    Ok(BuildOpConfig {
        op_label: "Permanent invalidation".to_string(),
        doc,
        unpaid_filename: permanent_invalidation_unpaid_filename(&key_x),
        paid_filename: permanent_invalidation_paid_filename(&key_x, PaidMode::SelfPaid),
        unpaid_readme: README_NEEDS_PAYMENT,
        paid_readme: README_READY_TO_BROADCAST,
        unpaid_folder_basename: "Inkan_Build_Permanent_Invalidation_Unpaid".to_string(),
        paid_folder_basename: "Inkan_Build_Permanent_Invalidation_Self_Paid".to_string(),
    })
}

fn try_load_key(state: &mut State) {
    if state.key_path.trim().is_empty() {
        state.key_load_error = Some("Private key file path cannot be empty.".to_string());
        return;
    }
    state.key_load_error = None;
    match load_key_file(&state.key_path, "") {
        Ok(loaded) => state.key_loaded = Some(loaded),
        Err(_) => {
            state.key_loaded = None;
            state.password_prompt = Some(PasswordPromptState {
                path: state.key_path.clone(),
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
        components::dark_modal(ctx, "build_pi_password_modal", |ui| {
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
            let (path, password) = {
                let p = state
                    .password_prompt
                    .as_ref()
                    .expect("submit only fires while prompt is Some");
                (p.path.clone(), p.password.clone())
            };
            match load_key_file(&path, &password) {
                Ok(loaded) => {
                    state.key_loaded = Some(loaded);
                    state.key_load_error = None;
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
