//! Build Inkan Identity — self-pay payer-params form. Same shape as
//! the regular `pay_form` (load payer key file, enter nonce + gas
//! params), but produces a preview that knows it has to write the
//! whole identity bundle (not just a single signed-batch JSON) at
//! commit time.
//!
//! On submit: builds the signed sponsor tx batch via
//! `build_signed_sponsor_tx_batch` (async, pollster) and pushes
//! `BuildIdentitySelfPayConfirm` carrying the preview, the
//! `DraftIdentity`, and the per-key passwords.

use ethers_core::types::U256;
use serde_json::Value;
use tempfile::TempDir;

use crate::core::defaults::Defaults;
use crate::core::identity_artifacts::DraftIdentity;
use crate::core::key_utils::{eoa_pending_account_nonce_field_label, eth_address_string_from_priv_input};
use crate::core::read_key_file::{read_key_from_file, KeyKind};
use crate::core::sponsor_batch_builder::{build_signed_sponsor_tx_batch, SponsorBuildParams};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{build_identity_self_pay_confirm, Transition, View};

pub struct State {
    pub draft: DraftIdentity,
    pub passwords: Vec<zeroize::Zeroizing<String>>,
    pub envelope: Value,

    pub payer_key_path: String,
    pub payer_key_loaded: Option<PayerKeyLoaded>,
    pub payer_key_load_error: Option<String>,

    pub starting_nonce: String,
    pub gas_limit_per_tx: String,
    pub max_fee_per_gas: String,
    pub max_priority_fee_per_gas: String,

    pub error: Option<String>,
    pub temp_dirs: Vec<TempDir>,
    pub password_prompt: Option<PasswordPromptState>,
    pub last_drawn_frame: Option<u64>,
}

#[derive(Clone)]
pub struct PayerKeyLoaded {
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

impl State {
    pub fn new(draft: DraftIdentity, passwords: Vec<zeroize::Zeroizing<String>>, envelope: Value) -> Self {
        Self {
            draft,
            passwords,
            envelope,
            payer_key_path: String::new(),
            payer_key_loaded: None,
            payer_key_load_error: None,
            starting_nonce: String::new(),
            gas_limit_per_tx: Defaults::SPONSOR_GAS_LIMIT_PER_TX_DEFAULT.to_string(),
            max_fee_per_gas: Defaults::SPONSOR_MAX_FEE_PER_GAS_DEFAULT.to_string(),
            max_priority_fee_per_gas: Defaults::SPONSOR_MAX_PRIORITY_FEE_PER_GAS_DEFAULT
                .to_string(),
            error: None,
            temp_dirs: Vec::new(),
            password_prompt: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::BuildIdentitySelfPayPayerKey) {
            state.payer_key_path = result.path.to_string_lossy().into_owned();
            if let Some(td) = result.temp_dir {
                state.temp_dirs.push(td);
            }
            // Picker validated the password — load with it directly.
            match load_payer_key_file(&state.payer_key_path, &result.password) {
                Ok(loaded) => {
                    state.payer_key_loaded = Some(loaded);
                    state.payer_key_load_error = None;
                }
                Err(msg) => {
                    state.payer_key_loaded = None;
                    state.payer_key_load_error = Some(msg);
                }
            }
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Set up payment");
        components::paragraph(
            ui,
            "Pay the Ethereum gas fees for the identity creation transactions.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

            ui.label(egui::RichText::new("Payer key file").strong());
            ui.add_space(theme::ITEM_SPACING);
            ui.horizontal(|ui| {
                ui.label("Path:");
                let path_resp = ui.add(
                    components::dark_text_input(&mut state.payer_key_path)
                        .desired_width(360.0),
                );
                if request_focus {
                    path_resp.request_focus();
                }
                if components::monospace_button(ui, "Load from file") {
                    if state.payer_key_path.trim().is_empty() {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_open_file(
                                "Pick the payer key file",
                                PickPurpose::BuildIdentitySelfPayPayerKey,
                            ),
                        ));
                    } else {
                        try_load_payer_key(state);
                    }
                }
            });
            if let Some(err) = &state.payer_key_load_error {
                components::error_banner(ui, err);
            }
            if let Some(loaded) = &state.payer_key_loaded {
                ui.indent("build_id_self_pay_loaded", |ui| {
                    ui.label(format!("Loaded from: {}", loaded.source_filename));
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("ETH address: ").strong());
                        ui.label(&loaded.address);
                    });
                });
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            let nonce_label = state
                .payer_key_loaded
                .as_ref()
                .map(|l| eoa_pending_account_nonce_field_label(&l.privkey_hex))
                .unwrap_or_else(|| {
                    "Account's next transaction number (nonce)".to_string()
                });
            components::form_row(ui, &nonce_label, |ui| {
                ui.add(
                    components::dark_text_input(&mut state.starting_nonce)
                        .desired_width(160.0),
                );
            });
            components::form_row(ui, "Gas limit per transaction", |ui| {
                ui.add(
                    components::dark_text_input(&mut state.gas_limit_per_tx)
                        .desired_width(160.0),
                );
            });
            components::form_row(ui, "Max fee per gas (wei)", |ui| {
                ui.add(
                    components::dark_text_input(&mut state.max_fee_per_gas)
                        .desired_width(200.0),
                );
            });
            components::form_row(ui, "Max priority fee per gas (wei)", |ui| {
                ui.add(
                    components::dark_text_input(&mut state.max_priority_fee_per_gas)
                        .desired_width(200.0),
                );
            });

            ui.add_space(theme::PARAGRAPH_SPACING);
            ui.horizontal(|ui| {
                if components::monospace_button(ui, "Build Sponsor Tx Batch") {
                    match validate_and_build(state) {
                        Ok(preview) => {
                            transition =
                                Transition::Push(View::BuildIdentitySelfPayConfirm(
                                    build_identity_self_pay_confirm::State::new(
                                        preview,
                                        state.draft.clone(),
                                        state.passwords.clone(),
                                    ),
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

pub struct IdentitySelfPayPreview {
    pub batch: Value,
    pub tx_count: usize,
    pub gas_limit_per_tx: u64,
    pub sum_gas: String,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
    pub worst_case_wei: String,
    pub worst_case_eth: String,
}

fn validate_and_build(state: &State) -> Result<IdentitySelfPayPreview, String> {
    let payer = state
        .payer_key_loaded
        .as_ref()
        .ok_or_else(|| "Load the payer key file first.".to_string())?;
    let starting_nonce: u64 = state
        .starting_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Account's next transaction number (nonce) must be a non-negative integer."
                .to_string()
        })?;
    let gas_limit_per_tx: u64 = state
        .gas_limit_per_tx
        .trim()
        .parse()
        .map_err(|_| "Gas limit per transaction must be a non-negative integer.".to_string())?;
    let max_fee_per_gas: u64 = state
        .max_fee_per_gas
        .trim()
        .parse()
        .map_err(|_| "Max fee per gas must be a non-negative integer (wei).".to_string())?;
    let max_priority_fee_per_gas: u64 = state
        .max_priority_fee_per_gas
        .trim()
        .parse()
        .map_err(|_| {
            "Max priority fee per gas must be a non-negative integer (wei).".to_string()
        })?;

    let params = SponsorBuildParams {
        payer_privkey: payer.privkey_hex.clone(),
        starting_nonce,
        gas_limit_per_tx,
        max_fee_per_gas,
        max_priority_fee_per_gas,
    };
    let batch = pollster::block_on(build_signed_sponsor_tx_batch(&state.envelope, &params))
        .map_err(|e| format!("Could not build sponsor tx batch: {e:#}"))?;

    let tx_count = batch
        .get("txCount")
        .and_then(|x| x.as_u64())
        .unwrap_or(0) as usize;
    let sum_gas = batch
        .get("sumGasLimit")
        .and_then(|x| x.as_str())
        .unwrap_or("0")
        .to_string();
    let sum_gas_u256 = U256::from_dec_str(&sum_gas)
        .map_err(|e| format!("internal: sumGasLimit not a decimal integer: {e}"))?;
    let worst_case = sum_gas_u256
        .checked_mul(U256::from(max_fee_per_gas))
        .ok_or_else(|| "Worst-case fee overflow.".to_string())?;

    Ok(IdentitySelfPayPreview {
        batch,
        tx_count,
        gas_limit_per_tx,
        sum_gas,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        worst_case_wei: worst_case.to_string(),
        worst_case_eth: format_wei_as_eth(worst_case),
    })
}

fn format_wei_as_eth(wei: U256) -> String {
    let base = U256::exp10(18);
    let whole = wei / base;
    let frac = wei % base;
    if frac.is_zero() {
        return whole.to_string();
    }
    let mut frac_s = frac.to_string();
    if frac_s.len() < 18 {
        frac_s = format!("{}{}", "0".repeat(18 - frac_s.len()), frac_s);
    }
    while frac_s.ends_with('0') {
        frac_s.pop();
    }
    format!("{whole}.{frac_s}")
}

fn try_load_payer_key(state: &mut State) {
    if state.payer_key_path.trim().is_empty() {
        state.payer_key_load_error = Some("Payer key file path cannot be empty.".to_string());
        return;
    }
    state.payer_key_load_error = None;
    match load_payer_key_file(&state.payer_key_path, "") {
        Ok(loaded) => state.payer_key_loaded = Some(loaded),
        Err(_) => {
            state.payer_key_loaded = None;
            state.password_prompt = Some(PasswordPromptState {
                path: state.payer_key_path.clone(),
                password: zeroize::Zeroizing::new(String::new()),
                password_visible: false,
                error: None,
                focus_set: false,
            });
        }
    }
}

fn load_payer_key_file(path: &str, password: &str) -> Result<PayerKeyLoaded, String> {
    let p = std::path::Path::new(path.trim());
    let loaded = read_key_from_file(p, KeyKind::Private, password)
        .map_err(|e| format!("Could not load payer key file: {e:#}"))?;
    let address = eth_address_string_from_priv_input(&loaded.value)
        .map_err(|e| format!("Could not derive ETH address: {e:#}"))?;
    Ok(PayerKeyLoaded {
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
        components::dark_modal(ctx, "build_id_self_pay_password_modal", |ui| {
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
            match load_payer_key_file(&path, &password) {
                Ok(loaded) => {
                    state.payer_key_loaded = Some(loaded);
                    state.payer_key_load_error = None;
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
