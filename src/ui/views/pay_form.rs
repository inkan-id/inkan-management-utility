//! Set-up-payment form, second screen of the
//! Pay-for-On-Chain-Deployment flow.
//!
//! Inputs:
//!   - Payer key file: loaded via the in-app zip-aware file picker.
//!     First tries loading with an empty password (so plaintext signer
//!     files load straight through). On failure, pops a small password
//!     modal — same pattern as Quick KPR.
//!   - Starting nonce (text)
//!   - Gas limit per tx, max fee per gas, max priority fee per gas —
//!     pre-filled with `core::defaults::Defaults` constants.
//!
//! Submit ("Build Sponsor Tx Batch (Offline)"):
//!   1. Validate text fields and that the payer key is loaded.
//!   2. Open a native folder picker for the output directory
//!      (defaults to `save_default` — parent of the instruction file
//!      or, when the instruction came from a zip, the zip's parent).
//!   3. Run `build_signed_sponsor_tx_batch` (async, bridged via
//!      pollster::block_on per existing GUI convention).
//!   4. Push `PayConfirm` with the preview.

use std::path::PathBuf;

use ethers_core::types::U256;
use serde_json::Value;
use tempfile::TempDir;

use crate::core::build_payment_artifacts::BuildOpConfig;
use crate::core::defaults::Defaults;
use crate::core::key_utils::eth_address_string_from_priv_input;
use crate::core::read_key_file::{read_key_from_file, KeyKind};
use crate::core::sponsor_batch_builder::{build_signed_sponsor_tx_batch, SponsorBuildParams};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{pay_confirm, Transition, View};

pub struct State {
    /// Read-only context line at the top. `Some(path)` when the
    /// envelope was loaded from a file (the Pay-for-On-Chain-Deployment
    /// menu); `None` when the envelope was just built in-session by a
    /// Build-* flow (so there is no source file to display).
    pub instruction_path: Option<PathBuf>,
    /// Output of `load_and_verify_instruction_file` — passed into
    /// `build_signed_sponsor_tx_batch` on submit.
    pub envelope: Value,
    /// Default starting dir for the output-directory folder picker.
    pub save_default: Option<PathBuf>,
    /// Set when this form was reached from a Build-* flow. The
    /// downstream Confirm screen uses it (when `Some`) to write the
    /// op-specific `*_READY_TO_BROADCAST.json` + README via
    /// `core::build_payment_artifacts::write_paid_artifacts`. When
    /// `None`, Confirm falls back to the generic timestamped batch
    /// writer used by the Pay-for-On-Chain-Deployment menu.
    pub op_config: Option<BuildOpConfig>,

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
    /// Constructor used by the Pay-for-On-Chain-Deployment menu —
    /// envelope was loaded from an instruction file. The caller
    /// reconstructs an `op_config` (with `PaidMode::SponsorPaid`) via
    /// `op_config_for_pay_from_envelope` so the resulting paid
    /// artifact gets a self-describing filename. The offline verifier
    /// only accepts envelope kinds the helper recognizes, so under
    /// normal operation `op_config` is always `Some`; if the two ever
    /// disagree the writer hard-errors rather than falling back.
    pub fn from_instruction_file(
        instruction_path: PathBuf,
        envelope: Value,
        save_default: Option<PathBuf>,
        op_config: Option<BuildOpConfig>,
    ) -> Self {
        Self::new_inner(Some(instruction_path), envelope, save_default, op_config)
    }

    /// Constructor used by the Build-* flows — envelope was just
    /// built in-session and the op-specific filenames + READMEs
    /// travel down to Confirm via `op_config`.
    pub fn from_build_flow(
        envelope: Value,
        save_default: Option<PathBuf>,
        op_config: BuildOpConfig,
    ) -> Self {
        Self::new_inner(None, envelope, save_default, Some(op_config))
    }

    fn new_inner(
        instruction_path: Option<PathBuf>,
        envelope: Value,
        save_default: Option<PathBuf>,
        op_config: Option<BuildOpConfig>,
    ) -> Self {
        Self {
            instruction_path,
            envelope,
            save_default,
            op_config,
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
        if matches!(result.purpose, PickPurpose::PayPayerKey) {
            state.payer_key_path = result.path.to_string_lossy().into_owned();
            if let Some(td) = result.temp_dir {
                state.temp_dirs.push(td);
            }
            // Picker validated the password inline — load with it
            // directly so the user isn't prompted twice. (The form's
            // own password modal is reserved for the typed-path case
            // where the picker isn't involved.)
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
        if let Some(path) = &state.instruction_path {
            components::paragraph(ui, "Paying for:");
            ui.indent("pay_form_paying_for", |ui| {
                components::filename_label(ui, path.display().to_string());
            });
            ui.add_space(theme::PARAGRAPH_SPACING);
        }

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

            // ── Payer key file slot ─────────────────────────────────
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
                                PickPurpose::PayPayerKey,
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
                ui.indent("pay_form_payer_loaded", |ui| {
                    ui.label(format!("Loaded from: {}", loaded.source_filename));
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("ETH address: ").strong());
                        ui.label(&loaded.address);
                    });
                });
            }
            ui.add_space(theme::PARAGRAPH_SPACING);

            // ── Nonce + gas ────────────────────────────────────────
            let nonce_label = "Payer's next transaction number (nonce)";
            components::form_row(ui, nonce_label, |ui| {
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
                            transition = Transition::Push(View::PayConfirm(
                                pay_confirm::State::new(preview),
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

/// Preview computed on form submit; passed to the Confirm screen so
/// it can render the gas/cost summary without re-running the builder.
/// `save_default` is the dir the Confirm screen should pre-fill the
/// folder picker with when the user clicks "Write Batch".
/// `op_config` carries the op-specific filenames + READMEs when the
/// preview originated from a Build-* flow; otherwise `None` and the
/// generic timestamped batch writer is used (Pay-for-On-Chain-Deployment
/// case).
pub struct SponsorBatchPreview {
    pub batch: Value,
    pub tx_count: usize,
    pub gas_limit_per_tx: u64,
    pub sum_gas: String,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
    pub worst_case_wei: String,
    pub worst_case_eth: String,
    pub save_default: Option<PathBuf>,
    pub op_config: Option<BuildOpConfig>,
}

fn validate_and_build(state: &State) -> Result<SponsorBatchPreview, String> {
    let payer = state
        .payer_key_loaded
        .as_ref()
        .ok_or_else(|| "Load the payer key file first.".to_string())?;

    let starting_nonce: u64 = state
        .starting_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Payer's next transaction number (nonce) must be a non-negative integer."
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
    // Async builder bridged via pollster — same pattern as quick_identity / quick_kpr.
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

    Ok(SponsorBatchPreview {
        batch,
        tx_count,
        gas_limit_per_tx,
        sum_gas,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        worst_case_wei: worst_case.to_string(),
        worst_case_eth: format_wei_as_eth(worst_case),
        save_default: state.save_default.clone(),
        op_config: state.op_config.clone(),
    })
}

/// Render fixed-point ETH from a wei `U256` (18 decimals, trailing zeros trimmed).
pub fn format_wei_as_eth(wei: U256) -> String {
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

/// First-pass load: try the file with an empty password. If that
/// fails (e.g. the file is encrypted), pop the password modal so the
/// user can supply a password and retry.
fn try_load_payer_key(state: &mut State) {
    if state.payer_key_path.trim().is_empty() {
        state.payer_key_load_error = Some("Payer key file path cannot be empty.".to_string());
        return;
    }
    state.payer_key_load_error = None;
    match load_payer_key_file(&state.payer_key_path, "") {
        Ok(loaded) => {
            state.payer_key_loaded = Some(loaded);
        }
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
    let path_trim = path.trim();
    if path_trim.is_empty() {
        return Err("Payer key file path cannot be empty.".to_string());
    }
    let p = std::path::Path::new(path_trim);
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

/// Same modal mechanics as `quick_kpr_form::draw_password_modal`:
/// rendered when `state.password_prompt` is `Some`, OK retries the
/// load and either succeeds or shows the error inside the modal.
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
        components::dark_modal(ctx, "pay_password_required_modal", |ui| {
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
        ModalAction::Cancel => {
            state.password_prompt = None;
        }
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
