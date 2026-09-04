//! Quick Key Pair Replacement form (first of three screens — file
//! inputs + nonces). On Continue, validates the loaded inputs and
//! pushes the encryption-choice screen. Encryption choice and the
//! password prompt live on their own screens.
//!
//! Password handling: each file slot has only a Path field + Browse
//! button + Load button. If the chosen file turns out to be encrypted,
//! a small modal (`PasswordPromptState`) pops up asking for the
//! password — eye-icon toggle on the password input itself — and
//! retries the load. The user never sees password text fields on
//! the main form; passwords only exist transiently for the duration
//! of the load.

use tempfile::TempDir;

use crate::core::key_utils::eth_address_string_from_priv_input;
use crate::core::quick_kpr::{derive_uncompressed_pubkey_from_priv, QuickKprInputs};
use crate::core::read_key_file::{read_key_from_file, read_key_pair_from_file, KeyKind};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{quick_kpr_encryption_choice, Transition, View};

#[derive(Default)]
pub struct State {
    // Revoker — file holding a private key (encrypted or plaintext).
    pub revoker_path: String,
    pub revoker_loaded: Option<RevokerLoaded>,
    pub revoker_load_error: Option<String>,
    pub revoker_show_priv: bool,

    // Revokee — file holding a key pair (privkey optional, pubkey required).
    pub revokee_path: String,
    pub revokee_loaded: Option<RevokeeLoaded>,
    pub revokee_load_error: Option<String>,
    pub revokee_show_priv: bool,

    // Nonces (typed).
    pub pending_account_nonce: String,
    pub delegate_intent_nonce: String,

    pub error: Option<String>,

    /// Temp directories from zip-extraction; held until the form is
    /// dropped so the chosen paths stay valid.
    pub temp_dirs: Vec<TempDir>,

    /// When set, a password-prompt modal is rendered over the form.
    pub password_prompt: Option<PasswordPromptState>,

    /// Tracks the last frame the view drew, so initial focus on the
    /// revoker key path field re-applies on entry and on every back-pop.
    pub last_drawn_frame: Option<u64>,
}

/// Which slot the password modal is loading into.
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
    /// Set after the modal's first frame so the password field
    /// auto-focuses exactly once.
    pub focus_set: bool,
}

#[derive(Clone)]
pub struct RevokerLoaded {
    pub source_filename: String,
    pub privkey_hex: zeroize::Zeroizing<String>,
    pub pubkey_uncompressed: String,
    pub address: String,
}

#[derive(Clone)]
pub struct RevokeeLoaded {
    pub source_filename: String,
    pub privkey_hex: Option<zeroize::Zeroizing<String>>,
    pub pubkey_uncompressed: String,
    pub address: Option<String>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    // If the in-app file picker (used for Quick KPR's two key-file
    // slots) returned a result while we were popped out of the stack,
    // pick it up and apply it before drawing.
    apply_pending_pick(state);

    let mut transition = Transition::Stay;
    let mut push_picker_for: Option<PickPurpose> = None;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Quick key pair replacement");
        components::paragraph(
            ui,
            "Revoke signing authority from a key pair and re-delegate it to another \
             key pair. The replacement key pair will be automatically generated.",
        );

        ui.label(egui::RichText::new("Please specify:").strong());
        ui.add_space(theme::ITEM_SPACING);
        ui.indent("kpr_specify_bullets", |ui| {
            ui.label(
                "1. the key pair that would like to revoke its delegation of signing \
                 authority (the \"revoker\"); and",
            );
            ui.add_space(theme::ITEM_SPACING);
            ui.label(
                "2. the key pair from which the delegated signing authority should be \
                 revoked (the \"revokee\").",
            );
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        // ── Revoker file slot ────────────────────────────────────
        ui.label(egui::RichText::new("Revoker key file").strong());
        ui.add_space(theme::ITEM_SPACING);
        let request_revoker_focus =
            components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
        ui.horizontal(|ui| {
            ui.label("Path:");
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.revoker_path)
                    .desired_width(360.0)
                    .font(egui::TextStyle::Monospace)
                    .text_color(components::DARK_TEXT_ON_LIGHT),
            );
            if request_revoker_focus {
                resp.request_focus();
            }
            if components::monospace_button(ui, "Load from file") {
                if state.revoker_path.trim().is_empty() {
                    push_picker_for = Some(PickPurpose::KprRevoker);
                } else {
                    try_load_revoker(state);
                }
            }
        });
                if let Some(err) = &state.revoker_load_error {
            components::error_banner(ui, err);
        }
        if let Some(loaded) = &state.revoker_loaded {
            ui.indent("revoker_loaded", |ui| {
                ui.label(format!("Loaded from: {}", loaded.source_filename));
                label_value_mono(ui, "pubkey:  ", &loaded.pubkey_uncompressed);
                label_value_mono(ui, "address: ", &loaded.address);
                let priv_label = if state.revoker_show_priv {
                    "Hide private key"
                } else {
                    "Show private key"
                };
                if components::monospace_button(ui, priv_label) {
                    state.revoker_show_priv = !state.revoker_show_priv;
                }
                if state.revoker_show_priv {
                    label_value_mono(ui, "privkey: ", &loaded.privkey_hex);
                }
            });
        }
        ui.add_space(theme::PARAGRAPH_SPACING);

        // ── Revokee file slot ────────────────────────────────────
        ui.label(egui::RichText::new("Revokee key file").strong());
        ui.add_space(theme::ITEM_SPACING);
        ui.horizontal(|ui| {
            ui.label("Path:");
            ui.add(
                egui::TextEdit::singleline(&mut state.revokee_path)
                    .desired_width(360.0)
                    .font(egui::TextStyle::Monospace)
                    .text_color(components::DARK_TEXT_ON_LIGHT),
            );
            if components::monospace_button(ui, "Load from file") {
                if state.revokee_path.trim().is_empty() {
                    push_picker_for = Some(PickPurpose::KprRevokee);
                } else {
                    try_load_revokee(state);
                }
            }
        });
        if let Some(err) = &state.revokee_load_error {
            components::error_banner(ui, err);
        }
        if let Some(loaded) = &state.revokee_loaded {
            ui.indent("revokee_loaded", |ui| {
                ui.label(format!("Loaded from: {}", loaded.source_filename));
                label_value_mono(ui, "pubkey:  ", &loaded.pubkey_uncompressed);
                if let Some(addr) = &loaded.address {
                    label_value_mono(ui, "address: ", addr);
                }
                if loaded.privkey_hex.is_some() {
                    let priv_label = if state.revokee_show_priv {
                        "Hide private key"
                    } else {
                        "Show private key"
                    };
                    if components::monospace_button(ui, priv_label) {
                        state.revokee_show_priv = !state.revokee_show_priv;
                    }
                    if state.revokee_show_priv {
                        if let Some(p) = &loaded.privkey_hex {
                            label_value_mono(ui, "privkey: ", p);
                        }
                    }
                }
            });
        }
        ui.add_space(theme::PARAGRAPH_SPACING);

        // ── Nonces ───────────────────────────────────────────────
        components::form_row(
            ui,
            "Revoker's next transaction number (nonce)",
            |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.pending_account_nonce)
                        .desired_width(160.0)
                        .font(egui::TextStyle::Monospace)
                        .text_color(components::DARK_TEXT_ON_LIGHT),
                );
            },
        );
        components::form_row(ui, "Revoker's next Inkan intent number", |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.delegate_intent_nonce)
                    .desired_width(160.0)
                    .font(egui::TextStyle::Monospace)
                    .text_color(components::DARK_TEXT_ON_LIGHT),
            );
        });

        ui.add_space(16.0);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Continue") {
                match build_inputs(state) {
                    Ok(inputs) => {
                        transition = Transition::Push(View::QuickKprEncryptionChoice(
                            quick_kpr_encryption_choice::State::new(inputs),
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

    // ── Password modal — only when state.password_prompt is Some ───
    draw_password_modal(state, ctx);

    // If a "Load from file" button was clicked with an empty path
    // field this frame, push the in-app file picker. The picker will
    // pop and stash a result; `apply_pending_pick` (called at the top
    // of next frame's draw) folds it into the relevant slot.
    if let Some(purpose) = push_picker_for {
        let title = match purpose {
            PickPurpose::KprRevoker => "Pick the revoker key file",
            PickPurpose::KprRevokee => "Pick the revokee key file",
            // Form only ever pushes its own two purposes.
            _ => "(internal)",
        };
        return Transition::Push(View::FilePicker(file_picker_view::State::new_open_file(
            title, purpose,
        )));
    }

    transition
}

/// Modal that appears when a Browse / Load attempt failed (most
/// likely because the file is encrypted). The user enters the
/// password; OK retries the load and either succeeds (modal closes,
/// loaded data stored) or shows the error in the modal so they can
/// retry. Eye icon on the password input itself.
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
        components::dark_modal(ctx, "password_required_modal", |ui| {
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
            let (target, path, password) = {
                let p = state
                    .password_prompt
                    .as_ref()
                    .expect("submit only fires while prompt is Some");
                (p.target, p.path.clone(), p.password.clone())
            };
            match target {
                PromptTarget::Revoker => match load_revoker_file(&path, &password) {
                    Ok(loaded) => {
                        state.revoker_loaded = Some(loaded);
                        state.revoker_load_error = None;
                        state.password_prompt = None;
                    }
                    Err(msg) => {
                        if let Some(p) = state.password_prompt.as_mut() {
                            p.error = Some(msg);
                        }
                    }
                },
                PromptTarget::Revokee => match load_revokee_file(&path, &password) {
                    Ok(loaded) => {
                        state.revokee_loaded = Some(loaded);
                        state.revokee_load_error = None;
                        state.password_prompt = None;
                    }
                    Err(msg) => {
                        if let Some(p) = state.password_prompt.as_mut() {
                            p.error = Some(msg);
                        }
                    }
                },
            }
        }
    }
}

/// First-pass load attempt for the revoker slot: try with empty
/// password (so plaintext files load straight through). On failure,
/// pop the password modal targeting this slot.
fn try_load_revoker(state: &mut State) {
    if state.revoker_path.trim().is_empty() {
        state.revoker_load_error = Some("Revoker key file path cannot be empty.".to_string());
        return;
    }
    state.revoker_load_error = None;
    match load_revoker_file(&state.revoker_path, "") {
        Ok(loaded) => {
            state.revoker_loaded = Some(loaded);
        }
        Err(_) => {
            state.revoker_loaded = None;
            state.password_prompt = Some(PasswordPromptState {
                target: PromptTarget::Revoker,
                path: state.revoker_path.clone(),
                password: zeroize::Zeroizing::new(String::new()),
                password_visible: false,
                error: None,
                focus_set: false,
            });
        }
    }
}

fn try_load_revokee(state: &mut State) {
    if state.revokee_path.trim().is_empty() {
        state.revokee_load_error = Some("Revokee key file path cannot be empty.".to_string());
        return;
    }
    state.revokee_load_error = None;
    match load_revokee_file(&state.revokee_path, "") {
        Ok(loaded) => {
            state.revokee_loaded = Some(loaded);
        }
        Err(_) => {
            state.revokee_loaded = None;
            state.password_prompt = Some(PasswordPromptState {
                target: PromptTarget::Revokee,
                path: state.revokee_path.clone(),
                password: zeroize::Zeroizing::new(String::new()),
                password_visible: false,
                error: None,
                focus_set: false,
            });
        }
    }
}

/// Render a "label: value" pair. Both halves use the form's body
/// text style (17 pt proportional) so the line visually matches
/// the rest of the page — no monospace mid-paragraph, no size
/// variation. The label is bolded for emphasis, but lives at the
/// same size as the value and the surrounding paragraph text.
fn label_value_mono(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(label).strong());
        ui.label(value);
    });
}

/// Apply a result the in-app file picker stashed while it was on top
/// of the stack. Updates the matching slot's path field, picks up any
/// zip-extraction `TempDir` that came with the picked file, and runs
/// the load using the password the picker already validated.
///
/// The picker only delivers a result once its password modal (if it
/// opened one) has succeeded, so the load below is guaranteed to
/// succeed too — we don't need this form's own password modal in
/// the picker-driven path. The form's modal is still wired in for
/// the type-and-click path (where the user enters the path manually
/// and clicks Load), which bypasses the picker entirely.
fn apply_pending_pick(state: &mut State) {
    let Some(result) = take_pending_pick() else {
        return;
    };
    let path_str = result.path.to_string_lossy().into_owned();
    if let Some(td) = result.temp_dir {
        state.temp_dirs.push(td);
    }
    match result.purpose {
        PickPurpose::KprRevoker => {
            state.revoker_path = path_str;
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
        PickPurpose::KprRevokee => {
            state.revokee_path = path_str;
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
        // Not destined for this form. Each form pops its own picker
        // and the picker pops back to that form, so we shouldn't
        // ever observe a foreign purpose here in practice — but the
        // match needs to be exhaustive.
        _ => {}
    }
}

fn load_revoker_file(path: &str, password: &str) -> Result<RevokerLoaded, String> {
    let path_trim = path.trim();
    if path_trim.is_empty() {
        return Err("Revoker key file path cannot be empty.".to_string());
    }
    let p = std::path::Path::new(path_trim);
    let loaded = read_key_from_file(p, KeyKind::Private, password)
        .map_err(|e| format!("Could not load revoker key file: {e:#}"))?;
    let privkey_hex = loaded.value;
    let pubkey = derive_uncompressed_pubkey_from_priv(&privkey_hex)
        .map_err(|e| format!("Could not derive pubkey from revoker privkey: {e:#}"))?;
    let address = eth_address_string_from_priv_input(&privkey_hex)
        .map_err(|e| format!("Could not derive ETH address: {e:#}"))?;
    Ok(RevokerLoaded {
        source_filename: loaded.source_filename,
        privkey_hex,
        pubkey_uncompressed: pubkey,
        address,
    })
}

fn load_revokee_file(path: &str, password: &str) -> Result<RevokeeLoaded, String> {
    let path_trim = path.trim();
    if path_trim.is_empty() {
        return Err("Revokee key file path cannot be empty.".to_string());
    }
    let p = std::path::Path::new(path_trim);
    let pair = read_key_pair_from_file(p, password)
        .map_err(|e| format!("Could not load revokee key file: {e:#}"))?;
    let pubkey = pair
        .pubkey
        .ok_or_else(|| "Revokee key file does not contain a public key.".to_string())?;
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

/// Validate the form's loaded files + nonces and assemble the
/// `QuickKprInputs` that downstream screens need. Doesn't run the
/// pipeline — that's done from the encryption-choice screen
/// (plaintext path) or the password screen (encrypted path).
fn build_inputs(state: &State) -> Result<QuickKprInputs, String> {
    let revoker = state
        .revoker_loaded
        .as_ref()
        .ok_or_else(|| "Load the revoker key file first.".to_string())?;
    let revokee = state
        .revokee_loaded
        .as_ref()
        .ok_or_else(|| "Load the revokee key file first.".to_string())?;

    let pending_account_nonce: u64 = state
        .pending_account_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Revoker's next transaction number (nonce) must be a non-negative integer."
                .to_string()
        })?;
    let delegate_intent_nonce: u64 = state
        .delegate_intent_nonce
        .trim()
        .parse()
        .map_err(|_| {
            "Revoker's next Inkan intent number must be a non-negative integer.".to_string()
        })?;

    Ok(QuickKprInputs {
        revoker_priv: revoker.privkey_hex.clone(),
        revokee_priv: revokee.privkey_hex.clone().unwrap_or_default(),
        revokee_pub: revokee.pubkey_uncompressed.clone(),
        pending_account_nonce,
        delegate_intent_nonce,
    })
}
