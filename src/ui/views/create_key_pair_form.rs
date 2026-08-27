//! Create Key Pair flow — single-screen form (Toolbox > Create Key Pair).
//!
//! Fields:
//!   - Key pair name (used in the output filename)
//!   - Password / Confirm (encryption password — only when not hot)
//!   - Argon2 time cost (iterations, 1..=64, default 10 — only when not hot)
//!   - "Mark as hot key for signing" checkbox
//!
//! Output is mutually exclusive (XOR), matching Quick KPR's
//! encrypted-vs-plaintext semantics:
//!   - Checkbox OFF → ONLY an encrypted `.enc` (cold-storage)
//!   - Checkbox ON  → ONLY a plaintext signer `.txt` (hot, no password)
//!
//! On submit: validate inputs, push the in-app file picker in
//! `ChooseFolder` mode. On result, regenerate the key and write the
//! single output file via `core::key_save::emit_encrypted_one_modern`
//! or `core::hot_signer_plaintext::write_hot_signer_plaintext`.
//!
//! The picker is the reference implementation of save-mode for the
//! in-app picker — folder navigation only, files / zips visible
//! but inert, "Save to: <dir>" line at the bottom, "Save" button
//! that uses the current directory.

use std::path::{Path, PathBuf};

use crate::core::hot_signer_plaintext::{
    build_hot_signer_plaintext_filename, write_hot_signer_plaintext,
};
use crate::core::identity_artifacts::{sanitize_filename, validate_user_filename};
use crate::core::key_save::{emit_encrypted_one_modern, EncryptedSaveOptions};
use crate::core::keygen;
use crate::core::util::unique_path;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{create_key_pair_result, Transition, View};

pub struct State {
    pub nickname: String,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
    pub confirm: zeroize::Zeroizing<String>,
    pub confirm_visible: bool,
    pub argon_t_cost: String,
    pub hot_for_signing: bool,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            nickname: String::new(),
            password: zeroize::Zeroizing::new(String::new()),
            password_visible: false,
            confirm: zeroize::Zeroizing::new(String::new()),
            confirm_visible: false,
            argon_t_cost: "10".to_string(),
            hot_for_signing: false,
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::CreateKeyPairOutDir) {
            match run_with_out_dir(state, &result.path) {
                Ok(outcome) => {
                    return Transition::Replace(View::CreateKeyPairResult(
                        create_key_pair_result::State::new(outcome),
                    ));
                }
                Err(msg) => state.error = Some(msg),
            }
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Create Key Pair");
        components::paragraph(
            ui,
            "Generate a fresh secp256k1 key pair and save the private key. \
             By default the file is symmetrically encrypted for cold storage. \
             Tick the box below to instead save it as a plaintext signer file \
             ready for everyday use (no password needed).",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        components::form_row(ui, "Key pair name", |ui| {
            let resp =
                ui.add(components::dark_text_input(&mut state.nickname).desired_width(400.0));
            if request_focus {
                resp.request_focus();
            }
        });
        if !state.hot_for_signing {
            components::form_row(ui, "Password", |ui| {
                components::password_field(
                    ui,
                    &mut *state.password,
                    &mut state.password_visible,
                    400.0,
                );
            });
            components::form_row(ui, "Confirm password", |ui| {
                components::password_field(
                    ui,
                    &mut *state.confirm,
                    &mut state.confirm_visible,
                    400.0,
                );
            });
            components::form_row(ui, "Argon2 time cost (iterations)", |ui| {
                ui.add(components::dark_text_input(&mut state.argon_t_cost).desired_width(120.0));
            });
        }

        ui.checkbox(
            &mut state.hot_for_signing,
            "Mark as hot key for signing (write an unencrypted signer file instead)",
        );
        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Create Key Pair") {
                match validate_inputs(state) {
                    Ok(()) => {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_choose_folder(
                                "Choose where to save the key pair file(s)",
                                PickPurpose::CreateKeyPairOutDir,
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

    transition
}

/// XOR — exactly one of `encrypted_path` / `plaintext_path` is `Some`,
/// determined by the form's "hot for signing" checkbox at submit time.
pub struct CreateKeyPairOutcome {
    /// `true` if the plaintext signer was written; `false` if the
    /// encrypted cold-storage `.enc` was written.
    pub hot_for_signing: bool,
    /// Set when the user picked the encrypted path (checkbox OFF).
    pub encrypted_path: Option<PathBuf>,
    /// Set when the user picked the plaintext path (checkbox ON).
    pub plaintext_path: Option<PathBuf>,
}

/// Validate every form input. Run on the "Create Key Pair" click,
/// before pushing the file picker, so we don't waste the user's
/// time picking a folder for a form that will then reject their
/// input. Password / Argon2 fields are only checked on the encrypted
/// branch (checkbox OFF) — they are unused on the plaintext branch.
fn validate_inputs(state: &State) -> Result<(), String> {
    let nickname = state.nickname.trim();
    if nickname.is_empty() {
        return Err("Key pair name cannot be empty.".to_string());
    }
    validate_user_filename(nickname).map_err(|m| format!("Key pair name: {m}"))?;

    if state.hot_for_signing {
        // Plaintext branch: no password, no Argon cost.
        return Ok(());
    }

    if state.password.is_empty() {
        return Err("Password cannot be empty.".to_string());
    }
    if state.password != state.confirm {
        return Err("Password and Confirm Password do not match.".to_string());
    }

    let t_str = state.argon_t_cost.trim();
    if t_str.is_empty() {
        return Err("Argon2 Time Cost cannot be empty.".to_string());
    }
    let t_cost: u32 = t_str
        .parse()
        .map_err(|_| "Argon2 Time Cost must be a number.".to_string())?;
    if !(1..=64).contains(&t_cost) {
        return Err("Argon2 Time Cost must be between 1 and 64.".to_string());
    }
    Ok(())
}

/// Run the key generation + write step now that the user has chosen
/// an output directory. Re-validates the form fields one more time
/// (cheap, defensive in case anything changed while the picker was
/// up) and surfaces any failure as a banner on the form.
fn run_with_out_dir(state: &State, out_dir: &Path) -> Result<CreateKeyPairOutcome, String> {
    validate_inputs(state)?;
    let nickname = state.nickname.trim();

    crate::core::secure_write::create_secret_dir_all(out_dir)
        .map_err(|e| format!("creating directory {}: {e:#}", out_dir.display()))?;

    let rec = keygen::generate(1)
        .map_err(|e| format!("generating key pair: {e:#}"))?
        .into_iter()
        .next()
        .ok_or_else(|| "internal: keygen returned no records".to_string())?;

    if state.hot_for_signing {
        // Plaintext-only branch — XOR with the encrypted branch.
        let plaintext_path = unique_path(
            &out_dir.join(build_hot_signer_plaintext_filename(None, nickname)),
        )
        .map_err(|e| format!("{e:#}"))?;
        write_hot_signer_plaintext(&plaintext_path, nickname, &rec)
            .map_err(|e| format!("writing {}: {e:#}", plaintext_path.display()))?;
        Ok(CreateKeyPairOutcome {
            hot_for_signing: true,
            encrypted_path: None,
            plaintext_path: Some(plaintext_path),
        })
    } else {
        // Encrypted-only branch.
        let nick_sanitized = sanitize_filename(nickname);
        let t_cost: u32 = state.argon_t_cost.trim().parse().unwrap_or(10);
        let filename = format!("{nick_sanitized}_COLD_STORAGE_PRIVKEY_KEEP_AIRGAPPED.enc");
        let file_path = out_dir.join(filename);
        let mut password_utf8 = state.password.as_bytes().to_vec();
        let opts = EncryptedSaveOptions {
            out_path: file_path
                .to_str()
                .ok_or_else(|| "internal: output path is not valid UTF-8".to_string())?,
            nickname,
            password_utf8: &mut password_utf8,
            argon_t_cost: t_cost,
            argon_m_cost_kib: 262_144,
            argon_p_cost: 1,
            add_noise_prefix: true,
        };
        let encrypted_path = emit_encrypted_one_modern(&rec, opts)
            .map_err(|e| format!("writing {}: {e:#}", file_path.display()))?;
        Ok(CreateKeyPairOutcome {
            hot_for_signing: false,
            encrypted_path: Some(encrypted_path),
            plaintext_path: None,
        })
    }
}
