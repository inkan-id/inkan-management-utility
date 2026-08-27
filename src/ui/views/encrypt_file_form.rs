//! Second of two screens in the Encrypt File flow: enter passwords
//! and Argon2 t_cost. The input file path was set on the picker
//! screen and is passed in via `State::new`. On submit, the in-app
//! folder picker is pushed; when the user selects a directory and
//! the picker pops, this screen runs `encrypt_file_auto` with the
//! validated parameters and transitions to the result screen.

use std::path::PathBuf;

use crate::core::encrypt_file_auto::encrypt_file_auto;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{encrypt_file_result, Transition, View};

pub struct State {
    pub input_path: String,
    /// Default directory for the "save where?" folder picker. Set by
    /// the picker screen — `Some(zip_parent)` if the input came from
    /// a zip, otherwise `None` (and we fall back to the input file's
    /// parent dir).
    pub original_save_dir: Option<PathBuf>,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
    pub confirm: zeroize::Zeroizing<String>,
    pub confirm_visible: bool,
    pub argon_t_cost: String,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(input_path: String, original_save_dir: Option<PathBuf>) -> Self {
        Self {
            input_path,
            original_save_dir,
            password: zeroize::Zeroizing::new(String::new()),
            password_visible: false,
            confirm: zeroize::Zeroizing::new(String::new()),
            confirm_visible: false,
            argon_t_cost: "10".to_string(),
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    // Folder picker returned: validate the rest of the form and run
    // the encryption with the chosen output dir.
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::EncryptFileOutDir) {
            match run_with_out_dir(state, &result.path) {
                Ok(outcome) => {
                    return Transition::Replace(View::EncryptFileResult(
                        encrypt_file_result::State::new(outcome),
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
        components::header(ui, "Encrypt File");
        components::paragraph(ui, "Enter the encryption parameters for:");
        ui.indent("encrypt_form_loaded", |ui| {
            components::filename_label(ui, &state.input_path);
        });
        ui.add_space(theme::PARAGRAPH_SPACING);
        components::paragraph(ui, "The encryption of the file may take a while.");

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        components::form_row(ui, "Password", |ui| {
            let _ = components::password_field_with_focus(
                ui,
                &mut *state.password,
                &mut state.password_visible,
                400.0,
                request_focus,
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
            ui.add(
                components::dark_text_input(&mut state.argon_t_cost).desired_width(120.0),
            );
        });

        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Encrypt File") {
                match validate_inputs(state) {
                    Ok(()) => {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_choose_folder(
                                "Choose where to save the encrypted file",
                                PickPurpose::EncryptFileOutDir,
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

pub struct EncryptOutcome {
    pub method_label: String,
    pub output_path: PathBuf,
}

fn validate_inputs(state: &State) -> Result<(), String> {
    let input_path = std::path::PathBuf::from(state.input_path.trim());
    if !input_path.is_file() {
        return Err(format!(
            "Input file does not exist or is not a regular file: {}",
            input_path.display()
        ));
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

fn run_with_out_dir(state: &State, out_dir: &std::path::Path) -> Result<EncryptOutcome, String> {
    validate_inputs(state)?;
    let input_path = std::path::PathBuf::from(state.input_path.trim());
    let t_cost: u32 = state.argon_t_cost.trim().parse().unwrap_or(10);

    let mut pwd = state.password.as_bytes().to_vec();
    let (label, out_path) =
        encrypt_file_auto(&input_path, &mut pwd, out_dir, t_cost).map_err(|e| format!("{e:#}"))?;
    Ok(EncryptOutcome {
        method_label: label,
        output_path: out_path,
    })
}
