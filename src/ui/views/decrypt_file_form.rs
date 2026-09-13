//! Second of two screens in the Decrypt file flow: enter the
//! password. Input file path was set on the picker screen.

use std::path::PathBuf;

use crate::core::decrypt_auto::decrypt_auto;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{decrypt_file_result, Transition, View};

pub struct State {
    pub input_path: String,
    /// Default directory for the "save where?" folder picker. Set by
    /// the picker screen — `Some(zip_parent)` if the input came from
    /// a zip, otherwise `None` (and we fall back to the input file's
    /// parent dir).
    pub original_save_dir: Option<PathBuf>,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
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
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::DecryptFileOutDir) {
            match run_with_out_dir(state, &result.path) {
                Ok(outcome) => {
                    return Transition::Replace(View::DecryptFileResult(
                        decrypt_file_result::State::new(outcome),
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
        components::header(ui, "Decrypt file");
        components::paragraph(ui, "Enter the password for:");
        ui.indent("decrypt_form_loaded", |ui| {
            components::filename_label(ui, &state.input_path);
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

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

        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Decrypt file") {
                match validate_inputs(state) {
                    Ok(()) => {
                        transition = Transition::Push(View::FilePicker(
                            file_picker_view::State::new_choose_folder(
                                "Choose where to save the decrypted file",
                                PickPurpose::DecryptFileOutDir,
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

pub struct DecryptOutcome {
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
    Ok(())
}

fn run_with_out_dir(state: &State, out_dir: &std::path::Path) -> Result<DecryptOutcome, String> {
    validate_inputs(state)?;
    let input_path = std::path::PathBuf::from(state.input_path.trim());
    let mut pwd = state.password.as_bytes().to_vec();
    let (label, out_path) =
        decrypt_auto(&input_path, &mut pwd, out_dir).map_err(|e| format!("{e:#}"))?;
    Ok(DecryptOutcome {
        method_label: label,
        output_path: out_path,
    })
}
