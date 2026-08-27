//! First of two screens in the Encrypt File flow: pick the input
//! file. Once the user has loaded a file (typed a valid path or
//! used Browse), the screen shows "Loaded from: <filename>" and a
//! Continue button that pushes the params screen with the path.

use std::path::PathBuf;

use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{encrypt_file_form, Transition, View};

#[derive(Default)]
pub struct State {
    pub input_path: String,
    pub error: Option<String>,
    pub temp_dirs: Vec<tempfile::TempDir>,
    /// Where a downstream save dialog should default to. Set by the
    /// in-app picker when the file came from a zip; survives across
    /// draws as long as the user stays on this picker screen.
    /// Cleared if the user clears or edits the input path.
    pub original_save_dir: Option<PathBuf>,
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    // Fold any picker result back into our state slot.
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::EncryptFileInput) {
            state.input_path = result.path.to_string_lossy().into_owned();
            state.original_save_dir = result.original_save_dir;
            if let Some(td) = result.temp_dir {
                state.temp_dirs.push(td);
            }
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Encrypt File");
        components::paragraph(ui, "Choose the file you want to encrypt.");

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        ui.label(egui::RichText::new("Input file").strong());
        ui.add_space(theme::ITEM_SPACING);
        let mut path_changed_in_field = false;
        let mut push_picker = false;
        ui.horizontal(|ui| {
            ui.label("Path:");
            let resp = ui.add(
                components::dark_text_input(&mut state.input_path).desired_width(420.0),
            );
            if request_focus {
                resp.request_focus();
            }
            if resp.changed() {
                path_changed_in_field = true;
            }
            if components::monospace_button(ui, "Load from file")
                && state.input_path.trim().is_empty()
            {
                push_picker = true;
            }
        });
        if path_changed_in_field {
            state.original_save_dir = None;
        }

        let path_trim = state.input_path.trim().to_string();
        let path_set = !path_trim.is_empty();
        let file_exists = path_set && std::path::Path::new(&path_trim).is_file();

        if path_set && file_exists {
            ui.add_space(theme::ITEM_SPACING);
            ui.indent("encrypt_loaded", |ui| {
                let filename = std::path::Path::new(&path_trim)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path_trim.clone());
                ui.label(format!("Loaded from: {filename}"));
            });
        } else if path_set && !file_exists {
            ui.add_space(theme::ITEM_SPACING);
            components::error_banner(ui, &format!("File not found: {path_trim}"));
        }

        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Continue") {
                if !path_set {
                    state.error =
                        Some("Pick a file to encrypt before continuing.".to_string());
                } else if !file_exists {
                    state.error = Some(format!("File not found: {path_trim}"));
                } else {
                    transition = Transition::Push(View::EncryptFileForm(
                        encrypt_file_form::State::new(
                            path_trim,
                            state.original_save_dir.clone(),
                        ),
                    ));
                }
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "Back") {
                transition = Transition::Pop;
            }
        });

        if push_picker {
            transition = Transition::Push(View::FilePicker(
                file_picker_view::State::new_open_file(
                    "Pick the file to encrypt",
                    PickPurpose::EncryptFileInput,
                ),
            ));
        }
    });

    transition
}
