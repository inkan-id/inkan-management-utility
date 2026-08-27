//! Entry screen for the Pay-for-On-Chain-Deployment flow. The user
//! picks an unpaid Inkan instruction file; on Continue we run the
//! offline verifier and either advance to the form (with the verified
//! envelope in hand) or show the verifier's failure list as a banner.

use std::path::PathBuf;

use crate::core::build_payment_artifacts::op_config_for_pay_from_envelope;
use crate::core::sponsor_offline_verify::load_and_verify_instruction_file;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{pay_form, Transition, View};

#[derive(Default)]
pub struct State {
    pub input_path: String,
    pub error: Option<String>,
    pub temp_dirs: Vec<tempfile::TempDir>,
    /// If the instruction file came from a zip, this is the parent of
    /// the original .zip the user picked. The form passes it on to
    /// the output-directory folder picker as its starting dir.
    pub original_save_dir: Option<PathBuf>,
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::PayInstruction) {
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
        components::header(ui, "Pay for On-Chain Deployment");
        components::paragraph(
            ui,
            "Pay the Ethereum gas fees for an unpaid Inkan instruction envelope. \
             The output is a set of pre-signed transactions, ready to broadcast \
             on-chain.",
        );
        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        ui.label(egui::RichText::new("Unpaid instruction envelope").strong());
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
            ui.indent("pay_loaded", |ui| {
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
                        Some("Pick an instruction envelope before continuing.".to_string());
                } else if !file_exists {
                    state.error = Some(format!("File not found: {path_trim}"));
                } else {
                    match verify(&path_trim) {
                        Ok(envelope) => {
                            let path_buf = PathBuf::from(&path_trim);
                            let save_default = state
                                .original_save_dir
                                .clone()
                                .or_else(|| path_buf.parent().map(|p| p.to_path_buf()));
                            // For Build-emitted envelopes we reconstruct an op_config
                            // (with PaidMode::SponsorPaid) so the resulting paid
                            // artifact gets a self-describing filename. Falls back
                            // to None for envelopes the utility didn't author.
                            let op_config = op_config_for_pay_from_envelope(&envelope);
                            transition = Transition::Push(View::PayForm(
                                pay_form::State::from_instruction_file(
                                    path_buf,
                                    envelope,
                                    save_default,
                                    op_config,
                                ),
                            ));
                        }
                        Err(msg) => state.error = Some(msg),
                    }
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
                    "Pick the unpaid instruction envelope",
                    PickPurpose::PayInstruction,
                ),
            ));
        }
    });

    transition
}

/// Run the offline verifier and convert any failure list into a single
/// human-readable error string.
fn verify(path: &str) -> Result<serde_json::Value, String> {
    let report = load_and_verify_instruction_file(std::path::Path::new(path))
        .map_err(|e| format!("Could not read instruction envelope: {e:#}"))?;
    if !report.ok {
        let mut msg = format!(
            "Offline verification failed ({} error{}):",
            report.failures.len(),
            if report.failures.len() == 1 { "" } else { "s" },
        );
        for f in report.failures.iter().take(8) {
            msg.push_str(&format!("\n  - {}: {}", f.code, f.message));
        }
        if report.failures.len() > 8 {
            msg.push_str(&format!(
                "\n  ... and {} more.",
                report.failures.len() - 8
            ));
        }
        return Err(msg);
    }
    report
        .envelope
        .ok_or_else(|| "internal: verifier returned ok with no envelope".to_string())
}
