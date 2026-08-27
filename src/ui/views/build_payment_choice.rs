//! Shared end-of-flow payment-choice screen for Build-* operations.
//!
//! Reached from a Build-* form once the in-memory instruction
//! envelope has been assembled. Two buttons:
//!
//!   - **Have a sponsor pay** — pushes the in-app folder picker;
//!     on result, writes the unpaid `*_NEEDS_PAYMENT.json` + README
//!     to the chosen dir, then pushes `BuildUnpaidResult`.
//!   - **Pay now** — pushes the existing pay form (refactored to
//!     accept an in-memory envelope plus a `BuildOpConfig`) which
//!     drives Confirm → write → Result with the op-specific
//!     `*_READY_TO_BROADCAST.json` filename.

use std::path::PathBuf;

use crate::core::build_payment_artifacts::{write_unpaid_artifacts, BuildOpConfig};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{build_unpaid_result, pay_form, Transition, View};

pub struct State {
    pub config: BuildOpConfig,
    /// Default starting dir for the folder picker on the sponsor
    /// branch (and forwarded to the pay form on the pay-now branch).
    pub save_default: Option<PathBuf>,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(config: BuildOpConfig, save_default: Option<PathBuf>) -> Self {
        Self {
            config,
            save_default,
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::BuildSponsorOutDir) {
            match write_unpaid_artifacts(&result.path, &state.config) {
                Ok(path) => {
                    return Transition::Replace(View::BuildUnpaidResult(
                        build_unpaid_result::State::new(state.config.op_label.clone(), path),
                    ));
                }
                Err(e) => {
                    state.error =
                        Some(format!("Could not write unpaid instruction envelope: {e:#}"));
                }
            }
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "How will the Ethereum gas fees be paid?");

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        ui.horizontal(|ui| {
            if components::monospace_button_focus(
                ui,
                "I will ask a sponsor to pay",
                request_focus,
            ) {
                transition = Transition::Push(View::FilePicker(
                    file_picker_view::State::new_choose_folder(
                        "Choose the parent directory for the unpaid instruction envelope",
                        PickPurpose::BuildSponsorOutDir,
                    ),
                ));
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "I will pay the gas fees myself") {
                transition = Transition::Push(View::PayForm(pay_form::State::from_build_flow(
                    state.config.doc.clone(),
                    state.save_default.clone(),
                    state.config.clone(),
                )));
            }
        });

        ui.add_space(theme::PARAGRAPH_SPACING);
        if components::monospace_button(ui, "Back") {
            transition = Transition::Pop;
        }
    });

    transition
}
