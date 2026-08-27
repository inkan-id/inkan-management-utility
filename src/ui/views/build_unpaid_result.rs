//! Result screen for the sponsor branch of a Build-* flow. Shows the
//! unpaid `*_NEEDS_PAYMENT.json` path that was just written.
//! `README_next_steps.txt` was also written next to it; we mention
//! that here so the user knows to look for it.

use std::path::PathBuf;

use crate::ui::components;
use crate::ui::qr;
use crate::ui::theme;
use crate::ui::views::Transition;

pub struct State {
    pub op_label: String,
    pub output_path: PathBuf,
    pub last_drawn_frame: Option<u64>,
    pub qr: Option<qr::QrModalState>,
}

impl State {
    pub fn new(op_label: String, output_path: PathBuf) -> Self {
        Self {
            op_label,
            output_path,
            last_drawn_frame: None,
            qr: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let mut open_qr = false;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Unpaid instruction envelope saved");
        components::paragraph(
            ui,
            &format!(
                "Saved unpaid {} instruction envelope:",
                state.op_label.to_lowercase()
            ),
        );

        ui.indent("build_unpaid_result_path", |ui| {
            ui.horizontal(|ui| {
                components::filename_label(ui, state.output_path.display().to_string());
                if components::qr_icon_button(ui) {
                    open_qr = true;
                }
            });
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

        components::paragraph(
            ui,
            "Also wrote README_next_steps.txt in the same directory.",
        );
        components::paragraph(
            ui,
            "Hand the JSON file to your sponsor for on-chain submission, or \
             use Pay for On-Chain Deployment from Advanced Options to pay it yourself.",
        );

        let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
        if components::monospace_button_focus(ui, "Back", request_focus) {
            transition = Transition::PopToMainMenu;
        }
    });

    if open_qr {
        state.qr = Some(qr::QrModalState::open(
            &state.output_path,
            qr::QrKind::Transaction,
        ));
    }
    qr::draw(&mut state.qr, ctx);

    transition
}
