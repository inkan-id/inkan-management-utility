//! Pay-for-On-Chain-Deployment success view. Shows the path of the
//! signed sponsor batch file plus the per-batch summary numbers.
//! `write_paid_artifacts` also drops a `README_next_steps.txt` into
//! the same directory; we mention that here so the user knows to look
//! for it.

use std::path::PathBuf;

use crate::ui::components;
use crate::ui::qr;
use crate::ui::theme;
use crate::ui::views::Transition;

pub struct State {
    pub output_path: PathBuf,
    pub tx_count: usize,
    pub sum_gas: String,
    pub last_drawn_frame: Option<u64>,
    pub qr: Option<qr::QrModalState>,
}

impl State {
    pub fn new(output_path: PathBuf, tx_count: usize, sum_gas: String) -> Self {
        Self {
            output_path,
            tx_count,
            sum_gas,
            last_drawn_frame: None,
            qr: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let mut open_qr = false;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Sponsor batch saved");
        components::paragraph(ui, "Saved offline sponsor batch file:");

        ui.indent("pay_result_path", |ui| {
            ui.horizontal(|ui| {
                components::filename_label(ui, state.output_path.display().to_string());
                if components::qr_icon_button(ui) {
                    open_qr = true;
                }
            });
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Transactions in batch: ").strong());
            ui.label(state.tx_count.to_string());
        });
        ui.add_space(theme::ITEM_SPACING);
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Sum gas limits: ").strong());
            ui.label(&state.sum_gas);
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

        components::paragraph(
            ui,
            "Also wrote README_next_steps.txt in the same directory.",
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
