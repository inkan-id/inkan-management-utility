//! Encrypt File result / next-steps view.

use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::{encrypt_file_form::EncryptOutcome, Transition};

pub struct State {
    pub outcome: EncryptOutcome,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(outcome: EncryptOutcome) -> Self {
        Self {
            outcome,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "File encrypted");

        components::paragraph(
            ui,
            &format!("Encryption successful ({}).", state.outcome.method_label),
        );

        ui.label(egui::RichText::new("Output file:").strong());
        ui.add_space(theme::ITEM_SPACING);
        components::filename_label(ui, state.outcome.output_path.display().to_string());
        ui.add_space(theme::PARAGRAPH_SPACING);

        let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
        if components::monospace_button_focus(ui, "Back", request_focus) {
            transition = Transition::PopToMainMenu;
        }
    });

    transition
}
