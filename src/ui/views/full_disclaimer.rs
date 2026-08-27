//! Full legal disclaimer view (linked from the brief disclaimer).
//! Renders the disclaimer text and a single "Back" button.

use crate::core::disclaimer_text::FULL_DISCLAIMER_TEXT;
use crate::ui::components;
use crate::ui::views::Transition;

#[derive(Default)]
pub struct State {
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Disclaimer");

        ui.label(FULL_DISCLAIMER_TEXT);
        ui.add_space(16.0);

        if components::monospace_button_focus(ui, "Back", request_focus) {
            transition = Transition::Pop;
        }
    });

    transition
}
