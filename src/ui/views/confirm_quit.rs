//! Confirm-quit modal. Pushed onto the stack when the user requests
//! to close the window or hits Escape from the main menu / disclaimer.

use crate::ui::components;
use crate::ui::views::Transition;

#[derive(Default)]
pub struct State {}

pub fn draw(_state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Quit?");
        components::paragraph(
            ui,
            "Are you sure you want to exit the Inkan Management Utility?",
        );

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Quit") {
                transition = Transition::Quit;
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "Cancel") {
                transition = Transition::Pop;
            }
        });
    });

    transition
}
