//! Welcome / route-picker view. Pushed by the disclaimer once the
//! user accepts. Three flow buttons (Quick identity setup, Quick
//! key pair replacement, Custom identity setup) plus Back to the
//! disclaimer.

use crate::ui::components;
use crate::ui::views::{main_menu, quick_identity_form, quick_kpr_form, Transition, View};

#[derive(Default)]
pub struct State {
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Inkan Management Utility");

        if components::monospace_button_focus(ui, "Quick identity setup", request_focus) {
            transition = Transition::Push(View::QuickIdentityForm(
                quick_identity_form::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Quick key pair replacement") {
            transition = Transition::Push(View::QuickKprForm(quick_kpr_form::State::default()));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Advanced options") {
            transition = Transition::Push(View::MainMenu(main_menu::State::default()));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Back") {
            transition = Transition::Pop;
        }
    });

    transition
}
