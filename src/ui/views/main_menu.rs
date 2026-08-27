//! Advanced Options menu — reached from Welcome. Hosts Pay for
//! On-Chain Deployment, Build Custom Transactions, and the Toolbox.

use crate::ui::components;
use crate::ui::views::{build_menu, pay_picker, toolbox, Transition, View};

#[derive(Default)]
pub struct State {
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Advanced Options");

        if components::monospace_button_focus(
            ui,
            "Pay for On-Chain Deployment",
            request_focus,
        ) {
            transition = Transition::Push(View::PayPicker(pay_picker::State::default()));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Build custom transactions") {
            transition = Transition::Push(View::BuildMenu(build_menu::State::default()));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Toolbox") {
            transition = Transition::Push(View::Toolbox(toolbox::State::default()));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Back") {
            transition = Transition::Pop;
        }
    });

    transition
}
