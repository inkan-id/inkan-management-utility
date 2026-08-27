//! "Build custom transactions" submenu, reached from Advanced
//! Options. Hosts the Build-* flows.

use crate::ui::components;
use crate::ui::views::{
    build_delegation_form, build_identity_form, build_pi_form, build_redelegation_form,
    build_revocation_form, Transition, View,
};

#[derive(Default)]
pub struct State {
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Build custom transactions");

        if components::monospace_button_focus(ui, "Build Inkan Identity", request_focus) {
            transition = Transition::Push(View::BuildIdentityForm(
                build_identity_form::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Build Delegation") {
            transition = Transition::Push(View::BuildDelegationForm(
                build_delegation_form::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Build Revocation") {
            transition = Transition::Push(View::BuildRevocationForm(
                build_revocation_form::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Build Re-delegation") {
            transition = Transition::Push(View::BuildRedelegationForm(
                build_redelegation_form::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Build Permanent Invalidation") {
            transition = Transition::Push(View::BuildPiForm(build_pi_form::State::default()));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Back") {
            transition = Transition::Pop;
        }
    });

    transition
}
