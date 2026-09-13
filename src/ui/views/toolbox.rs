//! Toolbox — Create key pair / Encrypt file / Decrypt file. Reached
//! from Advanced Options.

use crate::ui::components;
use crate::ui::views::{
    create_key_pair_form, decrypt_file_picker, encrypt_file_picker, Transition, View,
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
        components::header(ui, "Toolbox");

        if components::monospace_button_focus(ui, "Create key pair", request_focus) {
            transition = Transition::Push(View::CreateKeyPairForm(
                create_key_pair_form::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Encrypt file") {
            transition = Transition::Push(View::EncryptFilePicker(
                encrypt_file_picker::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Decrypt file") {
            transition = Transition::Push(View::DecryptFilePicker(
                decrypt_file_picker::State::default(),
            ));
        }
        ui.add_space(12.0);

        if components::monospace_button(ui, "Back") {
            transition = Transition::Pop;
        }
    });

    transition
}
