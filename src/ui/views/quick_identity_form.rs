//! Quick Identity form: header, intro, nickname-explanation, password
//! warning, field labels, show-password toggle, and button labels.

use crate::core::identity_artifacts::validate_user_filename;
use crate::core::quick_identity::run_quick_identity;
use crate::ui::components;
use crate::ui::views::{quick_identity_result, Transition, View};

#[derive(Default)]
pub struct State {
    pub name: String,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
    pub confirm: zeroize::Zeroizing<String>,
    pub confirm_visible: bool,
    pub error: Option<String>,
    /// Tracks the last frame the view drew, so initial focus on the
    /// Identity name field re-applies on entry and on every back-pop.
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Quick identity setup");
        components::paragraph(ui, "Please set a name and a password.");
        components::paragraph(
            ui,
            "The name is just a label that is used internally to help you keep track of \
             the keys and files for this identity. It is not the public profile, which \
             you can set later and change at any time.",
        );
        components::paragraph(
            ui,
            "Write the password down somewhere safe. You'll need it later if a signing \
             key is ever lost or compromised. Nobody else has the password, so nobody \
             can recover it for you.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        let request_name_focus =
            components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
        components::form_row(ui, "Identity name", |ui| {
            let resp = ui.add(
                components::dark_text_input(&mut state.name).desired_width(400.0),
            );
            if request_name_focus {
                resp.request_focus();
            }
        });
                components::form_row(ui, "Password", |ui| {
            components::password_field(
                ui,
                &mut *state.password,
                &mut state.password_visible,
                400.0,
            );
        });

        components::form_row(ui, "Confirm password", |ui| {
            components::password_field(
                ui,
                &mut *state.confirm,
                &mut state.confirm_visible,
                400.0,
            );
        });

        ui.add_space(16.0);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "Set up identity") {
                match validate_and_run(state) {
                    Ok(result) => {
                        transition = Transition::Replace(View::QuickIdentityResult(
                            quick_identity_result::State::new(result),
                        ));
                    }
                    Err(msg) => {
                        state.error = Some(msg);
                    }
                }
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "Back") {
                transition = Transition::Pop;
            }
        });
    });

    transition
}

fn validate_and_run(
    state: &State,
) -> Result<crate::core::quick_identity::QuickIdentityResult, String> {
    let name = state.name.trim();
    if name.is_empty() {
        return Err("Identity name cannot be empty.".to_string());
    }
    validate_user_filename(name).map_err(|m| format!("Identity name: {m}"))?;

    if state.password.is_empty() {
        return Err("Password cannot be empty.".to_string());
    }
    if state.password != state.confirm {
        return Err("Password and Confirm Password do not match.".to_string());
    }

    pollster::block_on(run_quick_identity(name, &state.password))
        .map_err(|e| format!("{e:#}"))
}
