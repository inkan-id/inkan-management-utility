//! Password-prompt screen for the encrypted-output path of Quick KPR.
//! Pushed by the encryption-choice screen when the user picks
//! "encrypt"; on OK it runs the pipeline and pushes the result screen.

use crate::core::quick_kpr::{
    generate_new_delegatee, run_quick_key_pair_replacement, QuickKprInputs,
};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::{quick_kpr_result, Transition, View};

pub struct State {
    pub inputs: QuickKprInputs,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
    pub confirm: zeroize::Zeroizing<String>,
    pub confirm_visible: bool,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(inputs: QuickKprInputs) -> Self {
        Self {
            inputs,
            password: zeroize::Zeroizing::new(String::new()),
            password_visible: false,
            confirm: zeroize::Zeroizing::new(String::new()),
            confirm_visible: false,
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Set a password for the replacement key");

        components::paragraph(
            ui,
            "Please choose a password to encrypt the replacement key file.",
        );
        components::paragraph(
            ui,
            "You'll need this password the next time you open that file. \
             Nobody else has the password, so nobody can recover it for you.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        components::form_row(ui, "Password", |ui| {
            let _ = components::password_field_with_focus(
                ui,
                &mut *state.password,
                &mut state.password_visible,
                400.0,
                request_focus,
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
        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "OK") {
                match validate_and_run(state) {
                    Ok(result) => {
                        transition = Transition::Replace(View::QuickKprResult(
                            quick_kpr_result::State::new(result),
                        ));
                    }
                    Err(msg) => state.error = Some(msg),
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
) -> Result<crate::core::quick_kpr::QuickKeyPairReplacementResult, String> {
    if state.password.is_empty() {
        return Err("Password cannot be empty.".to_string());
    }
    if state.password != state.confirm {
        return Err("Password and Confirm Password do not match.".to_string());
    }
    let new_delegatee = generate_new_delegatee().map_err(|e| format!("{e:#}"))?;
    pollster::block_on(run_quick_key_pair_replacement(
        &state.inputs,
        &new_delegatee,
        true,
        &state.password,
    ))
    .map_err(|e| format!("{e:#}"))
}
