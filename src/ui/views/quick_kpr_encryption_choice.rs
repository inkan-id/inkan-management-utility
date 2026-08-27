//! Encryption-choice screen for Quick KPR. Pushed by the form screen
//! once the user clicks Continue with valid inputs; either pushes the
//! password screen (encrypted path) or runs the pipeline directly
//! (plaintext path) and pushes the result screen.

use crate::core::quick_kpr::{
    generate_new_delegatee, run_quick_key_pair_replacement, QuickKprInputs,
};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::{quick_kpr_password, quick_kpr_result, Transition, View};

pub struct State {
    pub inputs: QuickKprInputs,
    pub encrypt: bool,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(inputs: QuickKprInputs) -> Self {
        Self {
            inputs,
            encrypt: false,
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
        components::header(ui, "Key File Encryption");

        components::paragraph(
            ui,
            "By default the replacement key pair is saved as a plain text file \
             you can use right away for signing. If you don't plan to use the \
             replacement key for everyday signing and would rather encrypt it \
             with a password for secure storage, please tick the box below.",
        );

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        ui.checkbox(&mut state.encrypt, "Encrypt replacement key");
        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button_focus(ui, "OK", request_focus) {
                if state.encrypt {
                    transition = Transition::Push(View::QuickKprPassword(
                        quick_kpr_password::State::new(state.inputs.clone()),
                    ));
                } else {
                    match run_plaintext(&state.inputs) {
                        Ok(result) => {
                            transition = Transition::Replace(View::QuickKprResult(
                                quick_kpr_result::State::new(result),
                            ));
                        }
                        Err(msg) => state.error = Some(msg),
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

fn run_plaintext(
    inputs: &QuickKprInputs,
) -> Result<crate::core::quick_kpr::QuickKeyPairReplacementResult, String> {
    let new_delegatee = generate_new_delegatee().map_err(|e| format!("{e:#}"))?;
    pollster::block_on(run_quick_key_pair_replacement(inputs, &new_delegatee, false, ""))
        .map_err(|e| format!("{e:#}"))
}
