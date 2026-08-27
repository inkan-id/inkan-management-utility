//! Build Inkan Identity — password collection screen. Renders either
//! a single password+confirm pair (when the form's
//! `use_same_password` is true) or N pairs (one per key, labelled
//! A/B/C/…).
//!
//! On Continue: validates that no password is empty and each pair
//! matches its confirm, then pushes `BuildIdentityPaymentChoice`
//! with the draft + the per-key password vector.

use crate::core::identity_artifacts::{index_to_label, DraftIdentity};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::{build_identity_payment_choice, Transition, View};

pub struct State {
    pub draft: DraftIdentity,
    pub same_password: zeroize::Zeroizing<String>,
    pub same_confirm: zeroize::Zeroizing<String>,
    pub same_password_visible: bool,
    /// Per-key password fields. Length always matches
    /// `draft.key_records.len()` even when same-password mode is
    /// active (we just don't render them then).
    pub per_key: Vec<KeyPasswordEntry>,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

#[derive(Default)]
pub struct KeyPasswordEntry {
    pub password: zeroize::Zeroizing<String>,
    pub confirm: zeroize::Zeroizing<String>,
    pub password_visible: bool,
}

impl State {
    pub fn new(draft: DraftIdentity) -> Self {
        let n = draft.key_records.len();
        Self {
            draft,
            same_password: zeroize::Zeroizing::new(String::new()),
            same_confirm: zeroize::Zeroizing::new(String::new()),
            same_password_visible: false,
            per_key: (0..n).map(|_| KeyPasswordEntry::default()).collect(),
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let n = state.draft.key_records.len();
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Set passwords");
        if state.draft.use_same_password {
            components::paragraph(
                ui,
                "Enter a single password — the same one will encrypt all key files.",
            );
        } else {
            components::paragraph(
                ui,
                "Enter a separate password for each private key in the chain. \
                 The output files will be encrypted with the matching passwords.",
            );
        }

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

            if state.draft.use_same_password {
                components::form_row(ui, "Password", |ui| {
                    let _ = components::password_field_with_focus(
                        ui,
                        &mut *state.same_password,
                        &mut state.same_password_visible,
                        400.0,
                        request_focus,
                    );
                });
                components::form_row(ui, "Confirm password", |ui| {
                    components::password_field(
                        ui,
                        &mut *state.same_confirm,
                        &mut state.same_password_visible,
                        400.0,
                    );
                });
            } else {
                for (i, entry) in state.per_key.iter_mut().enumerate() {
                    let label = index_to_label(i);
                    let role = role_for_index(i, n);
                    ui.label(
                        egui::RichText::new(format!("Key {label} ({role})")).strong(),
                    );
                    ui.add_space(theme::ITEM_SPACING);
                    let focus_this = request_focus && i == 0;
                    components::form_row(ui, "Password", |ui| {
                        let _ = components::password_field_with_focus(
                            ui,
                            &mut *entry.password,
                            &mut entry.password_visible,
                            360.0,
                            focus_this,
                        );
                    });
                    components::form_row(ui, "Confirm password", |ui| {
                        components::password_field(
                            ui,
                            &mut *entry.confirm,
                            &mut entry.password_visible,
                            360.0,
                        );
                    });
                    ui.add_space(theme::PARAGRAPH_SPACING);
                }
            }

            ui.add_space(theme::PARAGRAPH_SPACING);
            ui.horizontal(|ui| {
                if components::monospace_button(ui, "Continue") {
                    match validate(state) {
                        Ok(passwords) => {
                            transition =
                                Transition::Push(View::BuildIdentityPaymentChoice(
                                    build_identity_payment_choice::State::new(
                                        state.draft.clone(),
                                        passwords,
                                    ),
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

fn role_for_index(i: usize, n: usize) -> &'static str {
    if i == 0 {
        "Master"
    } else if i + 1 == n {
        "Signer"
    } else {
        "Intermediate"
    }
}

fn validate(state: &State) -> Result<Vec<zeroize::Zeroizing<String>>, String> {
    if state.draft.use_same_password {
        if state.same_password.is_empty() {
            return Err("Password cannot be empty.".to_string());
        }
        if state.same_password != state.same_confirm {
            return Err("Password and Confirm Password do not match.".to_string());
        }
        let n = state.draft.key_records.len();
        Ok(std::iter::repeat(state.same_password.clone())
            .take(n)
            .collect())
    } else {
        let mut out = Vec::with_capacity(state.per_key.len());
        for (i, entry) in state.per_key.iter().enumerate() {
            let label = index_to_label(i);
            if entry.password.is_empty() {
                return Err(format!("Password for key {label} cannot be empty."));
            }
            if entry.password != entry.confirm {
                return Err(format!(
                    "Password for key {label} does not match its Confirm Password."
                ));
            }
            out.push(entry.password.clone());
        }
        Ok(out)
    }
}
