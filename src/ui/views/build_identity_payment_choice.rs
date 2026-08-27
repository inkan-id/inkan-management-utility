//! Build Inkan Identity — payment choice.
//!
//! Two buttons:
//!   - **Have a sponsor pay** → in-app folder picker (parent dir) →
//!     fills `draft.tx_out_dir` / `draft.key_out_dir` with
//!     `<parent>/<name>-Inkan-ID/` and `…/generated_private_keys/`,
//!     then `write_all_identity_files(Unpaid)` → `BuildIdentityResult`.
//!   - **Pay now** → builds the on-chain envelope via
//!     `build_sponsored_identity_creation_envelope` and pushes
//!     `BuildIdentitySelfPayForm` (the GUI's identity-flavoured
//!     payer-key + nonce + gas form).

use std::path::PathBuf;

use serde_json::Value;

use crate::core::identity_artifacts::{sanitize_filename, DraftIdentity};
use crate::core::identity_writer::{
    write_all_identity_files_with_passwords, IdentityCreationOutput,
};
use crate::core::sponsored_identity_bundle::build_sponsored_identity_creation_envelope;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{build_identity_result, build_identity_self_pay_form, Transition, View};

pub struct State {
    pub draft: DraftIdentity,
    pub passwords: Vec<zeroize::Zeroizing<String>>,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(draft: DraftIdentity, passwords: Vec<zeroize::Zeroizing<String>>) -> Self {
        Self {
            draft,
            passwords,
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::BuildIdentityUnpaidParent) {
            match write_unpaid(state, &result.path) {
                Ok(summary) => {
                    return Transition::Replace(View::BuildIdentityResult(
                        build_identity_result::State::new(summary, false),
                    ));
                }
                Err(msg) => state.error = Some(msg),
            }
        }
    }

    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "How will the Ethereum gas fees be paid?");

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        ui.horizontal(|ui| {
            if components::monospace_button_focus(
                ui,
                "I will ask a sponsor to pay",
                request_focus,
            ) {
                transition = Transition::Push(View::FilePicker(
                    file_picker_view::State::new_choose_folder(
                        "Choose the parent directory for the new identity bundle",
                        PickPurpose::BuildIdentityUnpaidParent,
                    ),
                ));
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "I will pay the gas fees myself") {
                match build_envelope(&state.draft) {
                    Ok(envelope) => {
                        transition = Transition::Push(View::BuildIdentitySelfPayForm(
                            build_identity_self_pay_form::State::new(
                                state.draft.clone(),
                                state.passwords.clone(),
                                envelope,
                            ),
                        ));
                    }
                    Err(msg) => state.error = Some(msg),
                }
            }
        });

        ui.add_space(theme::PARAGRAPH_SPACING);
        if components::monospace_button(ui, "Back") {
            transition = Transition::Pop;
        }
    });

    transition
}

fn build_envelope(draft: &DraftIdentity) -> Result<Value, String> {
    pollster::block_on(build_sponsored_identity_creation_envelope(draft))
        .map_err(|e| format!("Could not build identity envelope: {e:#}"))
}

fn write_unpaid(
    state: &State,
    parent: &std::path::Path,
) -> Result<crate::core::identity_writer::FinalIdentitySummaryData, String> {
    let mut draft = state.draft.clone();
    populate_dirs(&mut draft, &parent.to_path_buf())?;

    pollster::block_on(write_all_identity_files_with_passwords(
        &draft,
        &state.passwords,
        &IdentityCreationOutput::Unpaid,
    ))
    .map_err(|e| format!("Could not write identity files: {e:#}"))
}

/// Set `draft.tx_out_dir` / `draft.key_out_dir` based on a
/// user-picked PARENT directory. The flow creates
/// `<parent>/<name>-Inkan-ID/` and a `generated_private_keys`
/// subfolder underneath. Errors out if the bundle dir already exists.
pub fn populate_dirs(draft: &mut DraftIdentity, parent: &PathBuf) -> Result<(), String> {
    let bundle_dirname = format!("{}-Inkan-ID", sanitize_filename(&draft.identity_name));
    let bundle_path = parent.join(&bundle_dirname);
    if bundle_path.exists() {
        return Err(format!(
            "A directory for this identity name already exists: {}. Pick a different parent or rename the existing directory first.",
            bundle_path.display()
        ));
    }
    let bundle_str = bundle_path.to_string_lossy().into_owned();
    draft.tx_out_dir = bundle_str.clone();
    draft.key_out_dir = format!("{bundle_str}/generated_private_keys");
    Ok(())
}
