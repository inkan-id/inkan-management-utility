//! Build Inkan Identity — self-pay confirm screen. Mirrors
//! pay_confirm but at write time it calls
//! `write_all_identity_files_with_passwords(Paid)` so the entire
//! identity bundle (key zip, hot signer file, paid envelope JSON,
//! README) is produced — not just the signed batch JSON.

use crate::core::identity_artifacts::DraftIdentity;
use crate::core::identity_writer::{
    write_all_identity_files_with_passwords, IdentityCreationOutput,
};
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{
    build_identity_payment_choice::populate_dirs,
    build_identity_result,
    build_identity_self_pay_form::IdentitySelfPayPreview,
    Transition, View,
};

pub struct State {
    pub preview: IdentitySelfPayPreview,
    pub draft: DraftIdentity,
    pub passwords: Vec<zeroize::Zeroizing<String>>,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(
        preview: IdentitySelfPayPreview,
        draft: DraftIdentity,
        passwords: Vec<zeroize::Zeroizing<String>>,
    ) -> Self {
        Self {
            preview,
            draft,
            passwords,
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::BuildIdentitySelfPayParent) {
            match write_paid(state, &result.path) {
                Ok(summary) => {
                    return Transition::Replace(View::BuildIdentityResult(
                        build_identity_result::State::new(summary, true),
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
        components::header(ui, "Confirm sponsor transaction batch");

        if let Some(err) = &state.error {
            components::error_banner(ui, err);
        }

        let p = &state.preview;
        summary_row(ui, "Transactions in batch:", &p.tx_count.to_string());
        summary_row(
            ui,
            "Gas limit per transaction:",
            &p.gas_limit_per_tx.to_string(),
        );
        summary_row(ui, "Total max gas units:", &p.sum_gas);
        summary_row(
            ui,
            "Max fee per gas:",
            &format!("{} wei", p.max_fee_per_gas),
        );
        summary_row(
            ui,
            "Max priority fee per gas:",
            &format!("{} wei", p.max_priority_fee_per_gas),
        );
        summary_row(
            ui,
            "Worst-case total fee:",
            &format!("{} wei", p.worst_case_wei),
        );
        summary_row(
            ui,
            "Worst-case total fee:",
            &format!("{} ETH", p.worst_case_eth),
        );

        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.horizontal(|ui| {
            if components::monospace_button_focus(ui, "Write Batch", request_focus) {
                transition = Transition::Push(View::FilePicker(
                    file_picker_view::State::new_choose_folder(
                        "Choose the parent directory for the new identity bundle",
                        PickPurpose::BuildIdentitySelfPayParent,
                    ),
                ));
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "Back") {
                transition = Transition::Pop;
            }
        });
    });

    transition
}

fn summary_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(label).strong());
        ui.label(value);
    });
    ui.add_space(theme::ITEM_SPACING);
}

fn write_paid(
    state: &State,
    parent: &std::path::Path,
) -> Result<crate::core::identity_writer::FinalIdentitySummaryData, String> {
    let mut draft = state.draft.clone();
    populate_dirs(&mut draft, &parent.to_path_buf())?;
    let output = IdentityCreationOutput::Paid {
        signed_batch: state.preview.batch.clone(),
    };
    pollster::block_on(write_all_identity_files_with_passwords(
        &draft,
        &state.passwords,
        &output,
    ))
    .map_err(|e| format!("Could not write identity files: {e:#}"))
}
