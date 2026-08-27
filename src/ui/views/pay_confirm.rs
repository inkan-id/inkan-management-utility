//! Pay-for-On-Chain-Deployment confirmation screen. Renders the gas
//! + cost summary. "Write Batch" pushes the in-app folder picker;
//! when the user picks a directory and the picker pops, the artifacts
//! are written and the result screen is shown. "Back" pops back to
//! the form so the user can revise their numbers.

use crate::core::build_payment_artifacts::write_paid_artifacts;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::file_picker_view::{self, take_pending_pick, PickPurpose};
use crate::ui::views::{pay_form::SponsorBatchPreview, pay_result, Transition, View};

pub struct State {
    pub preview: SponsorBatchPreview,
    pub error: Option<String>,
    pub last_drawn_frame: Option<u64>,
}

impl State {
    pub fn new(preview: SponsorBatchPreview) -> Self {
        Self {
            preview,
            error: None,
            last_drawn_frame: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    if let Some(result) = take_pending_pick() {
        if matches!(result.purpose, PickPurpose::PayBatchOutDir) {
            match write_to_dir(&state.preview, &result.path) {
                Ok(path) => {
                    let p = &state.preview;
                    return Transition::Replace(View::PayResult(pay_result::State::new(
                        path,
                        p.tx_count,
                        p.sum_gas.clone(),
                    )));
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
                        "Choose the parent directory for the sponsor transaction batch",
                        PickPurpose::PayBatchOutDir,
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

fn write_to_dir(
    preview: &SponsorBatchPreview,
    out_dir: &std::path::Path,
) -> Result<std::path::PathBuf, String> {
    // Every code path that reaches here has gone through the offline
    // verifier, which only accepts the same five envelope kinds that
    // `op_config_for_pay_from_envelope` recognizes. So `op_config`
    // should always be `Some` here. If it isn't, the verifier and the
    // op_config helper have drifted apart — refuse to write rather
    // than silently fall back to a generic filename.
    let cfg = preview.op_config.as_ref().ok_or_else(|| {
        "Internal: envelope passed verification but its kind was not \
         recognized by op_config_for_pay_from_envelope. Refusing to \
         write."
            .to_string()
    })?;
    write_paid_artifacts(out_dir, cfg, &preview.batch)
        .map_err(|e| format!("Could not write sponsor batch: {e:#}"))
}

fn summary_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(label).strong());
        ui.label(value);
    });
    ui.add_space(theme::ITEM_SPACING);
}
