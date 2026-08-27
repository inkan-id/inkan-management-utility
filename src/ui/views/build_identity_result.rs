//! Build Inkan Identity — result screen. Shows the identity bundle
//! directory plus the master + signer EOA addresses (so the user
//! can verify them at a glance). Back returns to Main Menu.

use crate::core::identity_writer::FinalIdentitySummaryData;
use crate::ui::components;
use crate::ui::qr;
use crate::ui::theme;
use crate::ui::views::Transition;

pub struct State {
    pub summary: FinalIdentitySummaryData,
    pub paid: bool,
    pub last_drawn_frame: Option<u64>,
    pub qr: Option<qr::QrModalState>,
}

impl State {
    pub fn new(summary: FinalIdentitySummaryData, paid: bool) -> Self {
        Self {
            summary,
            paid,
            last_drawn_frame: None,
            qr: None,
        }
    }
}

fn file_name_str(p: &std::path::Path) -> String {
    p.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let mut open_tx = false;
    let mut open_signer = false;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(
            ui,
            if state.paid {
                "Identity bundle saved (paid)"
            } else {
                "Identity bundle saved (unpaid)"
            },
        );

        // Surface non-fatal warnings from the writer (e.g. instruction
        // JSON failed to render — keys themselves are fine).
        if let Some(w) = &state.summary.warning {
            components::error_banner(ui, w);
        }
        components::paragraph(
            ui,
            &format!(
                "Saved {} for identity \"{}\":",
                state.summary.onchain_file_label, state.summary.identity_name
            ),
        );

        ui.indent("build_id_result_dir", |ui| {
            ui.label(egui::RichText::new("Bundle directory:").strong());
            components::filename_label(ui, &state.summary.tx_dir);
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

        // Transferable files: the on-chain instruction JSON and the
        // unencrypted hot signer key. Each gets a QR-transfer affordance.
        ui.indent("build_id_result_files", |ui| {
            ui.label(
                egui::RichText::new(if state.paid {
                    "Ready-to-broadcast transaction:"
                } else {
                    "On-chain instruction envelope:"
                })
                .strong(),
            );
            ui.horizontal(|ui| {
                components::filename_label(ui, file_name_str(&state.summary.onchain_json_path));
                if components::qr_icon_button(ui) {
                    open_tx = true;
                }
            });
            ui.add_space(theme::ITEM_SPACING);

            ui.label(egui::RichText::new("Hot signer key file (unencrypted):").strong());
            ui.horizontal(|ui| {
                components::filename_label(ui, file_name_str(&state.summary.hot_signer_path));
                if components::qr_icon_button(ui) {
                    open_signer = true;
                }
            });
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.label(egui::RichText::new("Master ETH address:").strong());
        components::filename_label(
            ui,
            state
                .summary
                .all_eth_addresses
                .first()
                .map(|s| s.as_str())
                .unwrap_or(""),
        );
        ui.add_space(theme::ITEM_SPACING);

        ui.label(egui::RichText::new("Signer ETH address:").strong());
        components::filename_label(
            ui,
            state
                .summary
                .all_eth_addresses
                .last()
                .map(|s| s.as_str())
                .unwrap_or(""),
        );
        ui.add_space(theme::PARAGRAPH_SPACING);

        components::paragraph(
            ui,
            if state.paid {
                "The bundle directory contains the encrypted key files (zipped), \
                 the unencrypted hot signer file, the ready-to-broadcast \
                 transaction JSON, and a README with next steps."
            } else {
                "The bundle directory contains the encrypted key files (zipped), \
                 the unencrypted hot signer file, the unpaid instruction envelope, \
                 and a README with next steps. Hand the JSON to your sponsor \
                 for on-chain submission, or use Pay for On-Chain Deployment \
                 from Advanced Options to pay it yourself."
            },
        );

        let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
        if components::monospace_button_focus(ui, "Back", request_focus) {
            transition = Transition::PopToMainMenu;
        }
    });

    if open_tx {
        state.qr = Some(qr::QrModalState::open(
            &state.summary.onchain_json_path,
            qr::QrKind::Transaction,
        ));
    }
    if open_signer {
        state.qr = Some(qr::QrModalState::open(
            &state.summary.hot_signer_path,
            qr::QrKind::SigningKey,
        ));
    }
    qr::draw(&mut state.qr, ctx);

    transition
}
