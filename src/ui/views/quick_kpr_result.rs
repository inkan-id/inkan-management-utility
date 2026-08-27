//! Quick Key Pair Replacement result / next-steps view. Step-by-step
//! layout: header "Your key pair replacement is ready", "Output
//! folder: …", "Next steps:", two numbered steps, "A copy of these
//! instructions is in …", Back button.

use crate::core::quick_kpr::QuickKeyPairReplacementResult;
use crate::ui::components;
use crate::ui::qr;
use crate::ui::theme;
use crate::ui::views::Transition;

pub struct State {
    pub result: QuickKeyPairReplacementResult,
    pub last_drawn_frame: Option<u64>,
    pub qr: Option<qr::QrModalState>,
}

impl State {
    pub fn new(result: QuickKeyPairReplacementResult) -> Self {
        Self {
            result,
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

/// Renders a numbered step. When `show_qr` is set, a QR icon is drawn beside
/// the filename; returns `true` the frame it's clicked.
fn step(
    ui: &mut egui::Ui,
    n: usize,
    title: &str,
    filename: &str,
    show_qr: bool,
    body: &str,
) -> bool {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(format!("{n}.")).strong());
        ui.label(egui::RichText::new(title).strong());
    });
    let mut qr_clicked = false;
    ui.indent("filename_indent", |ui| {
        ui.horizontal(|ui| {
            components::filename_label(ui, filename);
            if show_qr && components::qr_icon_button(ui) {
                qr_clicked = true;
            }
        });
    });
    ui.indent("body_indent", |ui| {
        ui.label(body);
    });
    ui.add_space(theme::PARAGRAPH_SPACING);
    qr_clicked
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let mut open_send = false;
    let mut open_new = false;

    let send_name = file_name_str(&state.result.send_to_sponsor);
    let new_name = file_name_str(&state.result.new_delegatee);
    let next_name = file_name_str(&state.result.next_steps);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Your key pair replacement is ready");

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Output folder: ").strong());
            components::filename_label(ui, state.result.tx_dir.display().to_string());
        });
        ui.add_space(theme::PARAGRAPH_SPACING);

        ui.label(egui::RichText::new("Next steps:").strong());
        ui.add_space(theme::ITEM_SPACING);

        if step(
            ui,
            1,
            "Send this file to a sponsor for fee payment.",
            &send_name,
            true,
            "Once a sponsor broadcasts it, the replacement is live on-chain.",
        ) {
            open_send = true;
        }

        if state.result.for_everyday_signing {
            if step(
                ui,
                2,
                "Use this key for everyday signing.",
                &new_name,
                true,
                "This file holds the new signer's private key for signing Nostr \
                 events. Load the key into a browser extension or signing tool, \
                 and keep it secret like any private key or password.",
            ) {
                open_new = true;
            }
        } else {
            // Encrypted .enc — not a plaintext key, so no QR transfer.
            step(
                ui,
                2,
                "Keep this file top-secret.",
                &new_name,
                false,
                "This is the encrypted private key for the new delegatee. Keep \
                 it on offline storage (e.g. a USB drive) and remember the \
                 password — you'll need both the next time you use this key.",
            );
        }

        ui.horizontal(|ui| {
            ui.label("A copy of these instructions is in");
            components::filename_label(ui, &next_name);
            ui.label(".");
        });

        ui.add_space(16.0);

        let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
        if components::monospace_button_focus(ui, "Back", request_focus) {
            transition = Transition::PopToWelcome;
        }
    });

    if open_send {
        state.qr = Some(qr::QrModalState::open(
            &state.result.send_to_sponsor,
            qr::QrKind::Transaction,
        ));
    }
    if open_new {
        state.qr = Some(qr::QrModalState::open(
            &state.result.new_delegatee,
            qr::QrKind::SigningKey,
        ));
    }
    qr::draw(&mut state.qr, ctx);

    transition
}
