//! Quick Identity result / next-steps view. Step-by-step layout:
//! header "Your identity is ready", "Output folder: …", "Next steps:",
//! four numbered steps, "A copy of these instructions is in …",
//! Back button.

use crate::core::quick_identity::QuickIdentityResult;
use crate::ui::components;
use crate::ui::qr;
use crate::ui::theme;
use crate::ui::views::Transition;

pub struct State {
    pub result: QuickIdentityResult,
    pub last_drawn_frame: Option<u64>,
    pub qr: Option<qr::QrModalState>,
}

impl State {
    pub fn new(result: QuickIdentityResult) -> Self {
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

/// Renders a numbered step. When `show_qr` is set and a filename is present, a
/// QR icon is drawn beside the filename; returns `true` the frame it's clicked.
fn step(
    ui: &mut egui::Ui,
    n: usize,
    title: &str,
    filename: Option<&str>,
    show_qr: bool,
    body: &str,
) -> bool {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(format!("{n}.")).strong());
        ui.label(egui::RichText::new(title).strong());
    });
    let mut qr_clicked = false;
    if let Some(f) = filename {
        ui.indent("filename_indent", |ui| {
            ui.horizontal(|ui| {
                components::filename_label(ui, f);
                if show_qr && components::qr_icon_button(ui) {
                    qr_clicked = true;
                }
            });
        });
    }
    ui.indent("body_indent", |ui| {
        ui.label(body);
    });
    ui.add_space(theme::PARAGRAPH_SPACING);
    qr_clicked
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let mut open_send = false;
    let mut open_signing = false;

    let send_name = file_name_str(&state.result.send_to_sponsor);
    let keep_name = file_name_str(&state.result.keep_top_secret);
    let signing_name = file_name_str(&state.result.use_for_signing);
    let next_name = file_name_str(&state.result.next_steps);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Your identity is ready");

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
            Some(&send_name),
            true,
            "Once a sponsor broadcasts it, your identity is live on-chain.",
        ) {
            open_send = true;
        }
        step(
            ui,
            2,
            "Keep this file secret — ideally on offline storage.",
            Some(&keep_name),
            false,
            "You'll need it later if you ever revoke and replace a signing key or \
             otherwise modify this identity. Keep the file on a USB drive or other \
             storage that's not connected to the internet. Never share it with anyone.",
        );
        if step(
            ui,
            3,
            "Use this key for everyday signing.",
            Some(&signing_name),
            true,
            "This file holds the signer's private key for signing Nostr events. \
             Load the key into a browser extension or signing tool, and keep it \
             secret like any private key or password.",
        ) {
            open_signing = true;
        }
        step(
            ui,
            4,
            "Remember your password.",
            None,
            false,
            "Without it, the encrypted files in the zip above are useless.",
        );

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
    if open_signing {
        state.qr = Some(qr::QrModalState::open(
            &state.result.use_for_signing,
            qr::QrKind::SigningKey,
        ));
    }
    qr::draw(&mut state.qr, ctx);

    transition
}
