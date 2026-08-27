//! Create Key Pair result view. Shows the path of the single file
//! the flow just wrote — either the encrypted `.enc` (cold-storage
//! branch) or the plaintext signer `.txt` (hot-for-signing branch).
//! The two are mutually exclusive (XOR) — see CreateKeyPairOutcome.

use crate::ui::components;
use crate::ui::qr;
use crate::ui::theme;
use crate::ui::views::{create_key_pair_form::CreateKeyPairOutcome, Transition};

pub struct State {
    pub outcome: CreateKeyPairOutcome,
    pub last_drawn_frame: Option<u64>,
    pub qr: Option<qr::QrModalState>,
}

impl State {
    pub fn new(outcome: CreateKeyPairOutcome) -> Self {
        Self {
            outcome,
            last_drawn_frame: None,
            qr: None,
        }
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let mut open_qr = false;

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Key pair created");

        if state.outcome.hot_for_signing {
            components::paragraph(
                ui,
                "Created and saved key pair in this plaintext signer file:",
            );
            ui.label(egui::RichText::new("Plaintext (hot signer):").strong());
            ui.add_space(theme::ITEM_SPACING);
            if let Some(plain) = &state.outcome.plaintext_path {
                ui.horizontal(|ui| {
                    components::filename_label(ui, plain.display().to_string());
                    if components::qr_icon_button(ui) {
                        open_qr = true;
                    }
                });
            }
        } else {
            components::paragraph(
                ui,
                "Created and saved key pair in this symmetrically encrypted file:",
            );
            ui.label(egui::RichText::new("Encrypted:").strong());
            ui.add_space(theme::ITEM_SPACING);
            if let Some(enc) = &state.outcome.encrypted_path {
                components::filename_label(ui, enc.display().to_string());
            }
        }
        ui.add_space(theme::PARAGRAPH_SPACING);

        let request_focus =
            components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
        if components::monospace_button_focus(ui, "Back", request_focus) {
            transition = Transition::PopToMainMenu;
        }
    });

    if open_qr {
        if let Some(plain) = &state.outcome.plaintext_path {
            state.qr = Some(qr::QrModalState::open(plain, qr::QrKind::SigningKey));
        }
    }
    qr::draw(&mut state.qr, ctx);

    transition
}
