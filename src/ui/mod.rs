//! egui-coupled application layer.
//!
//! Invariant: this module may import from `crate::core`, but `core`
//! must not import from `ui`.

pub mod components;
pub mod qr;
pub mod theme;
pub mod views;

use views::{apply_transition, View};

/// Top-level application state. Holds a stack of [`View`]s; the top
/// of the stack is what's drawn each frame.
pub struct App {
    view_stack: Vec<View>,
    /// Set to `true` after we've installed our theme. Used to apply it
    /// once on first frame instead of every frame.
    theme_installed: bool,
}

impl App {
    /// Build the app with the initial view stack populated. The bottom
    /// of the stack is the disclaimer; the user navigates outward from
    /// there.
    pub fn new() -> Self {
        Self {
            view_stack: vec![View::Disclaimer(views::disclaimer::State::default())],
            theme_installed: false,
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.theme_installed {
            theme::install(ctx);
            self.theme_installed = true;
        }

        let mut transition = views::Transition::Stay;

        egui::CentralPanel::default().show(ctx, |ui| {
            theme::centered_column(ui, |ui| {
                transition = self.draw_top(ctx, ui);
            });
        });

        // Esc = Back. Modals get first crack at consuming the key
        // (they call `ctx.input_mut(|i| i.consume_key(NONE, Escape))`
        // at the top of their close logic, which closes the modal
        // and removes the event from the queue). If the view didn't
        // already trigger a transition AND the modal didn't consume
        // Esc, treat it as a global Pop. Bottom of the stack stays
        // put — Esc on the disclaimer is a no-op.
        if matches!(transition, views::Transition::Stay)
            && self.view_stack.len() > 1
            && ctx.input_mut(|i| {
                i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
            })
        {
            transition = views::Transition::Pop;
        }

        let alive = apply_transition(&mut self.view_stack, transition);
        if !alive {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl App {
    fn draw_top(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) -> views::Transition {
        match self.view_stack.last_mut() {
            Some(View::Disclaimer(state)) => views::disclaimer::draw(state, ctx, ui),
            Some(View::FullDisclaimer(state)) => views::full_disclaimer::draw(state, ctx, ui),
            Some(View::Welcome(state)) => views::welcome::draw(state, ctx, ui),
            Some(View::MainMenu(state)) => views::main_menu::draw(state, ctx, ui),
            Some(View::Toolbox(state)) => views::toolbox::draw(state, ctx, ui),
            Some(View::QuickIdentityForm(state)) => {
                views::quick_identity_form::draw(state, ctx, ui)
            }
            Some(View::QuickIdentityResult(state)) => {
                views::quick_identity_result::draw(state, ctx, ui)
            }
            Some(View::QuickKprForm(state)) => views::quick_kpr_form::draw(state, ctx, ui),
            Some(View::QuickKprEncryptionChoice(state)) => views::quick_kpr_encryption_choice::draw(state, ctx, ui),
            Some(View::QuickKprPassword(state)) => views::quick_kpr_password::draw(state, ctx, ui),
            Some(View::QuickKprResult(state)) => views::quick_kpr_result::draw(state, ctx, ui),
            Some(View::EncryptFilePicker(state)) => views::encrypt_file_picker::draw(state, ctx, ui),
            Some(View::EncryptFileForm(state)) => views::encrypt_file_form::draw(state, ctx, ui),
            Some(View::EncryptFileResult(state)) => views::encrypt_file_result::draw(state, ctx, ui),
            Some(View::DecryptFilePicker(state)) => views::decrypt_file_picker::draw(state, ctx, ui),
            Some(View::DecryptFileForm(state)) => views::decrypt_file_form::draw(state, ctx, ui),
            Some(View::DecryptFileResult(state)) => views::decrypt_file_result::draw(state, ctx, ui),
            Some(View::CreateKeyPairForm(state)) => views::create_key_pair_form::draw(state, ctx, ui),
            Some(View::CreateKeyPairResult(state)) => views::create_key_pair_result::draw(state, ctx, ui),
            Some(View::PayPicker(state)) => views::pay_picker::draw(state, ctx, ui),
            Some(View::PayForm(state)) => views::pay_form::draw(state, ctx, ui),
            Some(View::PayConfirm(state)) => views::pay_confirm::draw(state, ctx, ui),
            Some(View::PayResult(state)) => views::pay_result::draw(state, ctx, ui),
            Some(View::BuildMenu(state)) => views::build_menu::draw(state, ctx, ui),
            Some(View::BuildDelegationForm(state)) => views::build_delegation_form::draw(state, ctx, ui),
            Some(View::BuildRevocationForm(state)) => views::build_revocation_form::draw(state, ctx, ui),
            Some(View::BuildRedelegationForm(state)) => views::build_redelegation_form::draw(state, ctx, ui),
            Some(View::BuildPiForm(state)) => views::build_pi_form::draw(state, ctx, ui),
            Some(View::BuildIdentityForm(state)) => views::build_identity_form::draw(state, ctx, ui),
            Some(View::BuildIdentityPasswords(state)) => views::build_identity_passwords::draw(state, ctx, ui),
            Some(View::BuildIdentityPaymentChoice(state)) => views::build_identity_payment_choice::draw(state, ctx, ui),
            Some(View::BuildIdentitySelfPayForm(state)) => views::build_identity_self_pay_form::draw(state, ctx, ui),
            Some(View::BuildIdentitySelfPayConfirm(state)) => views::build_identity_self_pay_confirm::draw(state, ctx, ui),
            Some(View::BuildIdentityResult(state)) => views::build_identity_result::draw(state, ctx, ui),
            Some(View::BuildPaymentChoice(state)) => views::build_payment_choice::draw(state, ctx, ui),
            Some(View::BuildUnpaidResult(state)) => views::build_unpaid_result::draw(state, ctx, ui),
            Some(View::FilePicker(state)) => views::file_picker_view::draw(state, ctx, ui),
            Some(View::ConfirmQuit(state)) => views::confirm_quit::draw(state, ctx, ui),
            None => views::Transition::Quit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_constructs_without_panic() {
        let app = App::new();
        // Initial view is the disclaimer.
        assert_eq!(app.view_stack.len(), 1);
        assert!(matches!(
            app.view_stack[0],
            View::Disclaimer(_)
        ));
    }
}
