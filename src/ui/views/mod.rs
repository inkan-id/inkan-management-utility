//! Per-screen view modules.
//!
//! Each view is a struct holding view-local state plus a free-function
//! `draw(state, ctx, ui) -> Transition`. The dispatcher in `ui::App`
//! matches on the [`View`] enum's variants and routes to the right
//! draw call.

pub mod build_delegation_form;
pub mod build_identity_form;
pub mod build_identity_passwords;
pub mod build_identity_payment_choice;
pub mod build_identity_result;
pub mod build_identity_self_pay_confirm;
pub mod build_identity_self_pay_form;
pub mod build_menu;
pub mod build_redelegation_form;
pub mod build_revocation_form;
pub mod build_payment_choice;
pub mod build_pi_form;
pub mod build_unpaid_result;
pub mod confirm_quit;
pub mod create_key_pair_form;
pub mod create_key_pair_result;
pub mod decrypt_file_form;
pub mod file_picker_view;
pub mod decrypt_file_picker;
pub mod decrypt_file_result;
pub mod disclaimer;
pub mod encrypt_file_form;
pub mod encrypt_file_picker;
pub mod encrypt_file_result;
pub mod full_disclaimer;
pub mod main_menu;
pub mod pay_confirm;
pub mod pay_form;
pub mod pay_picker;
pub mod pay_result;
pub mod quick_identity_form;
pub mod quick_identity_result;
pub mod quick_kpr_encryption_choice;
pub mod quick_kpr_form;
pub mod quick_kpr_password;
pub mod quick_kpr_result;
pub mod toolbox;
pub mod welcome;

/// The set of screens this binary can show. Each variant owns its
/// per-screen state. New offline flows added in later versions become
/// new variants here — purely additive.
pub enum View {
    Disclaimer(disclaimer::State),
    FullDisclaimer(full_disclaimer::State),
    Welcome(welcome::State),
    MainMenu(main_menu::State),
    Toolbox(toolbox::State),
    QuickIdentityForm(quick_identity_form::State),
    QuickIdentityResult(quick_identity_result::State),
    QuickKprForm(quick_kpr_form::State),
    QuickKprEncryptionChoice(quick_kpr_encryption_choice::State),
    QuickKprPassword(quick_kpr_password::State),
    QuickKprResult(quick_kpr_result::State),
    EncryptFilePicker(encrypt_file_picker::State),
    EncryptFileForm(encrypt_file_form::State),
    EncryptFileResult(encrypt_file_result::State),
    DecryptFilePicker(decrypt_file_picker::State),
    DecryptFileForm(decrypt_file_form::State),
    DecryptFileResult(decrypt_file_result::State),
    CreateKeyPairForm(create_key_pair_form::State),
    CreateKeyPairResult(create_key_pair_result::State),
    PayPicker(pay_picker::State),
    PayForm(pay_form::State),
    PayConfirm(pay_confirm::State),
    PayResult(pay_result::State),
    BuildMenu(build_menu::State),
    BuildDelegationForm(build_delegation_form::State),
    BuildRevocationForm(build_revocation_form::State),
    BuildRedelegationForm(build_redelegation_form::State),
    BuildPiForm(build_pi_form::State),
    BuildIdentityForm(build_identity_form::State),
    BuildIdentityPasswords(build_identity_passwords::State),
    BuildIdentityPaymentChoice(build_identity_payment_choice::State),
    BuildIdentitySelfPayForm(build_identity_self_pay_form::State),
    BuildIdentitySelfPayConfirm(build_identity_self_pay_confirm::State),
    BuildIdentityResult(build_identity_result::State),
    BuildPaymentChoice(build_payment_choice::State),
    BuildUnpaidResult(build_unpaid_result::State),
    FilePicker(file_picker_view::State),
    ConfirmQuit(confirm_quit::State),
}

/// What a view returns from its `draw` call. `Stay` means no change
/// to the stack.
pub enum Transition {
    Stay,
    Push(View),
    Pop,
    /// Pop frames repeatedly until the top of the stack is a
    /// `View::MainMenu`, or the stack empties (in which case the app
    /// exits — same semantics as `Pop` on a singleton stack). Used by
    /// terminal "result" screens that should drop the user back at
    /// Main Menu rather than the picker / form they came from.
    PopToMainMenu,
    /// Same shape as `PopToMainMenu`, but stops at the first
    /// `View::Welcome`. Used by terminal "result" screens of the
    /// Quick flows so the user lands back on Welcome rather than on
    /// the form they just submitted.
    PopToWelcome,
    Replace(View),
    Quit,
}

/// Apply a transition to a view stack. Returns `false` if the app
/// should exit (either an explicit `Quit` or a `Pop` that emptied the
/// stack). Pure function — no rendering, fully unit-testable.
#[must_use]
pub fn apply_transition(stack: &mut Vec<View>, transition: Transition) -> bool {
    match transition {
        Transition::Stay => true,
        Transition::Push(v) => {
            stack.push(v);
            true
        }
        Transition::Pop => {
            stack.pop();
            !stack.is_empty()
        }
        Transition::PopToMainMenu => {
            // Pop the current frame first (we're always called from
            // somewhere above MainMenu in the legitimate use case),
            // then continue popping while the top is *not* MainMenu.
            stack.pop();
            while let Some(top) = stack.last() {
                if matches!(top, View::MainMenu(_)) {
                    break;
                }
                stack.pop();
            }
            !stack.is_empty()
        }
        Transition::PopToWelcome => {
            stack.pop();
            while let Some(top) = stack.last() {
                if matches!(top, View::Welcome(_)) {
                    break;
                }
                stack.pop();
            }
            !stack.is_empty()
        }
        Transition::Replace(v) => {
            stack.pop();
            stack.push(v);
            true
        }
        Transition::Quit => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_view() -> View {
        View::Welcome(welcome::State::default())
    }

    #[test]
    fn push_grows_stack() {
        let mut stack = vec![dummy_view()];
        let alive = apply_transition(&mut stack, Transition::Push(dummy_view()));
        assert!(alive);
        assert_eq!(stack.len(), 2);
    }

    #[test]
    fn pop_shrinks_stack() {
        let mut stack = vec![dummy_view(), dummy_view()];
        let alive = apply_transition(&mut stack, Transition::Pop);
        assert!(alive);
        assert_eq!(stack.len(), 1);
    }

    #[test]
    fn pop_to_empty_means_exit() {
        let mut stack = vec![dummy_view()];
        let alive = apply_transition(&mut stack, Transition::Pop);
        assert!(!alive);
        assert!(stack.is_empty());
    }

    #[test]
    fn replace_swaps_top() {
        let mut stack = vec![dummy_view(), dummy_view()];
        let alive = apply_transition(&mut stack, Transition::Replace(dummy_view()));
        assert!(alive);
        assert_eq!(stack.len(), 2);
    }

    #[test]
    fn stay_leaves_stack_unchanged() {
        let mut stack = vec![dummy_view(), dummy_view()];
        let alive = apply_transition(&mut stack, Transition::Stay);
        assert!(alive);
        assert_eq!(stack.len(), 2);
    }

    #[test]
    fn quit_returns_false() {
        let mut stack = vec![dummy_view()];
        let alive = apply_transition(&mut stack, Transition::Quit);
        assert!(!alive);
    }

    #[test]
    fn pop_to_main_menu_unwinds_intermediate_frames() {
        let mut stack = vec![
            View::Welcome(welcome::State::default()),
            View::MainMenu(main_menu::State::default()),
            View::Toolbox(toolbox::State::default()),
            View::EncryptFilePicker(encrypt_file_picker::State::default()),
            // Imagine the user is now on a result screen pushed on top.
            View::EncryptFileResult(encrypt_file_result::State::new(
                crate::ui::views::encrypt_file_form::EncryptOutcome {
                    method_label: "test".to_string(),
                    output_path: std::path::PathBuf::from("/tmp/x"),
                },
            )),
        ];
        let alive = apply_transition(&mut stack, Transition::PopToMainMenu);
        assert!(alive);
        assert_eq!(stack.len(), 2);
        assert!(matches!(stack.last(), Some(View::MainMenu(_))));
    }

    #[test]
    fn pop_to_main_menu_with_no_main_menu_empties_and_exits() {
        // Defensive: if there's no MainMenu in the stack at all, we
        // unwind everything and signal exit (caller closes the app).
        let mut stack = vec![dummy_view(), dummy_view()];
        let alive = apply_transition(&mut stack, Transition::PopToMainMenu);
        assert!(!alive);
        assert!(stack.is_empty());
    }
}
