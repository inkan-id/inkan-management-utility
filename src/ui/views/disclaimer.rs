//! Brief disclaimer (welcome) view: six paragraphs, a "Read the full
//! disclaimer" link that pushes the full subview, and "I've read and
//! agree, continue" / "Quit" buttons.

use crate::core::disclaimer_text::BRIEF_DISCLAIMER_PARAGRAPHS;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::{full_disclaimer, welcome, Transition, View};

#[derive(Default)]
pub struct State {
    /// Tracks the last frame the view was drawn so initial focus
    /// can re-set on every entry (first push AND every back-pop).
    pub last_drawn_frame: Option<u64>,
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;
    let request_focus =
        components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);

    components::dark_form_scroll(ctx, ui, |ui| {
        components::header(ui, "Inkan Management Utility");

        for (i, para) in BRIEF_DISCLAIMER_PARAGRAPHS.iter().enumerate() {
            match i {
                3 => {
                    ui.indent("brief_bullets_open", |ui| {
                        ui.label(format!("1. {para}"));
                    });
                    ui.add_space(theme::PARAGRAPH_SPACING);
                }
                4 => {
                    ui.indent("brief_bullets_two", |ui| {
                        ui.label(format!("2. {para}"));
                    });
                    ui.add_space(theme::PARAGRAPH_SPACING);
                }
                _ => components::paragraph(ui, para),
            }
        }

        if components::link_button(ui, "Read the full disclaimer", request_focus) {
            transition =
                Transition::Push(View::FullDisclaimer(full_disclaimer::State::default()));
        }
        ui.add_space(16.0);

        ui.horizontal(|ui| {
            if components::monospace_button(ui, "I've read and agree, continue") {
                // Push (not Replace) so the user can navigate back
                // here from Welcome via Back / Esc.
                transition = Transition::Push(View::Welcome(welcome::State::default()));
            }
            ui.add_space(12.0);
            if components::monospace_button(ui, "Quit") {
                transition = Transition::Quit;
            }
        });
    });

    transition
}
