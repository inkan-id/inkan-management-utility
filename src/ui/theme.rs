//! Visual theme: light theme, system fonts, max content width ~720 px,
//! modest padding, semantic colors only.

use egui::Color32;

/// Maximum reading-column width (px). Wider windows centre this column
/// rather than stretching content edge-to-edge.
pub const MAX_CONTENT_WIDTH: f32 = 720.0;

/// Outer padding (px) inside each view.
pub const VIEW_PADDING: f32 = 24.0;

/// Spacing between stacked items inside a form / paragraph block.
pub const ITEM_SPACING: f32 = 8.0;

/// Spacing between paragraph-level blocks.
pub const PARAGRAPH_SPACING: f32 = 16.0;

/// Color used for in-app error messages.
pub const ERROR_COLOR: Color32 = Color32::from_rgb(0xC0, 0x39, 0x2B);

/// Apply our look to the egui style. Called once at app startup.
pub fn install(ctx: &egui::Context) {
    // Start from the egui Light visuals, then darken the panel
    // background so the white TextEdit fields stand out clearly
    // against it. Buttons get a slightly lighter fill plus a darker
    // stroke so they read as buttons (not as highlighted text)
    // against the gray-228 panel.
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = Color32::from_gray(228);
    visuals.window_fill = Color32::from_gray(228);

    let stroke_inactive = egui::Stroke::new(1.0, Color32::from_gray(150));
    let stroke_hovered = egui::Stroke::new(1.0, Color32::from_gray(110));
    let stroke_active = egui::Stroke::new(1.5, Color32::from_gray(80));

    visuals.widgets.inactive.bg_fill = Color32::from_gray(245);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_gray(245);
    visuals.widgets.inactive.bg_stroke = stroke_inactive;
    visuals.widgets.hovered.bg_fill = Color32::from_gray(232);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_gray(232);
    visuals.widgets.hovered.bg_stroke = stroke_hovered;
    visuals.widgets.active.bg_fill = Color32::from_gray(218);
    visuals.widgets.active.weak_bg_fill = Color32::from_gray(218);
    visuals.widgets.active.bg_stroke = stroke_active;

    // Darken body / paragraph text so it doesn't visually recede next
    // to framed buttons. egui's Light-theme default for non-interactive
    // text is gray ~96 which reads as "ghosted"; gray 40 is closer to
    // on-paper contrast without going pure black. We set the widget-
    // visual color directly (rather than `override_text_color`) so
    // hyperlinks keep their default blue from `hyperlink_color`.
    visuals.widgets.noninteractive.fg_stroke.color = Color32::from_gray(40);

    // egui's `ui.indent()` draws a thin vertical guide line to the
    // left of indented content by default. We use indent purely for
    // bullet-style offset, so suppress the line.
    visuals.indent_has_left_vline = false;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(ITEM_SPACING, ITEM_SPACING);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(VIEW_PADDING);
    // Standard widget height. Forces TextEdit and Button to share a
    // baseline height so they align properly when rendered side-by-side
    // in a horizontal row.
    style.spacing.interact_size = egui::vec2(40.0, 28.0);

    // Bump every text style. Body text in particular needs to read
    // strongly (against the gray-228 panel) so it doesn't recede
    // next to framed buttons.
    use egui::{FontFamily, FontId, TextStyle};
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(17.0, FontFamily::Proportional));
    style
        .text_styles
        .insert(TextStyle::Heading, FontId::new(24.0, FontFamily::Proportional));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::new(17.0, FontFamily::Proportional));
    style
        .text_styles
        .insert(TextStyle::Monospace, FontId::new(15.0, FontFamily::Monospace));
    style
        .text_styles
        .insert(TextStyle::Small, FontId::new(13.0, FontFamily::Proportional));

    ctx.set_style(style);
}

/// Wrap the body of a view inside a centred column of at most
/// [`MAX_CONTENT_WIDTH`] pixels, with extra top padding so short
/// screens float toward the middle of the window vertically.
///
/// The horizontal centering is exact (the column is centred in the
/// available width); the vertical centering is approximate — we
/// use an "expected typical content height" to pick a top padding,
/// clamped to a minimum so the content never hugs the top edge.
/// This avoids a measure-then-draw two-pass that egui's immediate-
/// mode loop doesn't naturally support.
pub fn centered_column<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let available_w = ui.available_width();
    let width = available_w.min(MAX_CONTENT_WIDTH);
    let h_pad = ((available_w - width) / 2.0).max(0.0);

    let available_h = ui.available_height();
    let typical_content_h: f32 = 580.0;
    // Half of the natural "true vertical center" pad, clamped to a
    // small minimum so content never hugs the top edge. Result:
    // short screens still float toward the middle; tall screens get
    // a comfortable but compact top inset that lets the bottom of
    // the content fit without scrolling.
    let v_pad = ((available_h - typical_content_h) / 4.0).max(20.0);

    ui.add_space(v_pad);
    ui.horizontal_top(|ui| {
        ui.add_space(h_pad);
        let result = ui
            .vertical(|ui| {
                ui.set_max_width(width);
                add_contents(ui)
            })
            .inner;
        ui.add_space(h_pad);
        result
    })
    .inner
}
