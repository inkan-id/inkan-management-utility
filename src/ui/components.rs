//! Reusable widgets shared across views: header, paragraph, form
//! row labels, error banner, primary / secondary buttons,
//! `monospace_button`, the dark-theme helpers (`apply_inkan_dark_chrome`,
//! `dark_text_input`, `dark_modal`), and the inkan-logo painters.

use crate::ui::theme;

// ── Inkan dark theme — color palette ───────────────────────────────
//
// All three constants resolve to a single Color32 each, and are the
// only values used app-wide for foreground/background in the dark
// register. Pinning them here means callers can't accidentally pick
// a slightly-off shade.
//
// Source: inkan-jumble's standard dark theme (`src/index.css`):
//   --background: hsl(0 0% 9%)  → #171717
//   --foreground: hsl(0 0% 98%) → #FAFAFA

/// Page background and panel fill in the inkan dark theme.
pub const DARK_BG: egui::Color32 = egui::Color32::from_rgb(0x17, 0x17, 0x17);

/// Foreground white — labels, button borders, button text, the
/// inkan logo's fill, the file picker's borders / dividers / path
/// breadcrumb. Anything readable on the dark background.
pub const DARK_FG: egui::Color32 = egui::Color32::from_rgb(0xFA, 0xFA, 0xFA);

/// Near-black text used inside white-interior TextEdit fields. The
/// fields stay white (egui's default `extreme_bg_color`) so user
/// input has a high-contrast editing surface, distinct from the
/// dark form chrome around them.
pub const DARK_TEXT_ON_LIGHT: egui::Color32 = egui::Color32::from_rgb(0x17, 0x17, 0x17);

/// Selection highlight inside TextEdit — light blue that's visible
/// on the white field. Stroke (selected glyph color) is dark so
/// the selected text stays legible.
pub const SELECTION_BG_BLUE: egui::Color32 = egui::Color32::from_rgb(0x99, 0xC8, 0xFF);

/// Hyperlink blue — matches inkan-jumble's delegation tables
/// (`#66a3ff`), which read well against the dark background.
pub const LINK_BLUE: egui::Color32 = egui::Color32::from_rgb(0x66, 0xA3, 0xFF);

/// Lighter hover variant of `LINK_BLUE` (`#99c2ff`), also from
/// inkan-jumble.
pub const LINK_BLUE_HOVER: egui::Color32 = egui::Color32::from_rgb(0x99, 0xC2, 0xFF);

/// Background fill of the checkbox indicator on hover (and on
/// keyboard focus, which routes through the same widget visuals
/// as hover in egui 0.29). Default state is transparent so the box
/// reads as an outline; hover / focus get this subtle fill so the
/// user knows the cursor / Tab focus is on the checkbox.
pub const CHECKBOX_BG_HOVER: egui::Color32 = egui::Color32::from_rgb(0x33, 0x33, 0x33);

/// Apply the inkan dark theme to the screen and to `ui`'s visuals.
/// Returns the rect at which the view should draw its content; pass
/// it to `ui.allocate_ui_at_rect(form_rect, |ui| { ... })` so the
/// form anchors to the right of the inkan logo with the standard
/// gutter and the standard top inset.
///
/// What this does:
///   - Paints a full-screen dark rect on `LayerId::background`.
///   - Paints the inkan logo (lightning + wordmark, white) at the
///     screen's upper-left, ~36 px tall.
///   - Overrides `ui.visuals_mut()` so every text-rendering path
///     resolves to `DARK_FG` and the TextEdit selection highlight
///     uses `SELECTION_BG_BLUE`.
///   - Returns the form rect: anchored at `~(174, 80)` from the
///     window's upper-left, max width 720 px, height available.
///
/// Pin EVERY widget-state's `fg_stroke.color` to `DARK_FG`: plain
/// labels read from `noninteractive`; bold/strong text
/// (`RichText::strong()`) reads from `widgets.active.text_color()`,
/// not `override_text_color`. Setting all five widget states (open
/// included for `ComboBox`-style widgets if any get added later)
/// guarantees every rendering path hits the same single white.
pub fn apply_inkan_dark_chrome(ctx: &egui::Context, ui: &mut egui::Ui) -> egui::Rect {
    let screen = ctx.screen_rect();
    ctx.layer_painter(egui::LayerId::background())
        .rect_filled(screen, egui::Rounding::ZERO, DARK_BG);
    paint_inkan_logo_top_left(ctx, 36.0);

    let v = ui.visuals_mut();
    v.panel_fill = DARK_BG;
    v.window_fill = DARK_BG;
    v.override_text_color = Some(DARK_FG);
    v.widgets.noninteractive.fg_stroke.color = DARK_FG;
    v.widgets.inactive.fg_stroke.color = DARK_FG;
    v.widgets.hovered.fg_stroke.color = DARK_FG;
    v.widgets.active.fg_stroke.color = DARK_FG;
    v.widgets.open.fg_stroke.color = DARK_FG;
    // Checkbox visuals — outline-only by default so an unchecked
    // box doesn't look already-selected. Hover / keyboard-focus
    // (which routes to the active visuals in egui 0.29) get a
    // subtle dark fill + thicker stroke so the user can see where
    // the mouse / Tab cursor is. The white checkmark itself is
    // drawn using fg_stroke (already pinned to DARK_FG).
    v.widgets.inactive.bg_fill = egui::Color32::TRANSPARENT;
    v.widgets.inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, DARK_FG);
    v.widgets.hovered.bg_fill = CHECKBOX_BG_HOVER;
    v.widgets.hovered.weak_bg_fill = CHECKBOX_BG_HOVER;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, DARK_FG);
    v.widgets.active.bg_fill = CHECKBOX_BG_HOVER;
    v.widgets.active.weak_bg_fill = CHECKBOX_BG_HOVER;
    v.widgets.active.bg_stroke = egui::Stroke::new(2.0, DARK_FG);
    // Hyperlink color (matches jumble's delegation tables).
    v.hyperlink_color = LINK_BLUE;
    v.selection.bg_fill = SELECTION_BG_BLUE;
    v.selection.stroke.color = DARK_TEXT_ON_LIGHT;
    // TextEdit interior stays white so typed text reads with high
    // contrast against the dark form chrome.
    v.extreme_bg_color = egui::Color32::WHITE;

    let logo_left = 24.0;
    let logo_height = 36.0;
    let logo_width = logo_height * 2872.0 / 745.33;
    let gutter = 12.0; // half the left page margin
    let form_left = logo_left + logo_width + gutter;
    let form_top = 80.0;
    let right_margin = 8.0;
    // Form rect spans all the way to the right edge of the window
    // (minus a small margin) so that when we put a ScrollArea inside
    // it, the scrollbar lands at the screen's right edge instead of
    // somewhere in the middle of the page. The actual content is
    // constrained to 720 px wide inside `dark_form_scroll`.
    let form_w = (screen.width() - form_left - right_margin).max(720.0);
    egui::Rect::from_min_size(
        egui::pos2(form_left, form_top),
        egui::vec2(form_w, (screen.height() - form_top - 24.0).max(200.0)),
    )
}

/// Maximum width of the form-content column. The form rect itself
/// is wider so that the scrollbar lives at the window's right edge,
/// but the content inside (header, paragraphs, form rows, buttons)
/// stays within this width.
pub const FORM_CONTENT_WIDTH: f32 = 720.0;

/// Construct a TextEdit that renders correctly inside the dark
/// theme: monospace 15 pt font, near-black typed text on the
/// (default-white) field interior. Caller can chain
/// `.desired_width(…)` and other TextEdit setters on top.
pub fn dark_text_input(text: &mut String) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(text)
        .font(egui::TextStyle::Monospace)
        .text_color(DARK_TEXT_ON_LIGHT)
}

/// Render a filename / path / hash as monospace text so it visually
/// reads as a "machine value" set off from the surrounding prose.
/// Used on result screens where the file we just wrote is called
/// out by name.
pub fn filename_label(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(egui::RichText::new(text.into()).monospace());
}

/// A small square "QR" affordance placed next to a [`filename_label`] on a
/// result screen. Returns `true` when clicked, at which point the caller opens
/// the shared QR transfer popup (`crate::ui::qr`) for that file. Kept compact
/// so it sits inline beside the filename without dominating the row.
pub fn qr_icon_button(ui: &mut egui::Ui) -> bool {
    ui.add(
        egui::Button::new(egui::RichText::new("QR").monospace().size(12.0))
            .min_size(egui::vec2(32.0, 22.0)),
    )
    .on_hover_text("Show as a QR code to transfer this file to another device")
    .clicked()
}

/// Returns `true` whenever the screen has just become visible — on
/// the very first frame the view is drawn, and on any later frame
/// where the previous frame drew a different view (i.e. the user
/// navigated away and back). Use this for setting initial keyboard
/// focus on the screen's "primary" widget so the focus contract
/// stays the same regardless of how the user reached the screen.
///
/// Pattern: every view's State carries
/// `pub last_drawn_frame: Option<u64>`, defaulting to `None`. At
/// the top of `draw`, call:
///
/// ```ignore
/// let request_focus =
///     components::should_request_initial_focus(&mut state.last_drawn_frame, ctx);
/// ```
///
/// then pass `request_focus` to whatever widget owns initial focus
/// on this screen (a `monospace_button_focus`, a `link_button`, or
/// a TextEdit + manual `request_focus()` call).
pub fn should_request_initial_focus(
    last_drawn: &mut Option<u64>,
    ctx: &egui::Context,
) -> bool {
    // egui 0.29: `cumulative_pass_nr` increments once per repaint
    // pass; if the previous pass drew this view, the value will be
    // exactly one less than the current pass.
    let now = ctx.cumulative_pass_nr();
    let was_visible_last_frame = last_drawn.map(|f| f + 1 == now).unwrap_or(false);
    *last_drawn = Some(now);
    !was_visible_last_frame
}

/// Hyperlink-style clickable label — always blue, always underlined,
/// keyboard-focusable. The text color is forced to `LINK_BLUE` (the
/// dark-page link blue from inkan-jumble's delegation tables) so it
/// reads as a link at a glance even before the user hovers.
///
/// Pass `request_focus = true` on the first frame to make this the
/// default-focused widget on the screen (e.g. the disclaimer's
/// "Read the full disclaimer" link).
///
/// Returns `true` on click or Enter / Space when focused.
pub fn link_button(
    ui: &mut egui::Ui,
    label: &str,
    request_focus: bool,
) -> bool {
    // Custom paint instead of `egui::Label` because Label automatically
    // adds an underline whenever the widget has focus (and uses the
    // active widget's text color, which is white in the dark theme —
    // a strong visual that overpowers our subtle outline-only focus
    // indicator). Painting the text ourselves lets us keep the
    // focused-link affordance limited to a 1 px outline.
    let body_size = ui
        .style()
        .text_styles
        .get(&egui::TextStyle::Body)
        .map(|f| f.size)
        .unwrap_or(14.0);
    let font_id = egui::FontId::proportional(body_size);
    let galley = ui.fonts(|f| {
        f.layout_no_wrap(label.to_string(), font_id.clone(), LINK_BLUE)
    });
    let size = galley.size();
    let resp = ui.allocate_response(size, egui::Sense::click());
    if request_focus {
        resp.request_focus();
    }
    if resp.gained_focus() {
        resp.scroll_to_me(Some(egui::Align::Center));
    }
    ui.painter().galley(resp.rect.left_top(), galley, LINK_BLUE);
    if resp.has_focus() {
        ui.painter().rect_stroke(
            resp.rect.expand(2.0),
            egui::Rounding::same(2.0),
            egui::Stroke::new(1.0, LINK_BLUE_HOVER),
        );
    }
    let key_activated = resp.has_focus()
        && ui.input(|i| {
            i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space)
        });
    resp.clicked() || key_activated
}

/// Run the form body inside the inkan dark chrome **and** a
/// ScrollArea that fills the form rect. The header, paragraphs,
/// form rows, and buttons all live inside the same vertical
/// scrolling region — the inkan logo (painted by
/// `apply_inkan_dark_chrome`) stays pinned in the upper-left.
///
/// Use this in place of the older
/// `apply_inkan_dark_chrome` + `allocate_ui_at_rect` pair when the
/// view should scroll as one block.
pub fn dark_form_scroll<R>(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    content: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let form_rect = apply_inkan_dark_chrome(ctx, ui);
    let mut result: Option<R> = None;
    // PgUp / PgDown: scroll the form column by ~85 % of the visible
    // height (matches the convention in most browsers and editors,
    // leaves a sliver of the previous viewport visible for context).
    // We pre-set `vertical_scroll_offset` for the next frame's
    // ScrollArea based on the saved offset + the requested delta.
    let viewport_h = (form_rect.height() - 24.0).max(100.0);
    let page_delta = viewport_h * 0.85;
    let pg_up = ctx.input(|i| i.key_pressed(egui::Key::PageUp));
    let pg_dn = ctx.input(|i| i.key_pressed(egui::Key::PageDown));
    let scroll_id = egui::Id::new("dark_form_scroll");
    #[allow(deprecated)]
    ui.allocate_ui_at_rect(form_rect, |ui| {
        let mut sa = egui::ScrollArea::vertical()
            .id_source(scroll_id)
            .auto_shrink([false, false]);
        if pg_up || pg_dn {
            // Read the previous frame's offset out of egui's memory,
            // adjust it, and pass the new offset to the ScrollArea
            // so it scrolls this frame.
            let prev_offset = ctx
                .memory(|m| {
                    m.data
                        .get_temp::<egui::scroll_area::State>(scroll_id)
                        .map(|s| s.offset.y)
                })
                .unwrap_or(0.0);
            let delta = if pg_dn { page_delta } else { -page_delta };
            let next_offset = (prev_offset + delta).max(0.0);
            sa = sa.vertical_scroll_offset(next_offset);
        }
        sa.show(ui, |ui| {
            // Constrain the content to FORM_CONTENT_WIDTH so the
            // form column stays narrow even though the outer
            // ScrollArea spans to the window's right edge (which
            // is what makes the scrollbar land at the right edge
            // of the window rather than somewhere in the middle).
            ui.set_max_width(FORM_CONTENT_WIDTH);
            ui.set_min_width(FORM_CONTENT_WIDTH);
            result = Some(content(ui));
        });
    });
    result.expect("ScrollArea content always runs")
}

/// Show a dark-themed modal window (no title bar, fixed center
/// anchor, dark fill, white border). Inside the closure the ui
/// has the dark visuals applied so plain `ui.label`,
/// `dark_text_input`, `monospace_button`, etc. all render correctly.
///
/// `egui::Window` opens at `ctx` level and does not inherit visuals
/// from the parent ui — this helper handles the override so call
/// sites stay simple. Returns whatever the closure returned, or
/// `None` if the window didn't render this frame (e.g. closed).
pub fn dark_modal<R>(
    ctx: &egui::Context,
    id: &str,
    content: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<R> {
    dark_modal_impl(ctx, id, false, content)
}

/// Like [`dark_modal`], but if the modal would be taller than the viewport it
/// switches to a fixed-height, vertically-scrolling window so every control
/// stays reachable on small screens. When the content fits it is
/// **indistinguishable** from a plain modal — same auto-sized width, same
/// layout, no scrollbar. Used by the QR popups, whose content (QR image +
/// captions + controls) can be tall.
///
/// egui windows are auto-sized XOR scrollable (a scrollable window falls back
/// to its `[340, 420]` default size — the "small square"), so we can't get both
/// from the builder. Instead we measure the modal's natural size on the frames
/// it fits and only flip to the fixed scrolling window once it overflows; the
/// check uses the *current* viewport each frame, so it self-corrects when the
/// app window is resized.
pub fn dark_modal_scroll<R>(
    ctx: &egui::Context,
    id: &str,
    content: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<R> {
    dark_modal_impl(ctx, id, true, content)
}

/// Shared body for [`dark_modal`] / [`dark_modal_scroll`]. `scrollable` enables
/// the measure-then-scroll behaviour documented on [`dark_modal_scroll`].
fn dark_modal_impl<R>(
    ctx: &egui::Context,
    id: &str,
    scrollable: bool,
    content: impl FnOnce(&mut egui::Ui) -> R,
) -> Option<R> {
    // `inner_margin: same(16)` contributes 32 px per axis between the window's
    // outer rect (what we measure) and its inner content area (what
    // `default_size` sets).
    const FRAME_PAD: f32 = 32.0;
    // Largest outer window height we allow before scrolling, leaving a margin
    // so the centred window never runs off the screen edges.
    let cap_outer = (ctx.screen_rect().height() - 48.0).max(160.0);

    // Natural (auto-sized) outer size measured on the last frame the modal fit.
    let size_id = egui::Id::new(("dark_modal_natural_size", id));
    let natural = if scrollable {
        ctx.memory(|m| m.data.get_temp::<egui::Vec2>(size_id))
    } else {
        None
    };
    let overflowing = natural.is_some_and(|s| s.y > cap_outer);

    let mut result: Option<R> = None;
    let mut window = egui::Window::new(id)
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        // `interactable(false)` drops the phantom click-to-front
        // widget egui adds over an anchored Window. Without this,
        // tabbing past the modal's last button (Cancel) lands on
        // that invisible widget instead of wrapping back to the
        // password field — the user has to press Tab twice.
        .interactable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .frame(egui::Frame {
            inner_margin: egui::Margin::same(16.0),
            fill: DARK_BG,
            stroke: egui::Stroke::new(1.0, DARK_FG),
            ..Default::default()
        });
    if overflowing {
        // Fix the window to the natural width and the capped height, and let it
        // scroll vertically. Sizes are inner (content-area) sizes.
        let inner_w = (natural.map_or(0.0, |s| s.x) - FRAME_PAD).max(120.0);
        let inner_h = (cap_outer - FRAME_PAD).max(120.0);
        window = window.vscroll(true).default_size(egui::vec2(inner_w, inner_h));
    }
    let response = window.show(ctx, |ui| {
        let v = ui.visuals_mut();
        v.panel_fill = DARK_BG;
        v.window_fill = DARK_BG;
        v.override_text_color = Some(DARK_FG);
        v.widgets.noninteractive.fg_stroke.color = DARK_FG;
        v.widgets.inactive.fg_stroke.color = DARK_FG;
        v.widgets.hovered.fg_stroke.color = DARK_FG;
        v.widgets.active.fg_stroke.color = DARK_FG;
        v.widgets.open.fg_stroke.color = DARK_FG;
        v.widgets.inactive.bg_fill = egui::Color32::TRANSPARENT;
        v.widgets.inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
        v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, DARK_FG);
        v.widgets.hovered.bg_fill = CHECKBOX_BG_HOVER;
        v.widgets.hovered.weak_bg_fill = CHECKBOX_BG_HOVER;
        v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, DARK_FG);
        v.widgets.active.bg_fill = CHECKBOX_BG_HOVER;
        v.widgets.active.weak_bg_fill = CHECKBOX_BG_HOVER;
        v.widgets.active.bg_stroke = egui::Stroke::new(2.0, DARK_FG);
        v.hyperlink_color = LINK_BLUE;
        v.selection.bg_fill = SELECTION_BG_BLUE;
        v.selection.stroke.color = DARK_TEXT_ON_LIGHT;
        v.extreme_bg_color = egui::Color32::WHITE;
        result = Some(content(ui));
    });

    // While auto-sized (the modal fits), record its natural outer size so the
    // next frame can decide whether to switch to the fixed scrolling window.
    // In the scrolling state the window no longer reflects the natural size, so
    // we keep the last good measurement (and the `overflowing` test still uses
    // it against the live viewport, so growing the window flips us back).
    if scrollable && !overflowing {
        if let Some(ir) = &response {
            ctx.memory_mut(|m| m.data.insert_temp(size_id, ir.response.rect.size()));
        }
    }
    result
}

/// Top-of-view title.
pub fn header(ui: &mut egui::Ui, text: &str) {
    ui.heading(text);
    ui.add_space(theme::PARAGRAPH_SPACING);
}

/// One paragraph of explanatory body text. Wraps to the column width.
pub fn paragraph(ui: &mut egui::Ui, text: &str) {
    ui.label(text);
    ui.add_space(theme::PARAGRAPH_SPACING);
}

/// One paragraph of explanatory body text, no trailing spacer (so a
/// caller can decide spacing).
pub fn paragraph_inline(ui: &mut egui::Ui, text: &str) {
    ui.label(text);
}

/// A red error message line.
pub fn error_banner(ui: &mut egui::Ui, text: &str) {
    ui.colored_label(theme::ERROR_COLOR, text);
    ui.add_space(theme::PARAGRAPH_SPACING);
}

/// A labelled form row: bold label on its own line, the editor below.
/// `add_editor` is the closure that draws the actual TextEdit (or a
/// password TextEdit, or a checkbox, etc.). Returns whatever the
/// closure returned.
pub fn form_row<R>(
    ui: &mut egui::Ui,
    label: &str,
    add_editor: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    ui.label(egui::RichText::new(label).strong());
    let r = add_editor(ui);
    ui.add_space(theme::ITEM_SPACING);
    r
}

/// A primary action button (the form's main "Submit"-shaped action).
pub fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(egui::Button::new(egui::RichText::new(label).strong()))
}

/// A secondary button (Cancel, Back, etc.).
pub fn secondary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(egui::Button::new(label))
}

/// Decode the embedded Inkan logo PNG (lightning circle + "inkan"
/// wordmark, white on transparent) into an `egui::ColorImage` for
/// the caller to upload as a texture. The PNG was rasterized at
/// build-author time from `src/assets/inkan_logo_white.svg`
/// (extracted from `inkan-jumble/src/assets/Logo.tsx`) at 480 px
/// wide; both files are committed so reproducibility doesn't
/// depend on Inkscape being available at build time.
///
/// Errors out only if the embedded bytes don't decode — which would
/// be a build-author bug, not a runtime condition. Callers may
/// safely `unwrap()`.
pub fn decode_inkan_logo() -> Result<egui::ColorImage, String> {
    const LOGO_BYTES: &[u8] = include_bytes!("../assets/inkan_logo_white.png");
    let decoder = png::Decoder::new(LOGO_BYTES);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("inkan logo: read png info: {e}"))?;
    let info = reader.info().clone();
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let frame = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("inkan logo: decode frame: {e}"))?;
    let bytes = &buf[..frame.buffer_size()];

    // Convert whatever color type the PNG has into RGBA8.
    let rgba: Vec<u8> = match (info.color_type, info.bit_depth) {
        (png::ColorType::Rgba, png::BitDepth::Eight) => bytes.to_vec(),
        (png::ColorType::Rgb, png::BitDepth::Eight) => bytes
            .chunks_exact(3)
            .flat_map(|c| [c[0], c[1], c[2], 255])
            .collect(),
        (png::ColorType::GrayscaleAlpha, png::BitDepth::Eight) => bytes
            .chunks_exact(2)
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        (png::ColorType::Grayscale, png::BitDepth::Eight) => {
            bytes.iter().flat_map(|&g| [g, g, g, 255]).collect()
        }
        (ct, bd) => {
            return Err(format!(
                "inkan logo: unsupported PNG color type {ct:?} / bit depth {bd:?}"
            ))
        }
    };

    Ok(egui::ColorImage::from_rgba_unmultiplied(
        [info.width as usize, info.height as usize],
        &rgba,
    ))
}

/// Lazy-load the Inkan logo as a texture and return its handle.
/// The texture is cached on the egui Context with the name
/// `"inkan_logo"` so repeated calls reuse the same upload.
pub fn inkan_logo_texture(ctx: &egui::Context) -> egui::TextureHandle {
    ctx.load_texture(
        "inkan_logo",
        decode_inkan_logo().expect("logo PNG must decode"),
        egui::TextureOptions::LINEAR,
    )
}

/// Paint the Inkan logo at the screen's upper-left, on the
/// background layer (so it sits above the page background fill but
/// below all interactive widgets). `target_height` is the pixel
/// height of the rendered logo; the width follows from the logo's
/// 2872 × 745.33 aspect ratio.
///
/// The 24 px margin from the top and left edges matches the rest
/// of the app's outer padding (`theme::VIEW_PADDING`).
pub fn paint_inkan_logo_top_left(ctx: &egui::Context, target_height: f32) {
    let texture = inkan_logo_texture(ctx);
    let aspect = 2872.0 / 745.33;
    let width = target_height * aspect;
    let margin = 24.0;
    let rect = egui::Rect::from_min_size(
        egui::pos2(margin, margin),
        egui::vec2(width, target_height),
    );
    ctx.layer_painter(egui::LayerId::background()).image(
        texture.id(),
        rect,
        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        egui::Color32::WHITE,
    );
}

/// Picker-style action button. Square corners, 1 px stroke in the
/// current text color (so it stays visible on both light and dark
/// backgrounds), monospace 14 pt label centered horizontally and
/// vertically. Hover paints a slightly tinted-toward-fg fill,
/// press paints a stronger tinted fill — the same direction-of-
/// difference works on either theme: light bg → button fills
/// toward dark on hover; dark bg → button fills toward light.
///
/// Returns `true` exactly when the button was clicked this frame.
/// Auto-sizes to its label with a 16 px horizontal pad and an 80 px
/// minimum width so short labels (Open, Save, OK) sit balanced
/// next to longer ones (Cancel) on the same row.
///
/// Originally introduced for the in-app file picker; promoted to
/// `components` so screens that want to adopt the picker's visual
/// register can reuse the helper.
pub fn monospace_button(ui: &mut egui::Ui, label: &str) -> bool {
    let stroke_color = ui.visuals().text_color();
    let panel = ui.visuals().panel_fill;
    let is_dark = (panel.r() as u32 + panel.g() as u32 + panel.b() as u32) < 128 * 3;

    // Dark theme: panel near-black, fg light → fill toward fg (white tint).
    // Light theme: panel light, fg near-black → fill toward fg (gray tint).
    // Both produce the same visual idea (button gets denser on hover/press),
    // just from opposite sides of the brightness axis.
    let (hover_bg, press_bg) = if is_dark {
        (egui::Color32::from_gray(40), egui::Color32::from_gray(60))
    } else {
        (egui::Color32::from_gray(238), egui::Color32::from_gray(220))
    };

    let font_id = egui::FontId::monospace(14.0);
    let text_w = ui.fonts(|f| {
        f.layout_no_wrap(label.to_string(), font_id.clone(), stroke_color)
            .size()
            .x
    });

    let pad_x = 16.0;
    let height = 30.0;
    let width = (text_w + pad_x * 2.0).max(80.0);

    let resp = ui.allocate_response(egui::vec2(width, height), egui::Sense::click());
    // When the button is newly focused via Tab, scroll it into view
    // so a keyboard-only user always sees what's selected.
    if resp.gained_focus() {
        resp.scroll_to_me(Some(egui::Align::Center));
    }
    // Use the unclipped `ui.painter()` so the 1 px stroke draws fully on
    // all four sides — a clipped painter cuts off the outer half of an
    // edge-centered stroke.
    let painter = ui.painter();

    let has_focus = resp.has_focus();
    let bg = if resp.is_pointer_button_down_on() {
        press_bg
    } else if resp.hovered() || has_focus {
        hover_bg
    } else {
        egui::Color32::TRANSPARENT
    };
    painter.rect_filled(resp.rect, egui::Rounding::ZERO, bg);
    // Focus draws a thicker stroke so a keyboard-only user can see
    // which button is currently selected.
    let stroke_w = if has_focus { 2.0 } else { 1.0 };
    painter.rect_stroke(
        resp.rect,
        egui::Rounding::ZERO,
        egui::Stroke::new(stroke_w, stroke_color),
    );
    painter.text(
        resp.rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font_id,
        stroke_color,
    );

    // Activate on Space or Enter when focused (in addition to a
    // mouse click). egui's `Response::clicked()` already covers the
    // mouse path; the keyboard path is added explicitly here.
    let key_activated = has_focus
        && ui.input(|i| {
            i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space)
        });
    resp.clicked() || key_activated
}

/// `monospace_button` plus an explicit "request focus on this
/// button" flag. Use this for the one widget on a screen that should
/// own keyboard focus when the screen first opens — pass
/// `request_focus = !state.focus_set` and flip `focus_set = true`
/// after the call. Returns `true` on click or Enter / Space when
/// focused, same as the plain `monospace_button`.
pub fn monospace_button_focus(
    ui: &mut egui::Ui,
    label: &str,
    request_focus: bool,
) -> bool {
    let stroke_color = ui.visuals().text_color();
    let panel = ui.visuals().panel_fill;
    let is_dark = (panel.r() as u32 + panel.g() as u32 + panel.b() as u32) < 128 * 3;
    let (hover_bg, press_bg) = if is_dark {
        (egui::Color32::from_gray(40), egui::Color32::from_gray(60))
    } else {
        (egui::Color32::from_gray(238), egui::Color32::from_gray(220))
    };
    let font_id = egui::FontId::monospace(14.0);
    let text_w = ui.fonts(|f| {
        f.layout_no_wrap(label.to_string(), font_id.clone(), stroke_color)
            .size()
            .x
    });
    let pad_x = 16.0;
    let height = 30.0;
    let width = (text_w + pad_x * 2.0).max(80.0);

    let resp = ui.allocate_response(egui::vec2(width, height), egui::Sense::click());
    if request_focus {
        resp.request_focus();
    }
    if resp.gained_focus() {
        resp.scroll_to_me(Some(egui::Align::Center));
    }
    let painter = ui.painter();
    let has_focus = resp.has_focus();
    let bg = if resp.is_pointer_button_down_on() {
        press_bg
    } else if resp.hovered() || has_focus {
        hover_bg
    } else {
        egui::Color32::TRANSPARENT
    };
    painter.rect_filled(resp.rect, egui::Rounding::ZERO, bg);
    let stroke_w = if has_focus { 2.0 } else { 1.0 };
    painter.rect_stroke(
        resp.rect,
        egui::Rounding::ZERO,
        egui::Stroke::new(stroke_w, stroke_color),
    );
    painter.text(
        resp.rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font_id,
        stroke_color,
    );
    let key_activated = has_focus
        && ui.input(|i| {
            i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space)
        });
    resp.clicked() || key_activated
}

/// Variant of `monospace_button` for callers that drive focus with
/// their own state model (the in-app file picker does this — Tab
/// there walks Path → Sidebar → File List → primary → cancel and
/// the picker tracks focus in its `FocusedColumn` enum, not via
/// egui's tab chain).
///
///   - Allocates the response with `focusable: false` so egui's tab
///     chain ignores the button — the caller's Tab handler is the
///     only thing that can move focus to it.
///   - Paints the focus highlight (thicker stroke + hover-fill)
///     when `focused` is true, irrespective of `Response::has_focus`.
///   - Returns true on a mouse click only — the caller checks for
///     keyboard activation (Enter / Space) themselves, since they
///     own the focus model.
pub fn monospace_button_managed(ui: &mut egui::Ui, label: &str, focused: bool) -> bool {
    let stroke_color = ui.visuals().text_color();
    let panel = ui.visuals().panel_fill;
    let is_dark = (panel.r() as u32 + panel.g() as u32 + panel.b() as u32) < 128 * 3;
    let (hover_bg, press_bg) = if is_dark {
        (egui::Color32::from_gray(40), egui::Color32::from_gray(60))
    } else {
        (egui::Color32::from_gray(238), egui::Color32::from_gray(220))
    };

    let font_id = egui::FontId::monospace(14.0);
    let text_w = ui.fonts(|f| {
        f.layout_no_wrap(label.to_string(), font_id.clone(), stroke_color)
            .size()
            .x
    });

    let pad_x = 16.0;
    let height = 30.0;
    let width = (text_w + pad_x * 2.0).max(80.0);

    let sense = egui::Sense {
        click: true,
        drag: false,
        focusable: false,
    };
    let resp = ui.allocate_response(egui::vec2(width, height), sense);
    // The picker drives focus via its own enum, so `gained_focus`
    // never fires on this response — scroll to the button whenever
    // the picker's focus state says it's selected. Keeps Tab to the
    // primary / cancel button at the bottom of the picker visible
    // even when the file list pushes it below the viewport.
    if focused {
        resp.scroll_to_me(Some(egui::Align::Center));
    }
    let painter = ui.painter();

    let bg = if resp.is_pointer_button_down_on() {
        press_bg
    } else if resp.hovered() || focused {
        hover_bg
    } else {
        egui::Color32::TRANSPARENT
    };
    painter.rect_filled(resp.rect, egui::Rounding::ZERO, bg);
    let stroke_w = if focused { 2.0 } else { 1.0 };
    painter.rect_stroke(
        resp.rect,
        egui::Rounding::ZERO,
        egui::Stroke::new(stroke_w, stroke_color),
    );
    painter.text(
        resp.rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font_id,
        stroke_color,
    );
    resp.clicked()
}

/// Password TextEdit with an inline eye-icon visibility toggle.
/// `visible` is the per-field state; the caller persists it.
///
/// `desired_width` is the width of the TextEdit itself; the toggle
/// button sits to its right with no frame so it reads as an icon
/// glued to the field rather than a separate button.
pub fn password_field(
    ui: &mut egui::Ui,
    text: &mut String,
    visible: &mut bool,
    desired_width: f32,
) {
    let _ = password_field_with_focus(ui, text, visible, desired_width, false);
}

/// Variant of `password_field` that requests keyboard focus on the
/// TextEdit when `request_focus` is true. Returns `true` if the
/// user pressed Enter while the password input was focused (so the
/// caller can treat it as "OK" / submit). Use the `focus_set`
/// pattern (call once with `true` on the first frame, then flip the
/// flag) so the cursor lands in the password field as soon as the
/// modal opens — the user can start typing immediately without
/// reaching for the mouse.
#[must_use]
pub fn password_field_with_focus(
    ui: &mut egui::Ui,
    text: &mut String,
    visible: &mut bool,
    desired_width: f32,
    request_focus: bool,
) -> bool {
    let mut submit_requested = false;
    ui.horizontal(|ui| {
        let text_resp = ui.add(
            egui::TextEdit::singleline(text)
                .password(!*visible)
                .desired_width(desired_width)
                .font(egui::TextStyle::Monospace)
                // Render typed characters / mask dots in near-black so
                // they're legible on the white field interior whether
                // we're in the inkan dark theme (where the default text
                // color is white) or in the legacy light theme.
                .text_color(DARK_TEXT_ON_LIGHT),
        );
        if request_focus {
            text_resp.request_focus();
        }
        // egui's TextEdit feeds the UNMASKED text into an undo stack
        // stored in `ctx.memory`, where it would outlive the modal and
        // the app-side `Zeroizing` wipe (it never touches disk — eframe
        // is built without persistence — but it would sit in RAM until
        // process exit). Clear it every frame: undo on a masked field
        // is useless, and this keeps typed passwords out of long-lived
        // widget state.
        if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), text_resp.id) {
            state.clear_undoer();
            state.store(ui.ctx(), text_resp.id);
        }
        // Enter while the password input is focused means "submit".
        // Caller (a modal's draw) treats this the same as a click on
        // the OK button.
        if text_resp.has_focus()
            && ui.input(|i| i.key_pressed(egui::Key::Enter))
        {
            submit_requested = true;
        }
        let icon = if *visible { "🙈" } else { "👁" };
        let eye_resp = ui
            .add(egui::Button::new(icon).frame(false))
            .on_hover_text(if *visible {
                "Hide password"
            } else {
                "Show password"
            });
        // Subtle focus indicator: 1 px outline a couple of pixels out
        // from the icon when the eye button has keyboard focus. Tab
        // takes the cursor here after the TextEdit, and without this
        // the user has no visual cue that they're still in the form.
        if eye_resp.has_focus() {
            ui.painter().rect_stroke(
                eye_resp.rect.expand(2.0),
                egui::Rounding::same(2.0),
                egui::Stroke::new(1.0, DARK_FG),
            );
        }
        if eye_resp.gained_focus() {
            eye_resp.scroll_to_me(Some(egui::Align::Center));
        }
        // Enter / Space when focused acts like a click, in addition to
        // egui's native click handling on the Button.
        let activated_via_kbd = eye_resp.has_focus()
            && ui.input(|i| {
                i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space)
            });
        if eye_resp.clicked() || activated_via_kbd {
            *visible = !*visible;
        }
    });
    submit_requested
}
