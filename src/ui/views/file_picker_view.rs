//! In-app file picker — experimental alternative to the rfd / GTK
//! native dialog used elsewhere in the app. Currently exercised only
//! by Quick KPR's two key-file slots; the rest of the app continues
//! to call `crate::ui::file_picker::pick_with_zip_descent` for now.
//!
//! Visual register (matches the rest of the GUI):
//!   - Same panel / button styling as every other screen.
//!   - 17 pt body, monospace path, gray-228 panel background.
//!   - Geometric Unicode icons in the list (`▸` folder, `·` file,
//!     `▤` zip, `↑` parent) — chosen to read as "elegant + staid"
//!     rather than the colorful native-emoji / native-dialog look.
//!
//! Result delivery: when the user clicks Open, the picker stashes a
//! [`PickedResult`] in a process-global slot and returns
//! `Transition::Pop`. The caller (e.g. `quick_kpr_form::draw`) calls
//! [`take_pending_pick`] at the top of its draw to consume the result.
//! Single-active-picker is enforced by the view-stack model — there
//! can only be one file picker on the stack at a time, so contention
//! on the slot isn't a concern.
//!
//! Zip-descent: when the user opens a `.zip` entry, we extract it to
//! a temp dir rooted in the app's CWD (consistent with the rfd path's
//! convention), push the [`TempDir`] onto `state.temp_dirs`, and
//! navigate the picker into the extracted dir. If the user picks a
//! file from inside that extraction, the relevant `TempDir` is moved
//! into the [`PickedResult`] so the caller can keep it alive while
//! the file is consumed downstream.

use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use tempfile::TempDir;

use crate::core::read_key_file::{read_key_from_file, read_key_pair_from_file, KeyKind};
use crate::core::zip_util::extract_zip_to;
use crate::ui::components;
use crate::ui::theme;
use crate::ui::views::Transition;

/// Tag identifying which slot in the calling form the picked result
/// is destined for. The picker doesn't act on the value — it just
/// rides along with the result so the caller can dispatch correctly.
///
/// The Kpr* purposes also opt the picker into inline password
/// validation (so the picker won't pop until the user has supplied
/// a password that actually decrypts the file). Every other purpose
/// skips that — the calling form has its own password-prompt modal
/// and handles the load on its side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickPurpose {
    // Quick KPR — picker validates password inline.
    KprRevoker,
    KprRevokee,

    // Encrypt File flow.
    EncryptFileInput,
    EncryptFileOutDir,

    // Decrypt File flow.
    DecryptFileInput,
    DecryptFileOutDir,

    // Pay-for-On-Chain-Deployment.
    PayInstruction,
    PayPayerKey,
    PayBatchOutDir,

    // Build Permanent Invalidation.
    BuildPiKey,

    // Build Delegation.
    BuildDelegationDelegator,
    BuildDelegationDelegatee,

    // Build Revocation.
    BuildRevocationRevoker,
    BuildRevocationRevokee,

    // Build Re-delegation.
    BuildRedelegationRevoker,
    BuildRedelegationRevokee,
    BuildRedelegationNewDelegatee,

    // Build sponsor flow — output dir for the unpaid instruction file.
    BuildSponsorOutDir,

    // Build Inkan Identity self-pay.
    BuildIdentitySelfPayPayerKey,

    // Build Inkan Identity — parent dir for the new bundle.
    BuildIdentityUnpaidParent,
    BuildIdentitySelfPayParent,

    // Toolbox > Create Key Pair output directory.
    CreateKeyPairOutDir,
}

/// What the picker is asking the user to select.
///
/// `OpenFile` — pick an existing file. Folders + zips are
/// enterable; files single-click select, double-click open;
/// encrypted files trigger the password modal.
///
/// `ChooseFolder` — pick a directory to write into. Folders
/// enterable; files + zips are visible (so the user can see what's
/// in the target dir) but non-interactive; the Save button uses
/// `current_dir` as the chosen path. No password modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickMode {
    OpenFile,
    ChooseFolder,
}

/// What the caller receives when the user clicks Open.
pub struct PickedResult {
    pub purpose: PickPurpose,
    pub path: PathBuf,
    /// The password the picker validated against this file.
    /// Empty for plaintext files. For encrypted files, the picker
    /// pops a password modal over itself, retries until success or
    /// cancel, and only then delivers the result — so by the time
    /// the caller sees this, the password is guaranteed to decrypt
    /// the file.
    pub password: zeroize::Zeroizing<String>,
    /// When the picked file was inside a zip the user descended into,
    /// the relevant `TempDir` is moved here so the caller can hold
    /// it alive until the file is consumed.
    pub temp_dir: Option<TempDir>,
    /// When the picked file was inside a zip extraction, this is the
    /// parent dir of the original `.zip` the user picked at the
    /// outermost level (i.e. before descending). Forms that keep a
    /// `save_default` for downstream folder pickers use this so the
    /// "where do you want to save?" prompt opens next to the user's
    /// data rather than in /tmp.
    pub original_save_dir: Option<PathBuf>,
}

static PENDING_PICK: Mutex<Option<PickedResult>> = Mutex::new(None);

/// Caller pulls this at the top of its draw to consume any pending
/// pick. Returns `None` if the picker hasn't placed anything (yet, or
/// since last consumed).
pub fn take_pending_pick() -> Option<PickedResult> {
    PENDING_PICK.lock().ok().and_then(|mut g| g.take())
}

fn store_pending_pick(r: PickedResult) {
    if let Ok(mut g) = PENDING_PICK.lock() {
        *g = Some(r);
    }
}

/// Hard cap on entries listed for any one directory. Prevents a
/// hostile or careless filesystem layout (a directory with 100k+
/// entries) from making the picker unresponsive — egui's ScrollArea
/// re-materializes every UI row each frame, so even visiting such a
/// directory once is enough to lock up the GUI. Beyond this cap the
/// loop bails out and a non-interactive informational row is added
/// at the bottom of the file list. The user can navigate with the
/// Path field at the top of the picker.
const MAX_LISTED_ENTRIES: usize = 5000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Parent,
    Folder,
    Zip,
    File,
}

pub struct DirEntry {
    pub name: String,
    pub path: PathBuf,
    pub kind: EntryKind,
    pub size_bytes: Option<u64>,
    pub mtime: Option<SystemTime>,
    /// Index into `state.temp_dirs` if this entry is the root of a
    /// zip extraction we performed. Used so the picker can hand the
    /// `TempDir` back to the caller on Open without losing track of
    /// which extraction belongs to which subtree.
    pub owning_temp_idx: Option<usize>,
}

pub struct State {
    pub purpose: PickPurpose,
    pub mode: PickMode,
    pub title: String,
    pub current_dir: PathBuf,
    pub entries: Vec<DirEntry>,
    pub selected: Option<PathBuf>,
    pub error: Option<String>,
    /// Which column the keyboard arrow keys currently act on.
    /// Click sets it to the clicked column; Tab cycles between the
    /// three columns.
    pub focus: FocusedColumn,
    /// Position of the keyboard cursor inside the sidebar list.
    /// Only visualized when `focus == FocusedColumn::Sidebar`.
    pub sidebar_cursor: usize,
    /// Position of the keyboard cursor inside the path breadcrumb.
    /// Only visualized when `focus == FocusedColumn::Path`.
    pub path_cursor: usize,
    /// Set when the user clicked Open / double-clicked a file that
    /// turned out to be encrypted. The picker shows the password
    /// modal over itself and retries the load on each OK click; on
    /// success the picker pops with the validated password, on
    /// failure it stays open with an error message in the modal.
    pub load_attempt: Option<LoadAttempt>,
    /// Set to `true` when `refresh_entries` hit `MAX_LISTED_ENTRIES`
    /// and stopped reading the directory early. Triggers a non-
    /// interactive informational row at the bottom of the file list.
    /// Prevents a directory with 100k+ entries from making the picker
    /// unresponsive (egui's ScrollArea materializes every row each
    /// frame).
    pub listing_truncated: bool,
    /// Tempdirs from zip extractions. The picker keeps these alive
    /// while it's on the stack. When the user clicks Open on a file
    /// underneath one of these, the relevant entry's `owning_temp_idx`
    /// tells us which to move into the result.
    pub temp_dirs: Vec<TempDir>,
    /// Parallel array recording which path each `temp_dirs[i]`
    /// extraction lives at. Used so we can detect whether a picked
    /// file is inside a zip extraction tree.
    pub temp_dir_paths: Vec<PathBuf>,
    /// Parallel array recording the parent dir of the original `.zip`
    /// the user picked at descent time. When a file is picked from
    /// inside a zip extraction tree, this becomes the `original_save_dir`
    /// in the `PickedResult` so downstream "save where?" prompts open
    /// next to the user's data instead of `/tmp`.
    pub temp_dir_zip_parents: Vec<Option<PathBuf>>,
}

/// Per-attempt state for the picker's password modal. Lives only
/// while the modal is open; cleared on success or cancel.
pub struct LoadAttempt {
    pub path: PathBuf,
    pub password: zeroize::Zeroizing<String>,
    pub password_visible: bool,
    /// `Some(_)` after at least one OK with the wrong password —
    /// the modal stays open and shows this message until the user
    /// either succeeds or cancels.
    pub error: Option<String>,
    /// Set after the first frame the modal renders so the password
    /// field auto-focuses exactly once on open.
    pub focus_set: bool,
}

/// Which "section" of the picker the user's keyboard cursor is on.
/// Tab cycles through all of these in order; arrow keys move within
/// the three list sections (Path, Sidebar, FileList) and don't cross
/// section boundaries when on a button.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FocusedColumn {
    Path,
    Sidebar,
    FileList,
    PrimaryButton,
    CancelButton,
}

impl State {
    /// Construct a picker for "open one file." `title` is the screen
    /// header. Initial directory is the app's CWD.
    pub fn new_open_file(title: impl Into<String>, purpose: PickPurpose) -> Self {
        Self::new_with_mode(title, purpose, PickMode::OpenFile)
    }

    /// Construct a folder-pick picker. The user navigates to a
    /// directory and clicks Save; the chosen path is the dir they
    /// were *in* when they clicked. Files and zips are visible for
    /// orientation but non-interactive — no double-click-to-enter
    /// for zips, no select-as-target for files. No password modal.
    pub fn new_choose_folder(title: impl Into<String>, purpose: PickPurpose) -> Self {
        Self::new_with_mode(title, purpose, PickMode::ChooseFolder)
    }

    fn new_with_mode(
        title: impl Into<String>,
        purpose: PickPurpose,
        mode: PickMode,
    ) -> Self {
        let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let mut s = Self {
            purpose,
            mode,
            title: title.into(),
            current_dir,
            entries: Vec::new(),
            selected: None,
            error: None,
            focus: FocusedColumn::FileList,
            sidebar_cursor: 0,
            path_cursor: 0,
            load_attempt: None,
            listing_truncated: false,
            temp_dirs: Vec::new(),
            temp_dir_paths: Vec::new(),
            temp_dir_zip_parents: Vec::new(),
        };
        s.refresh_entries();
        s
    }

    fn refresh_entries(&mut self) {
        self.entries.clear();
        self.error = None;
        self.selected = None;
        self.listing_truncated = false;

        let parent = self.current_dir.parent().map(|p| p.to_path_buf());
        if let Some(p) = parent {
            self.entries.push(DirEntry {
                name: "..".to_string(),
                path: p,
                kind: EntryKind::Parent,
                size_bytes: None,
                mtime: None,
                owning_temp_idx: None,
            });
        }

        let owning_temp_idx_for = |path: &Path, temp_paths: &[PathBuf]| -> Option<usize> {
            for (i, tp) in temp_paths.iter().enumerate() {
                if path.starts_with(tp) {
                    return Some(i);
                }
            }
            None
        };

        let read = match fs::read_dir(&self.current_dir) {
            Ok(r) => r,
            Err(e) => {
                self.error = Some(format!(
                    "Cannot read {}: {}",
                    self.current_dir.display(),
                    e
                ));
                return;
            }
        };

        let mut listing: Vec<DirEntry> = Vec::new();
        for entry in read.flatten() {
            // Stop reading at the cap. Set the truncation flag so the
            // draw fn can show an informational row.
            if listing.len() >= MAX_LISTED_ENTRIES {
                self.listing_truncated = true;
                break;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let metadata: Metadata = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let (kind, size_bytes) = if metadata.is_dir() {
                (EntryKind::Folder, None)
            } else if path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.eq_ignore_ascii_case("zip"))
                .unwrap_or(false)
            {
                (EntryKind::Zip, Some(metadata.len()))
            } else if metadata.is_file() {
                (EntryKind::File, Some(metadata.len()))
            } else {
                continue;
            };
            let mtime = metadata.modified().ok();
            let owning_temp_idx = owning_temp_idx_for(&path, &self.temp_dir_paths);
            listing.push(DirEntry {
                name,
                path,
                kind,
                size_bytes,
                mtime,
                owning_temp_idx,
            });
        }

        listing.sort_by(|a, b| match (folder_rank(a.kind), folder_rank(b.kind)) {
            (ar, br) if ar != br => ar.cmp(&br),
            _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        });

        self.entries.extend(listing);
    }
}

fn folder_rank(kind: EntryKind) -> u8 {
    match kind {
        EntryKind::Parent => 0,
        EntryKind::Folder => 1,
        EntryKind::Zip => 2,
        EntryKind::File => 3,
    }
}

pub fn draw(state: &mut State, ctx: &egui::Context, ui: &mut egui::Ui) -> Transition {
    let mut transition = Transition::Stay;

    components::dark_form_scroll(ctx, ui, |ui| {
        draw_picker_body(state, ctx, ui, &mut transition);
    });

    transition
}

fn draw_picker_body(
    state: &mut State,
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    transition: &mut Transition,
) {
    components::header(ui, &state.title);

    if let Some(err) = &state.error {
        components::error_banner(ui, err);
    }

    let mut nav_to: Option<PathBuf> = None;
    let mut activate: Option<usize> = None;
    let mut scroll_to_selected = false;

    let row_h = 22.0;
    let sidebar_w = 130.0;
    let list_h = 320.0;
    let stroke_color = ui.visuals().text_color();
    let stroke = egui::Stroke::new(1.0, stroke_color);

    // Build path segments + sidebar entries upfront so keyboard
    // handling (which runs before draw) can clamp cursors against
    // their bounds.
    let segments = breadcrumb_segments(&state.current_dir);
    let sidebar_entries = build_sidebar_entries();

    // Clamp cursors in case entries shrank since last frame.
    if !segments.is_empty() {
        state.path_cursor = state.path_cursor.min(segments.len() - 1);
    }
    if !sidebar_entries.is_empty() {
        state.sidebar_cursor = state.sidebar_cursor.min(sidebar_entries.len() - 1);
    }

    // ── Keyboard navigation ─────────────────────────────────────
    // When the password modal is up we consume nothing here — egui's
    // own focus chain handles Tab inside the modal, and our custom
    // arrow / Tab handling in the picker stays inert until the modal
    // closes. Without this guard, Tab pressed inside the modal would
    // also re-cycle our picker focus, which is confusing.
    let modal_open = state.load_attempt.is_some();
    let key_up = !modal_open && ctx.input(|i| i.key_pressed(egui::Key::ArrowUp));
    let key_down = !modal_open && ctx.input(|i| i.key_pressed(egui::Key::ArrowDown));
    let key_left = !modal_open && ctx.input(|i| i.key_pressed(egui::Key::ArrowLeft));
    let key_right = !modal_open && ctx.input(|i| i.key_pressed(egui::Key::ArrowRight));
    let key_enter = !modal_open && ctx.input(|i| i.key_pressed(egui::Key::Enter));
    let key_space = !modal_open && ctx.input(|i| i.key_pressed(egui::Key::Space));
    let key_tab = !modal_open && ctx.input(|i| i.key_pressed(egui::Key::Tab));

    if key_tab {
        // Cycle: first-path-segment → first-sidebar-entry →
        // first-file-list-entry → primary-button (Open / Save) →
        // cancel-button → back to first-path-segment.
        state.focus = match state.focus {
            FocusedColumn::Path => {
                state.sidebar_cursor = 0;
                FocusedColumn::Sidebar
            }
            FocusedColumn::Sidebar => {
                if let Some(e) = state.entries.first() {
                    state.selected = Some(e.path.clone());
                    scroll_to_selected = true;
                }
                FocusedColumn::FileList
            }
            FocusedColumn::FileList => FocusedColumn::PrimaryButton,
            FocusedColumn::PrimaryButton => FocusedColumn::CancelButton,
            FocusedColumn::CancelButton => {
                state.path_cursor = 0;
                FocusedColumn::Path
            }
        };
    }

    // Helper closures for the cross-column arrow-key transitions:
    //   ↑ at top of File List or Sidebar / ↓ from Path land on the
    //   most natural cursor position in the destination column.
    let enter_path_at_end = |state: &mut State| {
        state.focus = FocusedColumn::Path;
        if !segments.is_empty() {
            state.path_cursor = segments.len() - 1;
        }
    };

    match state.focus {
        FocusedColumn::Path => {
            if key_left {
                state.path_cursor = state.path_cursor.saturating_sub(1);
            }
            if key_right && !segments.is_empty() {
                state.path_cursor = (state.path_cursor + 1).min(segments.len() - 1);
            }
            // ↓ drops into the file list — the main work area.
            if key_down {
                state.focus = FocusedColumn::FileList;
                if state.selected.is_none() {
                    if let Some(e) = state.entries.first() {
                        state.selected = Some(e.path.clone());
                        scroll_to_selected = true;
                    }
                }
            }
            if key_enter {
                if let Some((_, target)) = segments.get(state.path_cursor) {
                    nav_to = Some(target.clone());
                }
            }
        }
        FocusedColumn::Sidebar => {
            if key_up {
                if state.sidebar_cursor == 0 {
                    // ↑ from the top entry ("Home") jumps up into
                    // the path, cursor at the deepest segment so the
                    // user can walk back up the tree with ←.
                    enter_path_at_end(state);
                } else {
                    state.sidebar_cursor -= 1;
                }
            }
            if key_down && !sidebar_entries.is_empty() {
                state.sidebar_cursor =
                    (state.sidebar_cursor + 1).min(sidebar_entries.len() - 1);
            }
            // Either horizontal arrow toggles into the file list.
            if key_left || key_right {
                state.focus = FocusedColumn::FileList;
                if state.selected.is_none() {
                    if let Some(e) = state.entries.first() {
                        state.selected = Some(e.path.clone());
                        scroll_to_selected = true;
                    }
                }
            }
            if key_enter {
                if let Some((_, target)) = sidebar_entries.get(state.sidebar_cursor) {
                    nav_to = Some(target.clone());
                }
            }
        }
        FocusedColumn::FileList => {
            let cur_idx = state
                .entries
                .iter()
                .position(|e| Some(&e.path) == state.selected.as_ref());
            if key_up {
                match cur_idx {
                    // ↑ at the top row (or with no selection at all)
                    // jumps up into the path.
                    Some(0) | None => enter_path_at_end(state),
                    Some(i) => {
                        let new = i - 1;
                        if let Some(e) = state.entries.get(new) {
                            state.selected = Some(e.path.clone());
                            scroll_to_selected = true;
                        }
                    }
                }
            }
            if key_down && !state.entries.is_empty() {
                let new = cur_idx
                    .map(|i| (i + 1).min(state.entries.len() - 1))
                    .unwrap_or(0);
                if let Some(e) = state.entries.get(new) {
                    state.selected = Some(e.path.clone());
                    scroll_to_selected = true;
                }
            }
            // Either horizontal arrow toggles into the sidebar; the
            // sidebar_cursor stays where it was last seen so the
            // round-trip preserves position.
            if key_left || key_right {
                state.focus = FocusedColumn::Sidebar;
            }
            if key_enter {
                if let Some(idx) = cur_idx {
                    activate = Some(idx);
                }
            }
        }
        // Buttons don't react to arrow keys — Tab moves between them.
        // Enter / Space "presses" the focused button; the actual
        // dispatch happens further down where requested_open /
        // requested_save are computed.
        FocusedColumn::PrimaryButton | FocusedColumn::CancelButton => {}
    }

    // ── Bordered body (path / sidebar+files / Selected) ─────────
    let body_resp = egui::Frame::default()
        .inner_margin(egui::Margin::same(10.0))
        .show(ui, |ui| {
            // Top: full-width path line.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let prefix = "Current Path:  ";
                let prefix_w = measure_mono_w(ui, prefix);
                let resp = ui.allocate_response(
                    egui::vec2(prefix_w, row_h),
                    egui::Sense::hover(),
                );
                paint_row(ui, &resp, prefix, false, 0.0, false);

                for (idx, (label, target)) in segments.iter().enumerate() {
                    if idx > 0 && label != "/" {
                        let sep_w = measure_mono_w(ui, "/");
                        let resp = ui.allocate_response(
                            egui::vec2(sep_w, row_h),
                            egui::Sense::hover(),
                        );
                        paint_row(ui, &resp, "/", false, 0.0, false);
                    }
                    let w = measure_mono_w(ui, label) + 8.0;
                    let resp = ui.allocate_response(
                        egui::vec2(w, row_h),
                        // Non-focusable: Tab navigation in the picker
                        // is driven by `state.focus`, not egui's chain.
                        // Mouse clicks still work.
                        egui::Sense {
                            click: true,
                            drag: false,
                            focusable: false,
                        },
                    );
                    let highlight =
                        state.focus == FocusedColumn::Path && state.path_cursor == idx;
                    paint_row(ui, &resp, label, highlight, 4.0, true);
                    if resp.clicked() {
                        nav_to = Some(target.clone());
                        state.focus = FocusedColumn::Path;
                        state.path_cursor = idx;
                    }
                }
            });

            ui.add_space(6.0);
            full_width_separator(ui, stroke);
            ui.add_space(6.0);

            // Middle: sidebar | vertical divider | file list.
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(sidebar_w, list_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_min_width(sidebar_w);
                        ui.set_max_width(sidebar_w);
                        for (idx, (label, target)) in sidebar_entries.iter().enumerate()
                        {
                            let highlight = state.focus == FocusedColumn::Sidebar
                                && state.sidebar_cursor == idx;
                            let resp = monospace_row(
                                ui,
                                label,
                                highlight,
                                sidebar_w,
                                row_h,
                                true,
                            );
                            if resp.clicked() {
                                nav_to = Some(target.clone());
                                state.focus = FocusedColumn::Sidebar;
                                state.sidebar_cursor = idx;
                            }
                        }
                    },
                );

                vertical_separator(ui, list_h, stroke);

                ui.vertical(|ui| {
                    egui::ScrollArea::vertical()
                        .max_height(list_h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            let row_w = ui.available_width();
                            for (i, entry) in state.entries.iter().enumerate() {
                                let icon = entry_icon(entry.kind);
                                let is_selected = state
                                    .selected
                                    .as_ref()
                                    .map(|p| p == &entry.path)
                                    .unwrap_or(false);
                                // In ChooseFolder mode files and zips
                                // are visible (so the user can see
                                // what's already in the target dir)
                                // but non-interactive — no click,
                                // no hover highlight.
                                let interactive = match state.mode {
                                    PickMode::OpenFile => true,
                                    PickMode::ChooseFolder => matches!(
                                        entry.kind,
                                        EntryKind::Folder | EntryKind::Parent
                                    ),
                                };
                                let line = format_entry_line(entry, icon);
                                let resp = monospace_row(
                                    ui,
                                    &line,
                                    is_selected,
                                    row_w,
                                    row_h,
                                    interactive,
                                );
                                if scroll_to_selected && is_selected {
                                    resp.scroll_to_me(Some(egui::Align::Center));
                                }
                                if resp.clicked() {
                                    state.selected = Some(entry.path.clone());
                                    state.focus = FocusedColumn::FileList;
                                }
                                if resp.double_clicked() {
                                    activate = Some(i);
                                }
                            }
                            // Non-interactive informational row when the
                            // directory had more than `MAX_LISTED_ENTRIES`
                            // children. Tells the user the listing was
                            // capped without giving them anything to
                            // click — they recover by typing a more
                            // specific path in the Path field above.
                            if state.listing_truncated {
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "  ⋯ listing capped at {} entries — refine your path to see the rest",
                                        MAX_LISTED_ENTRIES
                                    ))
                                    .italics()
                                    .weak(),
                                );
                            }
                        });
                });
            });

            ui.add_space(6.0);
            full_width_separator(ui, stroke);
            ui.add_space(6.0);

            // Bottom: full-width "Selected:" / "Save to:" line.
            let bottom_text = match state.mode {
                PickMode::OpenFile => match &state.selected {
                    Some(p) => {
                        let name = p
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| p.display().to_string());
                        format!("Selected:  {name}")
                    }
                    None => "Selected:  (none)".to_string(),
                },
                PickMode::ChooseFolder => {
                    format!("Save to:   {}", state.current_dir.display())
                }
            };
            ui.add(egui::Label::new(
                egui::RichText::new(bottom_text).monospace().size(14.0),
            ));
        });

    // Outer border around the whole bordered body.
    ui.painter()
        .rect_stroke(body_resp.response.rect, egui::Rounding::ZERO, stroke);

    ui.add_space(theme::PARAGRAPH_SPACING);

    let primary_label = match state.mode {
        PickMode::OpenFile => "Open",
        PickMode::ChooseFolder => "Save",
    };
    let mut requested_open = false;
    let mut requested_save = false;
    // Tab focus on the buttons is driven by our `FocusedColumn` enum,
    // not egui's chain — `monospace_button_managed` paints the focus
    // ring when `focused` is true and uses a non-focusable Sense so
    // egui ignores the button. Mouse clicks still work normally;
    // Enter / Space when our state says the button is focused fires
    // the same action.
    // While the password modal is up we treat both buttons as not
    // focused and ignore their clicks — the modal owns input until
    // the user OKs or cancels.
    let primary_focused = !modal_open && state.focus == FocusedColumn::PrimaryButton;
    let cancel_focused = !modal_open && state.focus == FocusedColumn::CancelButton;
    ui.horizontal(|ui| {
        let primary_clicked =
            components::monospace_button_managed(ui, primary_label, primary_focused);
        let primary_kbd = primary_focused && (key_enter || key_space);
        if !modal_open && (primary_clicked || primary_kbd) {
            match state.mode {
                PickMode::OpenFile => requested_open = true,
                PickMode::ChooseFolder => requested_save = true,
            }
        }
        ui.add_space(8.0);
        let cancel_clicked = components::monospace_button_managed(ui, "Cancel", cancel_focused);
        let cancel_kbd = cancel_focused && (key_enter || key_space);
        if !modal_open && (cancel_clicked || cancel_kbd) {
            *transition = Transition::Pop;
        }
    });

    // Apply navigation request (breadcrumb / quick anchor / typed path).
    if let Some(p) = nav_to {
        navigate_to(state, &p);
    }

    // Apply double-click activation. In ChooseFolder mode, files
    // and zips are inert — the user can't accidentally enter a zip
    // or trigger a "Save inside this file" attempt.
    if let Some(i) = activate {
        if let Some(entry) = state.entries.get(i) {
            match entry.kind {
                EntryKind::Parent | EntryKind::Folder => {
                    let p = entry.path.clone();
                    navigate_to(state, &p);
                }
                EntryKind::Zip => match state.mode {
                    PickMode::OpenFile => {
                        if let Err(msg) = enter_zip(state, i) {
                            state.error = Some(msg);
                        }
                    }
                    PickMode::ChooseFolder => {
                        // Zip entry is non-interactive when picking
                        // a save destination. Drop the activation.
                    }
                },
                EntryKind::File => match state.mode {
                    PickMode::OpenFile => {
                        state.selected = Some(entry.path.clone());
                        requested_open = true;
                    }
                    PickMode::ChooseFolder => {
                        // File rows are non-interactive when picking
                        // a save destination.
                    }
                },
            }
        }
    }

    // Apply Save click — uses the current directory as the chosen
    // path. No password modal, no temp_dir tracking.
    if requested_save {
        store_pending_pick(PickedResult {
            purpose: state.purpose,
            path: state.current_dir.clone(),
            password: zeroize::Zeroizing::new(String::new()),
            temp_dir: None,
            original_save_dir: None,
        });
        *transition = Transition::Pop;
    }

    // Apply Open click. Encrypted files trigger the password modal
    // over the picker; only a successful load (with empty or with
    // typed password) pops the picker with a result.
    if requested_open && state.load_attempt.is_none() {
        if let Some(picked_path) = state.selected.clone() {
            if !picked_path.is_file() {
                state.error = Some("Selected entry is not a file.".to_string());
            } else {
                match try_load_for_purpose(state.purpose, &picked_path, "") {
                    Ok(()) => {
                        // Plaintext (or no encryption) — pop now.
                        let (temp_dir, original_save_dir) =
                            take_owning_temp_dir(state, &picked_path);
                        store_pending_pick(PickedResult {
                            purpose: state.purpose,
                            path: picked_path,
                            password: zeroize::Zeroizing::new(String::new()),
                            temp_dir,
                            original_save_dir,
                        });
                        *transition = Transition::Pop;
                    }
                    Err(_) => {
                        // Encrypted — open the password modal.
                        state.load_attempt = Some(LoadAttempt {
                            path: picked_path,
                            password: zeroize::Zeroizing::new(String::new()),
                            password_visible: false,
                            error: None,
                            focus_set: false,
                        });
                        // If keyboard Enter was the trigger that
                        // opened this modal (rather than a mouse
                        // click), consume the Enter event so the
                        // password TextEdit — which gets focus on
                        // this same frame — doesn't read the same
                        // key press as a submit-with-empty-password
                        // attempt and immediately show "Incorrect
                        // password" before the user typed anything.
                        ctx.input_mut(|i| {
                            let _ = i.consume_key(
                                egui::Modifiers::NONE,
                                egui::Key::Enter,
                            );
                        });
                    }
                }
            }
        } else {
            state.error = Some("Pick a file before clicking Open.".to_string());
        }
    }

    // Render the password modal (if any) and let it drive a Pop on
    // success.
    draw_password_modal(state, ctx, transition);
}

fn entry_icon(kind: EntryKind) -> &'static str {
    // Geometric monochrome glyphs; chosen for the "elegant + staid"
    // register — render as flat dark text in egui's default theme.
    match kind {
        EntryKind::Parent => "↑",
        EntryKind::Folder => "▸",
        EntryKind::Zip => "▤",
        EntryKind::File => "·",
    }
}

/// Shared monospace clickable row used by every interactive element
/// in the picker — sidebar entries, path segments, and file list
/// rows. Width is supplied by the caller so the same helper handles
/// both full-width rows (sidebar / file list) and content-fit rows
/// (path segments). Hover / select highlight is a flat gray
/// rectangle that matches the rest of the app's styling.
///
/// `interactive` controls click sense and hover feedback. Passing
/// `false` (used in `ChooseFolder` mode for file / zip rows that
/// are visible-but-not-selectable) renders the row with no hover
/// highlight and an inert click target — `Response::clicked()`
/// will always be false.
fn monospace_row(
    ui: &mut egui::Ui,
    text: &str,
    selected: bool,
    width: f32,
    height: f32,
    interactive: bool,
) -> egui::Response {
    // Non-focusable in both cases: Tab in the picker walks our own
    // `FocusedColumn` cycle, not egui's chain.
    let sense = if interactive {
        egui::Sense {
            click: true,
            drag: false,
            focusable: false,
        }
    } else {
        egui::Sense::hover()
    };
    let resp = ui.allocate_response(egui::vec2(width, height), sense);
    paint_row(ui, &resp, text, selected, 8.0, interactive);
    resp
}

/// Render the row's hover/select fill plus its monospace text. The
/// `text_pad_left` argument lets path segments (which want a tighter
/// 4 px left pad so segments visually nest) and full-width rows
/// (which want 8 px) share the same paint code.
fn paint_row(
    ui: &egui::Ui,
    resp: &egui::Response,
    text: &str,
    selected: bool,
    text_pad_left: f32,
    interactive: bool,
) {
    let painter = ui.painter_at(resp.rect);
    let bg = if selected {
        egui::Color32::from_gray(70)
    } else if interactive && resp.hovered() {
        egui::Color32::from_gray(45)
    } else {
        egui::Color32::TRANSPARENT
    };
    painter.rect_filled(resp.rect, 2.0, bg);
    let text_color = ui.visuals().text_color();
    let text_pos = egui::pos2(resp.rect.left() + text_pad_left, resp.rect.center().y);
    painter.text(
        text_pos,
        egui::Align2::LEFT_CENTER,
        text,
        egui::FontId::monospace(14.0),
        text_color,
    );
}

/// Layout a string in egui's monospace 14 px font and return its
/// pixel width. Used so path segments can allocate fit-to-content
/// rectangles inside the breadcrumb's `horizontal_wrapped` layout.
fn measure_mono_w(ui: &egui::Ui, text: &str) -> f32 {
    ui.fonts(|f| {
        let galley = f.layout_no_wrap(
            text.to_string(),
            egui::FontId::monospace(14.0),
            egui::Color32::WHITE,
        );
        galley.size().x
    })
}

// `monospace_button` lives in `components` now — see
// `crate::ui::components::monospace_button`. The picker calls it
// through that module so other screens can share the helper.

/// Horizontal divider that spans the full width of the bordered
/// body. Drawn in the same color as the outer border so the picker
/// reads as a clean grid of three regions (top path / middle sidebar
/// + file list / bottom Selected).
fn full_width_separator(ui: &mut egui::Ui, stroke: egui::Stroke) {
    let avail_w = ui.available_width();
    let resp = ui.allocate_response(egui::vec2(avail_w, 1.0), egui::Sense::hover());
    let painter = ui.painter_at(resp.rect);
    let y = resp.rect.center().y;
    painter.line_segment(
        [
            egui::pos2(resp.rect.left(), y),
            egui::pos2(resp.rect.right(), y),
        ],
        stroke,
    );
}

/// Vertical divider drawn between the sidebar and the file list.
/// Uses the same stroke as the outer border.
fn vertical_separator(ui: &mut egui::Ui, height: f32, stroke: egui::Stroke) {
    let resp = ui.allocate_response(egui::vec2(9.0, height), egui::Sense::hover());
    let painter = ui.painter_at(resp.rect);
    let x = resp.rect.center().x;
    painter.line_segment(
        [
            egui::pos2(x, resp.rect.top()),
            egui::pos2(x, resp.rect.bottom()),
        ],
        stroke,
    );
}

/// Build the fixed sidebar entries that appear on every picker
/// instance: Home, Desktop (when present), App folder. Each
/// candidate is pre-validated with [`is_navigable_dir`] so the
/// sidebar only ever shows entries that actually work when clicked
/// — entries pointing to non-existent or unreadable directories are
/// silently dropped instead of appearing and showing an error
/// banner the user has to read past.
fn build_sidebar_entries() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    if let Some(home) = home_dir() {
        if is_navigable_dir(&home) {
            out.push(("Home".to_string(), home.clone()));
            let desktop = home.join("Desktop");
            if is_navigable_dir(&desktop) {
                out.push(("Desktop".to_string(), desktop));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if is_navigable_dir(&cwd) {
            out.push(("App folder".to_string(), cwd));
        }
    }
    out
}

/// Stricter than `Path::is_dir()` — returns `true` only when the
/// path is a directory **and** the process can actually read it.
/// `is_dir()` checks file type but not access rights, so a Desktop
/// folder with mode 700 owned by another user would otherwise pass
/// it; calling `fs::read_dir` exercises the kernel's permission
/// check and gives us a concrete "would this work if clicked?"
/// answer. The returned `ReadDir` iterator is dropped immediately —
/// we only care about the open syscall succeeding.
fn is_navigable_dir(p: &Path) -> bool {
    p.is_dir() && fs::read_dir(p).is_ok()
}

/// Test-load the file with the given password and report whether it
/// would work. The picker uses this on Open: an empty password is
/// tried first; if that fails the password modal opens; subsequent
/// attempts run this same helper with the user's typed password.
/// Returning `Ok(())` is a guarantee that a downstream load with
/// the same password will also succeed.
///
/// We dispatch on `purpose` so revoker-style files are tested with
/// `read_key_from_file(KeyKind::Private)` (which requires an actual
/// private key in the payload) and revokee-style files are tested
/// with `read_key_pair_from_file` (which accepts privkey-only,
/// pubkey-only, or both). Both calls succeed only when the password
/// decrypts the file.
fn try_load_for_purpose(
    purpose: PickPurpose,
    path: &Path,
    password: &str,
) -> Result<(), String> {
    match purpose {
        // Folder picks — never invoke the load helper, but the
        // match needs to be exhaustive.
        PickPurpose::EncryptFileOutDir
        | PickPurpose::DecryptFileOutDir
        | PickPurpose::PayBatchOutDir
        | PickPurpose::BuildSponsorOutDir
        | PickPurpose::BuildIdentityUnpaidParent
        | PickPurpose::BuildIdentitySelfPayParent
        | PickPurpose::CreateKeyPairOutDir => Ok(()),

        // Plain file picks — no password validation in the picker.
        // The Encrypt-File input is plaintext; Decrypt-File input is
        // encrypted but the user supplies the password on the next
        // screen; the Pay instruction file is plaintext JSON.
        PickPurpose::EncryptFileInput
        | PickPurpose::DecryptFileInput
        | PickPurpose::PayInstruction => Ok(()),

        // Private-key picks — picker validates the password inline
        // so it doesn't pop back to the calling form until the user
        // has supplied a password that actually decrypts the file.
        // This is the convention the Quick KPR flow set; the rest of
        // the app follows it now so users don't see a half-rendered
        // "next screen" flash behind the password modal.
        PickPurpose::KprRevoker
        | PickPurpose::PayPayerKey
        | PickPurpose::BuildPiKey
        | PickPurpose::BuildDelegationDelegator
        | PickPurpose::BuildDelegationDelegatee
        | PickPurpose::BuildRevocationRevoker
        | PickPurpose::BuildRedelegationRevoker
        | PickPurpose::BuildRedelegationNewDelegatee
        | PickPurpose::BuildIdentitySelfPayPayerKey => {
            read_key_from_file(path, KeyKind::Private, password)
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        }

        // Pair picks (private-or-public file). Same inline-validation
        // contract as the private-only variants above.
        PickPurpose::KprRevokee
        | PickPurpose::BuildRevocationRevokee
        | PickPurpose::BuildRedelegationRevokee => read_key_pair_from_file(path, password)
            .map(|_| ())
            .map_err(|e| format!("{e:#}")),
    }
}

/// Render the password modal over the picker when
/// `state.load_attempt.is_some()`. OK retries the load; success
/// pops the picker with the validated password. Cancel closes the
/// modal and leaves the picker open so the user can pick something
/// else (or click Cancel on the picker itself).
fn draw_password_modal(
    state: &mut State,
    ctx: &egui::Context,
    transition: &mut Transition,
) {
    enum ModalAction {
        Submit,
        Cancel,
    }
    let mut action: Option<ModalAction> = None;

    if let Some(prompt) = state.load_attempt.as_mut() {
        // Esc closes the modal — consume the key so the
        // App-level Esc→Pop handler doesn't also fire.
        if ctx.input_mut(|i| {
            i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
        }) {
            state.load_attempt = None;
            return;
        }
        let filename = prompt
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_else(|| prompt.path.to_str().unwrap_or("(file)"))
            .to_string();
        let request_focus = !prompt.focus_set;
        components::dark_modal(ctx, "file_picker_password_modal", |ui| {
            ui.label("Enter password for");
            ui.add_space(theme::PARAGRAPH_SPACING);
            components::filename_label(ui, &filename);
            ui.add_space(theme::ITEM_SPACING);
            if components::password_field_with_focus(
                ui,
                &mut *prompt.password,
                &mut prompt.password_visible,
                280.0,
                request_focus,
            ) {

                action = Some(ModalAction::Submit);

            }
            if let Some(err) = &prompt.error {
                ui.add_space(theme::ITEM_SPACING);
                components::error_banner(ui, err);
            }
            ui.add_space(theme::PARAGRAPH_SPACING);
            ui.horizontal(|ui| {
                if components::monospace_button(ui, "OK") {
                    action = Some(ModalAction::Submit);
                }
                ui.add_space(8.0);
                if components::monospace_button(ui, "Cancel") {
                    action = Some(ModalAction::Cancel);
                }
            });
        });
        prompt.focus_set = true;
    }

    let Some(a) = action else { return };
    match a {
        ModalAction::Cancel => {
            state.load_attempt = None;
        }
        ModalAction::Submit => {
            let (path, password) = {
                let p = state
                    .load_attempt
                    .as_ref()
                    .expect("submit only fires while load_attempt is Some");
                (p.path.clone(), p.password.clone())
            };
            match try_load_for_purpose(state.purpose, &path, &password) {
                Ok(()) => {
                    let (temp_dir, original_save_dir) = take_owning_temp_dir(state, &path);
                    store_pending_pick(PickedResult {
                        purpose: state.purpose,
                        path,
                        password,
                        temp_dir,
                        original_save_dir,
                    });
                    state.load_attempt = None;
                    *transition = Transition::Pop;
                }
                Err(_) => {
                    if let Some(p) = state.load_attempt.as_mut() {
                        p.error = Some(
                            "Incorrect password. Try again or click Cancel."
                                .to_string(),
                        );
                    }
                }
            }
        }
    }
}

fn format_entry_line(entry: &DirEntry, icon: &str) -> String {
    let name_col = match entry.kind {
        EntryKind::Folder => format!("{}/", entry.name),
        _ => entry.name.clone(),
    };
    let size = entry
        .size_bytes
        .map(format_size)
        .unwrap_or_default();

    // Icon + filename + size. The date column is intentionally
    // omitted so the row fits next to the sidebar inside the
    // standard 720 px centered column. Filename truncates at 45
    // chars with an ellipsis.
    let name_padded = if name_col.chars().count() > 45 {
        let mut s: String = name_col.chars().take(44).collect();
        s.push('…');
        s
    } else {
        name_col
    };
    format!("{icon}  {:<45}  {:>10}", name_padded, size)
}

fn format_size(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx + 1 < UNITS.len() {
        v /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} {}", n, UNITS[0])
    } else {
        format!("{:.1} {}", v, UNITS[idx])
    }
}

fn breadcrumb_segments(path: &Path) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let mut acc = PathBuf::new();
    let mut started = false;
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir => {
                acc.push("/");
                out.push(("/".to_string(), acc.clone()));
                started = true;
            }
            std::path::Component::Prefix(prefix) => {
                let s = prefix.as_os_str().to_string_lossy().into_owned();
                acc.push(prefix.as_os_str());
                out.push((s, acc.clone()));
                started = true;
            }
            std::path::Component::Normal(name) => {
                let s = name.to_string_lossy().into_owned();
                acc.push(name);
                out.push((s, acc.clone()));
                started = true;
            }
            _ => {}
        }
    }
    if !started {
        out.push((".".to_string(), PathBuf::from(".")));
    }
    out
}

fn navigate_to(state: &mut State, target: &Path) {
    if !target.is_dir() {
        state.error = Some(format!("Not a directory: {}", target.display()));
        return;
    }
    state.current_dir = target.to_path_buf();
    state.refresh_entries();
}

fn enter_zip(state: &mut State, entry_idx: usize) -> Result<(), String> {
    let zip_path = state
        .entries
        .get(entry_idx)
        .map(|e| e.path.clone())
        .ok_or_else(|| "internal: zip entry index out of bounds".to_string())?;

    // Use the OS temp dir (not CWD) so that a panic / SIGKILL leaves
    // any extracted material inside the OS-managed scratch space —
    // not in the user's working folder where it might be inside a
    // synced cloud directory or world-searchable.
    let temp = tempfile::Builder::new()
        .prefix("inkan-zip-")
        .tempdir()
        .map_err(|e| format!("Could not create temp dir for zip extraction: {e}"))?;
    extract_zip_to(&zip_path, temp.path())
        .map_err(|e| format!("Could not extract {}: {e:#}", zip_path.display()))?;
    let temp_path = temp.path().to_path_buf();
    // Compute the "original save dir" — the dir the user picked the
    // .zip out of. For nested zip descents (zip inside a zip),
    // inherit from the outer zip so the topmost user-visible parent
    // stays the suggestion.
    let zip_parent = {
        let outer_idx = state
            .temp_dir_paths
            .iter()
            .position(|tp| zip_path.starts_with(tp));
        match outer_idx {
            Some(i) => state.temp_dir_zip_parents.get(i).cloned().flatten(),
            None => zip_path
                .parent()
                .filter(|p| p.is_dir())
                .map(|p| p.to_path_buf()),
        }
    };
    state.temp_dirs.push(temp);
    state.temp_dir_paths.push(temp_path.clone());
    state.temp_dir_zip_parents.push(zip_parent);
    navigate_to(state, &temp_path);
    Ok(())
}

/// If the picked path lives inside one of the picker's zip-extraction
/// tempdirs, swap-remove that `TempDir` (and its zip-parent) out of
/// the picker so we can hand them to the caller. Returns `None` for
/// picks outside any extraction tree (the common case).
fn take_owning_temp_dir(
    state: &mut State,
    picked: &Path,
) -> (Option<TempDir>, Option<PathBuf>) {
    let idx = match state
        .temp_dir_paths
        .iter()
        .position(|tp| picked.starts_with(tp))
    {
        Some(i) => i,
        None => return (None, None),
    };
    state.temp_dir_paths.swap_remove(idx);
    let parent = state.temp_dir_zip_parents.swap_remove(idx);
    (Some(state.temp_dirs.swap_remove(idx)), parent)
}

/// User's home directory, derived from `$HOME` (Unix) or `$USERPROFILE`
/// (Windows). Returning `None` if neither is set keeps the picker
/// renderable on environments where home detection isn't available
/// (e.g. some sandboxes).
fn home_dir() -> Option<PathBuf> {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    None
}


