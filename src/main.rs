//! Binary entry point.
//!
//! - Installs process-level hardening (core dumps off, ptrace deny,
//!   mlockall best-effort) before any sensitive data is loaded.
//! - Installs a panic hook that delegates to the default handler
//!   (writes a brief incident message to stderr) so that a panic
//!   under `panic = "unwind"` doesn't disappear silently.
//! - On Windows, `#![windows_subsystem = "windows"]` (below) marks
//!   the binary as GUI subsystem so double-clicking does not pop a
//!   console window.
//! - Starts the egui app with the agreed window settings.

// Build the Windows binary as a GUI subsystem application instead of
// console. Without this, double-clicking the .exe pops a console
// window alongside the egui window. No effect on Linux / macOS.
#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use inkan_management_utility_gui::core::harden;
use inkan_management_utility_gui::ui::App;

fn main() -> Result<(), eframe::Error> {
    harden::install();
    install_panic_hook();

    let viewport = egui::ViewportBuilder::default()
        .with_title("Inkan Management Utility")
        .with_inner_size([1000.0, 800.0])
        .with_min_inner_size([720.0, 560.0]);

    let options = eframe::NativeOptions {
        viewport,
        // Window state is never persisted to disk.
        persist_window: false,
        ..Default::default()
    };

    eframe::run_native(
        "Inkan Management Utility",
        options,
        Box::new(|_cc| Ok(Box::new(App::new()))),
    )
}

/// Wrap the default panic handler so a panic in release-mode (with
/// `panic = "unwind"`) still surfaces a brief message to stderr.
/// Stack unwinding will run `Drop` impls — which in turn runs every
/// `ZeroizeOnDrop` in the live secret-bearing structs (`KeyRecord`,
/// `Zeroizing<String>`, `Zeroizing<Vec<u8>>`, the staging-dir RAII
/// guard, etc.) — before the process exits.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        eprintln!(
            "Inkan Management Utility panic — secrets are being zeroized via stack unwinding. \
             Details follow:"
        );
        default(info);
    }));
}
