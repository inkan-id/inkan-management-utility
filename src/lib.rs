//! Library root for the offline desktop quick-flows utility.
//!
//! The crate is split into two top-level modules:
//!
//! - [`core`] — GUI-independent. Cryptographic primitives, JSON envelope
//!   construction, file hygiene, process hardening. A future networked
//!   variant of this utility would reuse `core` wholesale.
//! - [`ui`] — egui-coupled. App shell, view routing, screens.
//!
//! Invariant: `ui` may import from `core`, but `core` may not import
//! from `ui`.

pub mod core;
pub mod ui;
