// src/lib.rs
pub mod crypto;
pub mod archive;
pub mod gui;
pub mod shell;
pub mod cleanup;
pub mod logging;

// Re-export commonly used items for tests
pub use crypto::*;
pub use logging::{log_info, log_error, log_debug, log_warn};