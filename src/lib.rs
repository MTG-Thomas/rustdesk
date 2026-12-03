#[cfg(any(test, not(target_os = "linux")))]
mod audio_resampler;
mod keyboard;
/// cbindgen:ignore
pub mod platform;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use platform::{
    clip_cursor, get_cursor, get_cursor_data, get_cursor_pos, get_focused_display,
    set_cursor_pos, start_os_service,
};
#[cfg(not(any(target_os = "ios")))]
/// cbindgen:ignore
mod server;
#[cfg(not(any(target_os = "ios")))]
pub use self::server::*;
mod client;
mod lan;
#[cfg(not(any(target_os = "ios")))]
mod rendezvous_mediator;
#[cfg(not(any(target_os = "ios")))]
pub use self::rendezvous_mediator::*;
/// cbindgen:ignore
pub mod common;
#[cfg(not(any(target_os = "ios")))]
pub mod ipc;
#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    feature = "flutter"
)))]
pub mod ui;
pub(crate) mod update_metadata;
pub(crate) mod update_hash;
#[cfg(target_os = "macos")]
mod manual_update;
mod version;
pub use version::*;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
mod bridge_generated;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
pub mod flutter;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
pub mod flutter_ffi;
use common::*;
mod auth_2fa;
mod trusted_devices;
#[cfg(not(target_os = "ios"))]
mod clipboard;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod core_main;
mod quick_support_startup;
#[cfg(all(windows, feature = "quick-support-child"))]
mod quick_support_paired_args;
#[cfg(feature = "quick-support-child")]
pub mod quick_support_child;
#[cfg(feature = "quick-support-child")]
mod quick_support_login;
#[cfg(feature = "quick-support-child")]
mod quick_support_workstation;
#[cfg(feature = "quick-support-child")]
mod quick_support_enrollment;
#[cfg(feature = "quick-support-child")]
mod quick_support_provider_http;
// Source-only host boundary; setup UI wiring is the next reviewed slice.
#[cfg(feature = "quick-support-child")]
#[allow(dead_code)]
mod quick_support_provider_session;
#[cfg(all(windows, feature = "quick-support-child"))]
#[path = "platform/quick_support_technician_crypto.rs"]
mod quick_support_technician_crypto;
// Fail-closed setup contract used by the Flutter FFI and the private launch gate.
#[cfg(feature = "quick-support-child")]
#[allow(dead_code)]
mod quick_support_setup;
#[cfg(feature = "quick-support-child")]
mod quick_support_key_store;
// Platform-neutral state for the native setup window; Linux runs its tests.
#[cfg(feature = "quick-support-child")]
#[cfg_attr(not(windows), allow(dead_code))]
mod quick_support_setup_view;
#[cfg(all(windows, feature = "quick-support-child"))]
#[cfg_attr(not(feature = "flutter"), allow(dead_code))]
#[path = "platform/quick_support_setup_window.rs"]
mod quick_support_setup_window;
#[cfg(feature = "quick-support-child")]
mod quick_support_receiver;
#[cfg(feature = "quick-support-child")]
mod quick_support_peer_exchange;
#[cfg(feature = "quick-support-child")]
mod quick_support_relay;
#[cfg(all(windows, feature = "quick-support-child"))]
#[path = "platform/quick_support_async_pipe.rs"]
mod quick_support_async_pipe;
mod custom_server;
mod lang;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod port_forward;
mod port_forward_mux;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod tray;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod whiteboard;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod updater;

mod ui_cm_interface;
mod ui_interface;
mod ui_session_interface;

mod hbbs_http;

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub mod clipboard_file;

pub mod privacy_mode;

#[cfg(windows)]
pub mod virtual_display_manager;

mod kcp_stream;
