# Quick Support native UI

Status: proposed. Scope: Quick Support-specific screens only. The upstream
remote viewer, chat, file transfer and every non-Quick Support screen stay on
upstream's Flutter UI and keep syncing from upstream unchanged.

## Problem

We want Quick Support's own screens in Rust rather than Dart, without taking
ownership of RustDesk's general UI. Evidence at `origin/main` 7d8603062:

- **Receiver (customer):** already has no Flutter. Its only screens are
  native Win32 TaskDialogs written in Rust in
  `src/platform/quick_support_consent.rs`: the attended consent prompt
  (`WindowsConsent`) and the persistent topmost Stop surface
  (`WindowsSessionConsent`). The connection manager is deliberately skipped for
  Quick Support connections (`src/server/connection.rs`). Receiver hosting is
  still unbuilt: `quick_support_startup::private_launch()` always returns
  `None`.
- **Technician:** the only Quick Support screen is a Flutter setup page:
  `flutter/lib/desktop/pages/quick_support_setup_page.dart` plus 3 helper files
  (277 Dart lines) and 2 test files. It calls 4 FFI functions in
  `src/flutter_ffi.rs` over `src/quick_support_setup.rs`. It does not poll, so
  it shows `signing_in` until the user presses Refresh. It also accepts an
  `enrolled` state that Rust never produces. There is no technician connect
  flow yet: nothing calls `client::configure_*quick_support_login`.
- **Latent defect:** `TaskDialogIndirect` exists only in Common Controls v6.
  `res/manifest.xml` (Sciter `.exe`) and the guard tests' link arguments
  declare that dependency, but `flutter/windows/runner/runner.exe.manifest`
  does not. `librustdesk.dll` imports `TaskDialogIndirect` statically through
  `windows` 0.61, and the runner loads it with `LoadLibraryA`. So a Flutter
  Windows build with `quick-support-child` is expected to fail to load the DLL
  at startup. No shipped build has that feature yet, and the compile-only CI
  job never runs the binary. This is high confidence from reading the code; it
  has not been reproduced on a device.

## Decisions

### D1. Surfaces in scope

1. Receiver consent prompt (exists).
2. Receiver persistent Stop surface (exists).
3. Technician Quick Support setup: sign in, sign out, enroll, status.

Receiver "waiting" and error notices, and a technician connect flow, are later
slices. They depend on receiver hosting and on a grant/connect design that does
not exist yet.

### D2. Toolkit: Win32 TaskDialogs through the existing `windows` 0.61 crate

- This is already the receiver's implementation, and `windows` 0.61 with
  `Win32_UI_Controls` is already in the root `Cargo.toml` and `Cargo.lock`.
- Standard controls get UI Automation (screen readers), keyboard handling,
  high contrast and per-monitor DPI from Windows.
- No new dependency tree, and it fits the fork's pinned Rust 1.90.0.
- TaskDialog supports everything setup needs: custom buttons, enabling and
  disabling them (`TDM_ENABLE_BUTTON`), text updates
  (`TDM_SET_ELEMENT_TEXT`), a marquee progress bar while signing in, and a
  timer callback (`TDF_CALLBACK_TIMER`) for polling.

Alternatives rejected for now:
- **Slint:** a new winit/renderer tree. Its current minimum Rust is 1.95, so
  we'd pin 1.8.x or build a separate workspace. It also needs a license choice
  (GPL-3.0 or royalty-free with attribution).
- **egui:** non-native look and a wgpu tree.
- **iced:** no screen-reader support.
- **GPUI:** stale crate and a Rust 1.100 toolchain.
- **Rune:** pre-release, git-only, and needs workspace-wide patches.

Revisit Slint, in a separate binary and workspace, if Quick Support grows
beyond about five screens or needs macOS or Linux.

### D3. Host process: the existing client process

Technician setup stays in the process that will later run the remote session.
The Provider bearer token lives only in that process's memory
(`quick_support_provider_session.rs`), and a future technician connect flow
needs it there to obtain a grant. A separate setup binary would need a new IPC
channel for a credential, which is a new security boundary, so it is rejected.

The receiver dialogs already run inside the private-launch process.

Both require Common Controls v6 to be active in the Flutter runner. Add the
standard `Microsoft.Windows.Common-Controls` 6.0.0.0 dependency to
`flutter/windows/runner/runner.exe.manifest`: a single-file change upstream
rarely touches.

Two alternatives were rejected:
- **Activating a context at runtime inside the DLL:** a static import is
  resolved before any code runs.
- **A DLL manifest (resource ID 2) on `librustdesk.dll`:** it fixes import
  resolution, but v6 window classes then need the activation context active
  around every call. C gets that from `ISOLATION_AWARE_ENABLED` wrappers;
  `windows-rs` has no equivalent, so it would be manual and easy to miss.

### D4. Code layout and the Flutter seam

- **`src/quick_support_setup_view.rs`** (platform-neutral, feature
  `quick-support-child`): a pure function from the existing setup status JSON
  to a view model. The view model holds the title, detail, which buttons are
  enabled, whether to show progress, and the text for the technician id and
  fingerprint. Unit tests run on Linux CI.
- **`src/platform/quick_support_setup_window.rs`** (`cfg(windows)`): the
  TaskDialog window. It runs on a dedicated thread, allows only one window at a
  time, and polls `quick_support_setup::status()` on the timer while
  `signing_in`. It keeps one enroll request id for the window's lifetime, so a
  retry reuses it.
- **FFI:** replace the four `quick_support_setup_*` functions with
  `quick_support_setup_available() -> bool` and `quick_support_setup_open()`.
  The bridge is generated at build time, so no generated file is committed.
- **Dart:** delete the setup page, its 3 helpers and its 2 tests. The About-tab
  link shows only when `quick_support_setup_available()` returns true, and then
  calls `quick_support_setup_open()`. The remaining Dart is about 5 lines in
  `desktop_setting_page.dart`.

The feature linkage rules in `tools/check-quick-support-linkage.py` stay
unchanged: no new feature, and `quick-support-child` keeps its exact
definition.

### D5. Verification

- **Linux:** unit tests for the view model, covering every state, malformed
  JSON (fails closed to unavailable), and that the technician id and
  fingerprint never show outside `signed_in`. The existing Rust setup tests
  keep passing.
- **Windows CI:** the `quick-support-primitives` Windows job compiles and runs
  the window module's non-interactive tests through the guard's `#[path]`
  include pattern, as the consent dialog is today.
- **Manifest:** a CI check that `runner.exe.manifest` declares the Common
  Controls v6 dependency.
- **Owner device check:** before claiming the window works, sign in, cancel,
  sign out during sign-in, and enroll refusal on a real Windows 10/11 machine,
  with Narrator and at 150% DPI.

## Slices

1. **This change:** D2–D5 for technician setup, plus the runner manifest fix.
2. **Later:** receiver waiting and error notices, once receiver hosting lands.
3. **Later:** technician connect flow, after a grant design exists.

## Non-goals

- Replacing any upstream Flutter screen.
- macOS, Linux, mobile or web Quick Support UI.
- Changing consent or Stop behavior, receiver hosting, enrollment wiring, or
  any security policy.
