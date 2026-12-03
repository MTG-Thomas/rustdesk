# Quick Support native UI

Status: slice 1 implemented (MTG-Thomas/rustdesk#68). Scope: Quick Support-specific screens only. The upstream
remote viewer, chat, file transfer and every non-Quick Support screen stay on
upstream's Flutter UI and keep syncing from upstream unchanged.

## Problem

We want Quick Support's own screens in Rust rather than Dart, without taking
ownership of RustDesk's general UI. Evidence at `origin/main` 7d8603062:

- **Receiver (customer):** has no Flutter code. Its two screens are native
  Win32 TaskDialogs in `src/platform/quick_support_consent.rs`, with source
  and guard-fixture coverage: the attended consent prompt (`WindowsConsent`)
  and the persistent topmost Stop surface (`WindowsSessionConsent`). They do
  not run in any shipped path yet: `quick_support_startup::private_launch()`
  always returns `None`, so receiver hosting is unavailable. The connection
  manager is skipped for Quick Support connections (`src/server/connection.rs`).
- **Technician:** the only Quick Support screen is a Flutter setup page,
  `flutter/lib/desktop/pages/quick_support_setup_page.dart`, plus 3 helper
  files (277 Dart lines) and 2 test files. It calls 4 FFI functions in
  `src/flutter_ffi.rs` over `src/quick_support_setup.rs`.
  - It does not poll, so it shows `signing_in` until the user presses Refresh.
  - It accepts an `enrolled` state that Rust never produces.
  - `quick_support_setup` never fills in a workstation fingerprint.
  - No technician connect flow exists:
    `client::configure_enrolled_quick_support_login` calls
    `configure_quick_support_login`, but nothing calls either one.
- **Packaging risk (pre-slice baseline; confirmed in D5):** `TaskDialogIndirect`
  exists only in Common Controls v6.
  - `res/manifest.xml` (the Sciter `.exe`) and the guard tests' link arguments
    declare that dependency. `flutter/windows/runner/runner.exe.manifest` does
    not.
  - `windows` 0.61.1 links `comctl32.dll` with `raw-dylib`, which is a static
    import. The runner loads `librustdesk.dll` with `LoadLibraryA` and exits on
    failure (`flutter/windows/runner/main.cpp`).
  - So a Windows Flutter build that actually references a TaskDialog is
    expected to fail to load the DLL. That is unproven: the linker may drop the
    unreachable receiver code today, and no build has been inspected.
    Slice 1 makes the reference reachable, so it must prove the outcome on the
    built artifact (D5).

## Decisions

### D1. Surfaces in scope

1. Receiver consent prompt (exists in source).
2. Receiver persistent Stop surface (exists in source).
3. Technician Quick Support setup: sign in, sign out, enroll, status.

Later slices: receiver "waiting" and error notices, which depend on receiver
hosting, and a technician connect flow, which depends on a grant design that
does not exist yet.

### D2. Toolkit: Win32 TaskDialog through the existing `windows` 0.61.1 crate

The deciding evidence is local:
- The receiver already uses it, so it adds no new dependency.
- The local `windows` 0.61.1 package declares Rust 1.74, which the fork's
  Windows build pin of 1.90.0 satisfies.
- It is licensed MIT OR Apache-2.0, which is compatible with this AGPL-3.0
  project.
- It is maintained by Microsoft.

Its controls are standard Windows controls, which come with UI Automation,
keyboard handling and high contrast. The runner already declares
`PerMonitorV2` DPI awareness.

TaskDialog supports everything setup needs, all available in `windows`
0.61.1:
- custom buttons that keep the dialog open (return `S_FALSE` from
  `TDN_BUTTON_CLICKED`)
- `TDM_ENABLE_BUTTON` to enable and disable buttons
- `TDM_SET_ELEMENT_TEXT` to update text
- `TDF_CALLBACK_TIMER` to poll

If the device checks in D5 fail on focus, status announcement or layout, the
fallback is a small Win32 dialog built from standard controls. It needs the
same crate and no new toolkit.

General-purpose toolkits are out of scope for three small Windows-only
screens. Every one evaluated would add a dependency tree. Revisit if Quick
Support grows beyond about five screens or needs macOS or Linux. At that
point, evaluate Slint in a separate binary and workspace from its current
release and minimum Rust version.

### D3. Host process: the existing client process

- **Setup:** the window runs in the process that owns
  `quick_support_setup`. The Provider bearer token stays inside `ProviderHost`
  in that process's memory, and the window only calls `status`, `sign_in`,
  `sign_out` and `enroll`. A separate UI binary could drive a token-owning
  process without receiving the token, but it would add an authenticated IPC
  channel and a second lifecycle. That is not needed for this slice.
- **Future connect flow:** whether it shares this process is left to the
  connect-flow design.
- **Receiver:** dialogs remain in the receiver's private-launch process,
  which is still a stub.
- **Common Controls v6 in the Flutter runner:** add the standard
  `Microsoft.Windows.Common-Controls` 6.0.0.0 dependency to
  `flutter/windows/runner/runner.exe.manifest`. It is the smallest remedy for
  a host we own, and upstream rarely touches the file. It applies
  process-wide, so it also gives ordinary Flutter-hosted native controls v6.
  D5 therefore smoke-tests the ordinary build too.
- **Alternative not taken:** a DLL manifest (resource ID 2) on
  `librustdesk.dll`, with an explicit activation context at the window's
  entry points. That scope is narrower, but the remedy is more complex.

### D4. Window behavior

**Thread and ownership**
- One unowned, non-topmost dialog runs on its own thread.
- Flutter never blocks on it or joins its thread.
- Blocking Provider work stays on the existing sign-in worker, never on the
  dialog thread.

**Opening**

A process-wide slot moves through `Closed`, `Opening(attempt)` and
`Open(handle, attempt)`.

- `open()` reserves `Opening` with a new attempt under the slot's lock
  before it starts the dialog thread. At most one dialog thread therefore
  exists.
- `TDN_CREATED` sets `Open`.
- Only the attempt that owns the slot can return it to `Closed`. That happens
  at `TDN_DESTROYED`, on creation failure, and if the thread cannot start.
- Each attempt records its own outcome, created or failed with a detail, once
  and permanently. A caller waits up to 2 seconds on the outcome of the
  attempt it started or joined, never on whatever the shared slot holds
  later. So a waiter still learns its attempt's result after that window has
  closed and a new attempt has started.
- A second caller that arrives during `Opening` joins the same attempt. The
  FFI call is non-sync, so the wait is never on Flutter's UI thread.

`open()` returns one of these results:

| Result | Meaning |
|---|---|
| `opened` | The window was created, even if it has since closed. |
| `opening` | Still pending after 2 seconds. This is not a failure. A late `TDN_CREATED` simply shows the window, and a retry joins the pending slot, so a late callback cannot produce a duplicate. |
| `focused` | The window was already `Open` and `SetForegroundWindow` succeeded. A minimized window is restored first. |
| `already_open` | The window is `Open`, but Windows denied foreground activation. The button shows no error. |
| `failed: <detail>` | Creation failed or the thread could not start. |

The slot state machine is platform-neutral, lives in
`quick_support_setup_view.rs`, and is unit-tested on Linux:
- concurrent opens
- a delayed creation after the wait expires, followed by a retry
- creation failure
- close and reopen
- a waiter that resumes only after its attempt has opened and closed and a
  new attempt has started
- a waiter that resumes only after its failed attempt has been replaced
- a stale close from an old attempt leaving a newer attempt's slot intact

**Buttons**
- Sign in, Sign out, Enroll this workstation, and Copy technician ID.
- These return `S_FALSE`, so the window stays open, and the result returned
  by the service is applied immediately.
- Close, Escape and the title-bar X close the window only.

**State shown and button rules**
- Initial state is applied at `TDN_CREATED`.
- The timer polls `status()` about every 500 ms and repaints only on change.
- No progress bar: a marquee bar cannot be removed once shown. While signing
  in, the text says the sign-in is waiting for the browser.

| State | Sign in | Sign out | Enroll | Copy ID |
|---|---|---|---|---|
| `unavailable` | off | off | off | off |
| `signed_out` | on | off | off | off |
| `signing_in` | off | on (cancels) | off | off |
| `signed_in` | off | on | on | on |
| `enrolling` | off | on | off | on |
| `enrolled` | off | on | off | on |

- The technician ID appears while signed in, enrolling or enrolled.
- The enrolled state shows the SHA-256 fingerprint verified against the Provider
  receipt for this workstation.

**Closing and reopening**
- Closing the dialog leaves process-owned sign-in or enrollment running. The
  next open reads its current state.
- Signing out detaches the current host and clears its displayed identity and
  fingerprint. A late response cannot update a new session. An enrollment POST
  already sent can still finish server-side.

**Workstation enrollment**
- An explicit Enroll click uses the authenticated Provider session. It opens or
  creates the owner-only `MTG-QuickSupport-Workstation` directory under Windows
  Local AppData. It generates a key only when the qualified key file is absent.
  Storage denial, corruption and uncertain writes fail closed.
- The setup service retains one request ID per login, including when the dialog
  is closed and reopened. A retry in that login uses the same ID, and sign-out
  discards it. The bounded Provider request runs on a worker and shows
  enrollment success only after a matching receipt.
- The setup status is local evidence. The issuer must independently verify the
  active registration before authorizing a receiver session.

**Text, copying and accessibility**
- Labels use the existing translation keys through `crate::lang::translate`,
  as the Dart page does today.
- Copy technician ID uses the `arboard` clipboard dependency that is already
  present. TaskDialog text is not selectable, so this replaces the Dart page's
  selectable text.

### D5. Code layout, Flutter seam and verification

**Rust**
- **`src/quick_support_setup_view.rs`** (feature `quick-support-child`,
  platform-neutral): pure functions mapping the setup status JSON to a view
  model, and button actions to the next request-ID state. Its tests run in
  the existing Linux CI step `cargo test --lib --features quick-support-child
  quick_support_` (`.github/workflows/ci.yml`).
- **`src/platform/quick_support_setup_window.rs`**
  (`cfg(windows)` and `quick-support-child`): only the TaskDialog adapter.

**FFI** (`src/flutter_ffi.rs`)
- Replace the four `quick_support_setup_*` functions with
  `quick_support_setup_available() -> SyncReturn<bool>` and
  `quick_support_setup_open() -> String`.
- `available` is true only on Windows builds with `quick-support-child`. It
  does not depend on release pins: a pinned-out build still opens the window,
  which shows the existing `unavailable` explanation.
- On feature-off builds, non-Windows platforms, and Web, it is false and the
  setup button is hidden. The Web counterpart is hand-written in
  `flutter/lib/web/bridge.dart`, following the repository's bridge rules.

**Dart**
- Delete the setup page, its 3 helpers and its 2 tests.
- Add a small `QuickSupportSetupButton` widget that takes injected
  `available` and `open` callbacks. It renders nothing when unavailable and
  shows `failed` details in a dialog. A widget test covers it.
- The main window title bar places the button beside Settings through
  `desktop_tab_page.dart`.

**Verification**
- **Linux CI:** view-model and action-transition tests, covering:
  - every state, and unknown or malformed JSON failing closed
  - the identity hidden outside `signed_in`
  - request-ID reuse within a context and reset across contexts
  - button rules
  - the open-slot state machine
  - **Stale sign-in completion:** the setup worker's completion step is moved
    into a function. A new test delivers a late completion from a replaced
    host and checks that it cannot restore a signed-in state or identity. The
    existing test only proves the host was replaced.
- **Windows build lane** (`.github/workflows/flutter-build.yml`): the
  existing feature-enabled step compiles the real window module. The ordinary
  `build.py` step that follows rebuilds `librustdesk.dll` without the feature,
  so the lane stages each DLL explicitly:
  - **Staging:**
    1. Copy the feature-enabled `librustdesk.dll` aside before `build.py`
       runs.
    2. After `build.py`, copy the built Flutter runner bundle into two
       isolated directories: `feature/` with the saved DLL, and `ordinary/`
       with the DLL `build.py` produced.
    3. Record each DLL's SHA-256.
  - **Checks on each staged pair, run from its own directory:**
    - `dumpbin /imports` on the DLL: the feature DLL is expected to import
      `comctl32.dll!TaskDialogIndirect`.
    - The runner's embedded manifest, extracted with `mt.exe`.
    - `rustdesk.exe --version`, which exits 0 only if the runner loaded that
      DLL.
  - **Controlled comparison:** after the manifest commit, a probe commit
    temporarily removed the dependency and the next commit restored it. Each
    was built in Full Flutter CI with the feature DLL code unchanged, so only
    the manifest differed, and both logs were kept. A loading feature pair
    without the dependency would have disproved the loader prediction and
    dropped the manifest change; the result below shows it did not load.
- **Static check:** `quick-support-primitives.yml` adds the runner manifest
  to its path filters, plus a script that reports whether the source manifest
  declares the dependency.
  - It ran report-only until the controlled comparison decided; it is now
    enforcing, and the staged load check requires both pairs to declare the
    dependency and load.
- **Comparison result (2026-12-03):** the loader prediction held.
  - Removal probe, without the dependency
    ([run 47026603314](https://github.com/MTG-Thomas/rustdesk/actions/runs/47026603314),
    `551a07b`): the feature pair's `rustdesk.exe --version` exited 1 with
    `Failed to load librustdesk.dll`; the ordinary pair loaded (`1.5.3`).
  - Restored, with it
    ([run 47026653111](https://github.com/MTG-Thomas/rustdesk/actions/runs/47026653111),
    `fe66621`): both pairs loaded (`1.5.3`).
  - In both runs only the feature DLL imported `TaskDialogIndirect`.
- **Owner device check on Windows 10/11:**
  - **Ordinary build:** launch the main window and use basic native controls
    (settings, a file dialog), because the manifest change is process-wide
    and `--version` exits before any window exists.
  - repeat and concurrent open, focus, and denied activation
  - Close and Escape during sign-in
  - sign-out during sign-in
  - enroll refusal
  - Copy ID
  - Narrator announcing status changes once
  - focus when the active button becomes disabled
  - high contrast
  - moving between monitors with different DPI

  Pinned-out builds cover the unavailable path. A successful browser sign-in
  needs a named, owner-approved test Provider configuration.

## Slices

1. **This change:** D2–D5 for technician setup, plus the runner manifest
   fix.
2. **Later:** receiver waiting and error notices, once receiver hosting
   lands.
3. **Later:** technician connect flow, after a grant design exists.

## Non-goals

- Replacing any upstream Flutter screen.
- macOS, Linux, mobile or web Quick Support UI.
- Changing consent or Stop behavior, receiver hosting, enrollment wiring,
  feature linkage, or any security policy.
