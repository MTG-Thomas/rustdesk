//! Native Windows window for technician Quick Support setup. The window only
//! drives the in-process `quick_support_setup` service; the Provider token
//! never leaves that service. See docs/quick-support-native-ui.md.

use crate::{
    quick_support_setup,
    quick_support_setup_view::{Attempt, Begin, EnrollRequest, OpenResult, OpenSlot, State, View},
};
use std::{
    cell::RefCell,
    sync::Arc,
    time::{Duration, Instant},
};
use windows::{
    core::{HRESULT, PCWSTR},
    Win32::{
        Foundation::{HWND, LPARAM, S_FALSE, S_OK, WPARAM},
        UI::{
            Controls::{
                TaskDialogIndirect, TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TASKDIALOG_ELEMENTS,
                TASKDIALOG_NOTIFICATIONS, TDCBF_CLOSE_BUTTON, TDE_CONTENT, TDE_MAIN_INSTRUCTION,
                TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER, TDF_CAN_BE_MINIMIZED,
                TDM_ENABLE_BUTTON, TDM_SET_ELEMENT_TEXT, TDN_BUTTON_CLICKED, TDN_CREATED,
                TDN_DESTROYED, TDN_TIMER,
            },
            WindowsAndMessaging::{
                IsIconic, SendMessageW, SetForegroundWindow, ShowWindowAsync, SW_RESTORE,
            },
        },
    },
};

const SIGN_IN: i32 = 1101;
const SIGN_OUT: i32 = 1102;
const ENROLL: i32 = 1103;
const COPY_ID: i32 = 1104;
const OPEN_WAIT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(500);

/// The handle is stored as an integer because `HWND` is not `Send`.
static SLOT: OpenSlot<isize> = OpenSlot::new();

/// Opens the setup window, or brings an existing one forward. Never blocks
/// longer than `OPEN_WAIT`; callers must not run it on a UI thread.
pub(crate) fn open() -> String {
    let attempt = match SLOT.begin() {
        Begin::Existing(handle) => return activate(handle).to_json(),
        Begin::Join(attempt) => attempt,
        Begin::Start(attempt) => {
            let worker = attempt.clone();
            let started = std::thread::Builder::new()
                .name("quick-support-setup".into())
                .spawn(move || run(worker));
            if let Err(err) = started {
                SLOT.failed(
                    &attempt,
                    format!("could not start the window thread: {err}"),
                );
            }
            attempt
        }
    };
    attempt.wait(OPEN_WAIT).to_json()
}

fn activate(handle: isize) -> OpenResult {
    let window = HWND(handle as *mut _);
    unsafe {
        // Async: the dialog thread restores it, so this caller never blocks.
        if IsIconic(window).as_bool() {
            let _ = ShowWindowAsync(window, SW_RESTORE);
        }
        if SetForegroundWindow(window).as_bool() {
            OpenResult::Focused
        } else {
            OpenResult::AlreadyOpen
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn tr(name: &str) -> String {
    crate::lang::translate(name.to_owned())
}

/// Mutable window state, only ever touched on the dialog thread.
struct Window {
    attempt: Arc<Attempt>,
    view: View,
    request: EnrollRequest,
    last_poll: Instant,
    note: Option<String>,
}

fn state_label(state: State) -> String {
    tr(match state {
        State::Unavailable => "Unavailable",
        State::SignedOut => "Signed out",
        State::SigningIn => "Signing in",
        State::SignedIn => "Signed in",
    })
}

fn content(view: &View, note: Option<&str>) -> String {
    let mut text = view.detail.clone();
    if let Some(id) = &view.technician_id {
        text.push_str(&format!("\n\n{}: {id}", tr("Technician")));
    }
    if let Some(note) = note {
        text.push_str(&format!("\n\n{note}"));
    }
    text
}

fn set_text(window: HWND, element: TASKDIALOG_ELEMENTS, text: &str) {
    let text = wide(text);
    // SendMessage is synchronous, so `text` outlives its use.
    unsafe {
        SendMessageW(
            window,
            TDM_SET_ELEMENT_TEXT.0 as u32,
            Some(WPARAM(element.0 as usize)),
            Some(LPARAM(text.as_ptr() as isize)),
        )
    };
}

fn enable(window: HWND, button: i32, enabled: bool) {
    unsafe {
        SendMessageW(
            window,
            TDM_ENABLE_BUTTON.0 as u32,
            Some(WPARAM(button as usize)),
            Some(LPARAM(enabled as isize)),
        )
    };
}

fn paint(window: HWND, view: &View, note: Option<&str>) {
    set_text(window, TDE_MAIN_INSTRUCTION, &state_label(view.state));
    set_text(window, TDE_CONTENT, &content(view, note));
    let buttons = view.buttons();
    enable(window, SIGN_IN, buttons.sign_in);
    enable(window, SIGN_OUT, buttons.sign_out);
    enable(window, ENROLL, buttons.enroll);
    enable(window, COPY_ID, buttons.copy_id);
}

impl Window {
    /// Applies a service status; returns whether anything visible changed.
    fn apply(&mut self, status: &str, note: Option<String>) -> bool {
        let view = View::parse(status);
        self.request.observe(&view);
        let changed = view != self.view || note != self.note;
        self.view = view;
        self.note = note;
        changed
    }

    /// Handles a custom button and returns the status to show, if any.
    fn click(&mut self, button: i32) -> Option<(String, Option<String>)> {
        let allowed = self.view.buttons();
        match button {
            SIGN_IN if allowed.sign_in => {
                self.request.reset();
                Some((quick_support_setup::sign_in(), None))
            }
            SIGN_OUT if allowed.sign_out => {
                self.request.reset();
                Some((quick_support_setup::sign_out(), None))
            }
            ENROLL if allowed.enroll => {
                let id = self
                    .request
                    .id(&self.view, || uuid::Uuid::new_v4().to_string())?;
                Some((quick_support_setup::enroll(&id), None))
            }
            COPY_ID if allowed.copy_id => {
                let id = self.view.technician_id.clone()?;
                let copied = arboard::Clipboard::new()
                    .and_then(|mut clipboard| clipboard.set_text(id))
                    .is_ok();
                let note = tr(if copied {
                    "Technician ID copied"
                } else {
                    "Could not copy the technician ID"
                });
                Some((quick_support_setup::status(), Some(note)))
            }
            _ => None,
        }
    }
}

unsafe extern "system" fn callback(
    window: HWND,
    notification: TASKDIALOG_NOTIFICATIONS,
    wparam: WPARAM,
    _lparam: LPARAM,
    data: isize,
) -> HRESULT {
    if data == 0 {
        return S_OK;
    }
    // TaskDialogIndirect is synchronous and runs every callback on this
    // thread, so the borrowed state outlives each call. Borrows end before any
    // message is sent, in case a message re-enters this callback.
    let state = unsafe { &*(data as *const RefCell<Window>) };
    if notification == TDN_CREATED {
        let (attempt, view, note) = {
            let state = state.borrow();
            (
                state.attempt.clone(),
                state.view.clone(),
                state.note.clone(),
            )
        };
        paint(window, &view, note.as_deref());
        SLOT.created(&attempt, window.0 as isize);
    } else if notification == TDN_DESTROYED {
        let attempt = state.borrow().attempt.clone();
        SLOT.closed(&attempt);
    } else if notification == TDN_TIMER {
        let due = state.borrow().last_poll.elapsed() >= POLL;
        if due {
            let status = quick_support_setup::status();
            let repaint = {
                let mut state = state.borrow_mut();
                state.last_poll = Instant::now();
                let note = state.note.clone();
                state
                    .apply(&status, note)
                    .then(|| (state.view.clone(), state.note.clone()))
            };
            if let Some((view, note)) = repaint {
                paint(window, &view, note.as_deref());
            }
        }
    } else if notification == TDN_BUTTON_CLICKED {
        let button = wparam.0 as i32;
        if !matches!(button, SIGN_IN | SIGN_OUT | ENROLL | COPY_ID) {
            // Close, Escape or the title-bar button: close the window only.
            return S_OK;
        }
        let action = state.borrow_mut().click(button);
        if let Some((status, note)) = action {
            let repaint = {
                let mut state = state.borrow_mut();
                state.last_poll = Instant::now();
                state.apply(&status, note);
                (state.view.clone(), state.note.clone())
            };
            paint(window, &repaint.0, repaint.1.as_deref());
        }
        // Keep the window open after an action.
        return S_FALSE;
    }
    S_OK
}

fn run(attempt: Arc<Attempt>) {
    let initial = quick_support_setup::status();
    let mut window = Window {
        attempt: attempt.clone(),
        view: View::parse(&initial),
        request: EnrollRequest::default(),
        last_poll: Instant::now(),
        note: None,
    };
    window.request.observe(&window.view);
    let title = wide(&tr("Quick Support setup"));
    let instruction = wide(&state_label(window.view.state));
    let body = wide(&content(&window.view, None));
    let labels = [
        (SIGN_IN, wide(&tr("Sign in"))),
        (SIGN_OUT, wide(&tr("Sign out"))),
        (ENROLL, wide(&tr("Enroll this workstation"))),
        (COPY_ID, wide(&tr("Copy technician ID"))),
    ];
    let buttons: Vec<TASKDIALOG_BUTTON> = labels
        .iter()
        .map(|(id, label)| TASKDIALOG_BUTTON {
            nButtonID: *id,
            pszButtonText: PCWSTR(label.as_ptr()),
        })
        .collect();
    let state = RefCell::new(window);
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_CALLBACK_TIMER | TDF_CAN_BE_MINIMIZED,
        dwCommonButtons: TDCBF_CLOSE_BUTTON,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszMainInstruction: PCWSTR(instruction.as_ptr()),
        pszContent: PCWSTR(body.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        pfCallback: Some(callback),
        lpCallbackData: &state as *const RefCell<Window> as isize,
        ..Default::default()
    };
    let result = unsafe { TaskDialogIndirect(&config, None, None, None) };
    match result {
        // TDN_DESTROYED already released the slot; this is a no-op then.
        Ok(()) => SLOT.closed(&attempt),
        Err(err) => {
            hbb_common::log::warn!("Quick Support setup window failed: {err}");
            SLOT.failed(
                &attempt,
                format!("the setup window could not be created: {err}"),
            );
        }
    }
}
