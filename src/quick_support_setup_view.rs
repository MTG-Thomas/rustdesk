//! Platform-neutral view model for the native Quick Support setup window.
//! It is display state only, never authorization: `quick_support_setup` and
//! the Provider remain the authority for sign-in and enrollment.

use serde_json::Value;
use std::{
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::Duration,
};

/// Shown when the status cannot be trusted; mirrors the setup service's text.
pub(crate) const UNTRUSTED_STATUS: &str = "setup state is unavailable";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Unavailable,
    SignedOut,
    SigningIn,
    SignedIn,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct View {
    pub state: State,
    pub detail: String,
    /// Present only while signed in.
    pub technician_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Buttons {
    pub sign_in: bool,
    pub sign_out: bool,
    pub enroll: bool,
    pub copy_id: bool,
}

impl View {
    fn unavailable() -> Self {
        Self {
            state: State::Unavailable,
            detail: UNTRUSTED_STATUS.into(),
            technician_id: None,
        }
    }

    /// Accepts only the states the setup service produces. Anything malformed
    /// or unexpected, including a signed-in status without an identity,
    /// degrades to unavailable. Identity is dropped outside `signed_in`.
    pub(crate) fn parse(status: &str) -> Self {
        let Ok(Value::Object(value)) = serde_json::from_str::<Value>(status) else {
            return Self::unavailable();
        };
        let state = match value.get("state").and_then(Value::as_str) {
            Some("unavailable") => State::Unavailable,
            Some("signed_out") => State::SignedOut,
            Some("signing_in") => State::SigningIn,
            Some("signed_in") => State::SignedIn,
            _ => return Self::unavailable(),
        };
        let detail = match value.get("detail").and_then(Value::as_str) {
            Some(detail) if !detail.trim().is_empty() => detail.to_owned(),
            _ => return Self::unavailable(),
        };
        let technician_id = match state {
            State::SignedIn => match value.get("technician_id").and_then(Value::as_str) {
                Some(id) if !id.is_empty() => Some(id.to_owned()),
                _ => return Self::unavailable(),
            },
            _ => None,
        };
        Self {
            state,
            detail,
            technician_id,
        }
    }

    pub(crate) fn buttons(&self) -> Buttons {
        Buttons {
            sign_in: self.state == State::SignedOut,
            // Sign out also cancels an in-flight sign-in.
            sign_out: matches!(self.state, State::SigningIn | State::SignedIn),
            enroll: self.state == State::SignedIn,
            copy_id: self.state == State::SignedIn,
        }
    }
}

/// The enrollment request id for one login context. It is reused for retries
/// while the same technician stays signed in, and discarded on sign-out, a new
/// sign-in or an identity change, so an id never crosses identities.
#[derive(Debug, Default)]
pub(crate) struct EnrollRequest {
    technician_id: Option<String>,
    request_id: Option<String>,
}

impl EnrollRequest {
    /// Call with every applied status.
    pub(crate) fn observe(&mut self, view: &View) {
        if view.technician_id != self.technician_id {
            self.technician_id = view.technician_id.clone();
            self.request_id = None;
        }
    }

    /// Call before a sign-in or sign-out action.
    pub(crate) fn reset(&mut self) {
        self.technician_id = None;
        self.request_id = None;
    }

    /// The id to send with an Enroll click, or `None` when not signed in.
    pub(crate) fn id(&mut self, view: &View, new_id: impl FnOnce() -> String) -> Option<String> {
        self.observe(view);
        if view.state != State::SignedIn {
            return None;
        }
        Some(self.request_id.get_or_insert_with(new_id).clone())
    }
}

/// What an `open()` call reports to Flutter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OpenResult {
    /// The caller's attempt created the window (it may have closed since).
    Opened,
    /// The caller's attempt is still pending; it is not a failure.
    Opening,
    /// An open window was brought to the foreground.
    Focused,
    /// A window is open but Windows denied foreground activation.
    AlreadyOpen,
    Failed(String),
}

impl OpenResult {
    pub(crate) fn to_json(&self) -> String {
        let (result, detail) = match self {
            Self::Opened => ("opened", ""),
            Self::Opening => ("opening", ""),
            Self::Focused => ("focused", ""),
            Self::AlreadyOpen => ("already_open", ""),
            Self::Failed(detail) => ("failed", detail.as_str()),
        };
        serde_json::json!({ "result": result, "detail": detail }).to_string()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Created,
    Failed(String),
}

/// One opening attempt. Its outcome is recorded once and kept, so a waiter
/// learns its own attempt's result even after that window closed and a newer
/// attempt took the slot.
#[derive(Debug, Default)]
pub(crate) struct Attempt {
    outcome: Mutex<Option<Outcome>>,
    ready: Condvar,
}

impl Attempt {
    fn finish(&self, outcome: Outcome) {
        let mut slot = lock(&self.outcome);
        if slot.is_none() {
            *slot = Some(outcome);
            self.ready.notify_all();
        }
    }

    /// The attempt's outcome, waiting at most `timeout` for it.
    pub(crate) fn wait(&self, timeout: Duration) -> OpenResult {
        let slot = lock(&self.outcome);
        let (slot, _) = self
            .ready
            .wait_timeout_while(slot, timeout, |outcome| outcome.is_none())
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match &*slot {
            Some(Outcome::Created) => OpenResult::Opened,
            Some(Outcome::Failed(detail)) => OpenResult::Failed(detail.clone()),
            None => OpenResult::Opening,
        }
    }
}

enum Slot<H> {
    Closed,
    Opening(Arc<Attempt>),
    Open(H, Arc<Attempt>),
}

/// What `begin` asks the caller to do.
pub(crate) enum Begin<H> {
    /// Start the dialog thread for this new attempt.
    Start(Arc<Attempt>),
    /// Another caller already started this attempt; wait on it.
    Join(Arc<Attempt>),
    /// A window is open; activate it.
    Existing(H),
}

/// Process-wide single-window slot. Only the attempt that owns the slot can
/// change it, so a stale callback from an older attempt is ignored.
pub(crate) struct OpenSlot<H> {
    slot: Mutex<Slot<H>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl<H: Copy> OpenSlot<H> {
    pub(crate) const fn new() -> Self {
        Self {
            slot: Mutex::new(Slot::Closed),
        }
    }

    /// Reserves the slot before any thread starts, so at most one dialog
    /// thread exists and concurrent callers join the pending attempt.
    pub(crate) fn begin(&self) -> Begin<H> {
        let mut slot = lock(&self.slot);
        match &*slot {
            Slot::Open(handle, _) => Begin::Existing(*handle),
            Slot::Opening(attempt) => Begin::Join(attempt.clone()),
            Slot::Closed => {
                let attempt = Arc::new(Attempt::default());
                *slot = Slot::Opening(attempt.clone());
                Begin::Start(attempt)
            }
        }
    }

    fn owns(slot: &Slot<H>, attempt: &Arc<Attempt>) -> bool {
        match slot {
            Slot::Opening(owner) | Slot::Open(_, owner) => Arc::ptr_eq(owner, attempt),
            Slot::Closed => false,
        }
    }

    /// The attempt's window exists. Only an owning `Opening` attempt moves to
    /// `Open` and reports success; a late callback after close or failure
    /// changes nothing. Outcomes are published under the slot lock, so the
    /// slot and the outcome can never disagree.
    pub(crate) fn created(&self, attempt: &Arc<Attempt>, handle: H) {
        let mut slot = lock(&self.slot);
        if matches!(&*slot, Slot::Opening(owner) if Arc::ptr_eq(owner, attempt)) {
            *slot = Slot::Open(handle, attempt.clone());
            attempt.finish(Outcome::Created);
        }
    }

    /// The attempt's window closed, or its thread ended for any reason.
    pub(crate) fn closed(&self, attempt: &Arc<Attempt>) {
        self.end(attempt, "the window closed before it opened".into());
    }

    /// The attempt could not create its window.
    pub(crate) fn failed(&self, attempt: &Arc<Attempt>, detail: String) {
        self.end(attempt, detail);
    }

    fn end(&self, attempt: &Arc<Attempt>, detail: String) {
        let mut slot = lock(&self.slot);
        if Self::owns(&slot, attempt) {
            *slot = Slot::Closed;
        }
        // A no-op when the attempt already reported success.
        attempt.finish(Outcome::Failed(detail));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TECH: &str = "33333333-3333-4333-8333-333333333333";
    const OTHER: &str = "44444444-4444-4444-8444-444444444444";

    fn status(state: &str, detail: &str, technician: Option<&str>) -> String {
        serde_json::json!({
            "state": state,
            "detail": detail,
            "technician_id": technician,
            "fingerprint": null,
        })
        .to_string()
    }

    #[test]
    fn every_service_state_parses_with_identity_only_when_signed_in() {
        for (raw, state) in [
            ("unavailable", State::Unavailable),
            ("signed_out", State::SignedOut),
            ("signing_in", State::SigningIn),
        ] {
            let view = View::parse(&status(raw, "detail", Some(TECH)));
            assert_eq!(view.state, state);
            assert_eq!(view.technician_id, None);
            assert_eq!(view.detail, "detail");
        }
        let view = View::parse(&status("signed_in", "signed in", Some(TECH)));
        assert_eq!(view.state, State::SignedIn);
        assert_eq!(view.technician_id.as_deref(), Some(TECH));
    }

    #[test]
    fn untrusted_status_fails_closed() {
        for raw in [
            String::new(),
            "not json".into(),
            "[]".into(),
            r#"{"state":"enrolled","detail":"x","technician_id":"t"}"#.into(),
            r#"{"state":"signed_out"}"#.into(),
            status("signed_out", "  ", None),
            status("signed_in", "signed in", None),
            status("signed_in", "signed in", Some("")),
            r#"{"state":7,"detail":"x"}"#.into(),
        ] {
            assert_eq!(View::parse(&raw), View::unavailable(), "{raw}");
        }
    }

    #[test]
    fn the_real_service_unavailable_status_parses() {
        let raw = r#"{"state":"unavailable","detail":"release configuration and issuer deployment are not installed","technician_id":null,"fingerprint":null}"#;
        let view = View::parse(raw);
        assert_eq!(view.state, State::Unavailable);
        assert!(view.detail.contains("release configuration"));
    }

    #[test]
    fn buttons_follow_the_state_table() {
        let off = Buttons {
            sign_in: false,
            sign_out: false,
            enroll: false,
            copy_id: false,
        };
        let view = |state, id: Option<&str>| View {
            state,
            detail: "d".into(),
            technician_id: id.map(str::to_owned),
        };
        assert_eq!(view(State::Unavailable, None).buttons(), off);
        assert_eq!(
            view(State::SignedOut, None).buttons(),
            Buttons {
                sign_in: true,
                ..off
            }
        );
        assert_eq!(
            view(State::SigningIn, None).buttons(),
            Buttons {
                sign_out: true,
                ..off
            }
        );
        assert_eq!(
            view(State::SignedIn, Some(TECH)).buttons(),
            Buttons {
                sign_in: false,
                sign_out: true,
                enroll: true,
                copy_id: true,
            }
        );
    }

    #[test]
    fn enroll_request_id_is_reused_within_one_login_context_only() {
        let signed_in = |id: &str| View::parse(&status("signed_in", "signed in", Some(id)));
        let mut counter = 0;
        let mut next = || {
            counter += 1;
            format!("req-{counter}")
        };
        let mut request = EnrollRequest::default();

        assert_eq!(
            request.id(&View::parse(&status("signed_out", "x", None)), &mut next),
            None
        );
        let first = request.id(&signed_in(TECH), &mut next);
        assert_eq!(first.as_deref(), Some("req-1"));
        // A retry for the same technician reuses the id.
        assert_eq!(request.id(&signed_in(TECH), &mut next), first);

        // A different identity never inherits it.
        assert_eq!(
            request.id(&signed_in(OTHER), &mut next).as_deref(),
            Some("req-2")
        );

        // Observing a sign-out discards it, so signing back in starts fresh.
        request.observe(&View::parse(&status("signed_out", "x", None)));
        assert_eq!(
            request.id(&signed_in(OTHER), &mut next).as_deref(),
            Some("req-3")
        );

        // An explicit sign-in or sign-out action discards it too.
        request.reset();
        assert_eq!(
            request.id(&signed_in(OTHER), &mut next).as_deref(),
            Some("req-4")
        );
    }

    const NOW: Duration = Duration::ZERO;

    fn start(slot: &OpenSlot<u32>) -> Arc<Attempt> {
        match slot.begin() {
            Begin::Start(attempt) => attempt,
            _ => panic!("expected a new attempt"),
        }
    }

    #[test]
    fn concurrent_opens_start_exactly_one_attempt() {
        let slot = Arc::new(OpenSlot::<u32>::new());
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let slot = slot.clone();
                std::thread::spawn(move || matches!(slot.begin(), Begin::Start(_)))
            })
            .collect();
        let started = handles
            .into_iter()
            .filter_map(|handle| handle.join().ok())
            .filter(|started| *started)
            .count();
        assert_eq!(started, 1);
    }

    #[test]
    fn a_joiner_shares_the_attempt_and_an_open_window_is_reused() {
        let slot = OpenSlot::new();
        let first = start(&slot);
        let Begin::Join(joined) = slot.begin() else {
            panic!("expected to join the pending attempt");
        };
        assert!(Arc::ptr_eq(&first, &joined));
        slot.created(&first, 7);
        assert_eq!(joined.wait(NOW), OpenResult::Opened);
        assert!(matches!(slot.begin(), Begin::Existing(7)));
    }

    #[test]
    fn a_late_creation_after_the_wait_expires_never_duplicates() {
        let slot = OpenSlot::new();
        let attempt = start(&slot);
        assert_eq!(attempt.wait(Duration::from_millis(10)), OpenResult::Opening);
        // A retry joins the pending attempt instead of starting a thread.
        assert!(matches!(slot.begin(), Begin::Join(_)));
        slot.created(&attempt, 3);
        assert!(matches!(slot.begin(), Begin::Existing(3)));
    }

    #[test]
    fn a_waiter_keeps_its_attempts_result_after_close_and_a_new_attempt() {
        let slot = OpenSlot::new();
        let first = start(&slot);
        slot.created(&first, 1);
        slot.closed(&first);
        let second = start(&slot);
        // The first waiter resumes only now; it still sees its own success.
        assert_eq!(first.wait(NOW), OpenResult::Opened);
        assert_eq!(second.wait(NOW), OpenResult::Opening);
        slot.failed(&second, "no window".into());
        assert_eq!(first.wait(NOW), OpenResult::Opened);
        assert_eq!(second.wait(NOW), OpenResult::Failed("no window".into()));
    }

    #[test]
    fn a_waiter_keeps_its_failure_after_the_attempt_is_replaced() {
        let slot = OpenSlot::new();
        let failed = start(&slot);
        slot.failed(&failed, "creation failed".into());
        let replacement = start(&slot);
        slot.created(&replacement, 2);
        assert_eq!(
            failed.wait(NOW),
            OpenResult::Failed("creation failed".into())
        );
        assert_eq!(replacement.wait(NOW), OpenResult::Opened);
    }

    #[test]
    fn stale_callbacks_from_an_old_attempt_leave_the_new_slot_intact() {
        let slot = OpenSlot::new();
        let old = start(&slot);
        slot.failed(&old, "gone".into());
        let current = start(&slot);
        slot.created(&current, 9);
        slot.closed(&old);
        slot.created(&old, 4);
        assert!(matches!(slot.begin(), Begin::Existing(9)));
        slot.closed(&current);
        assert!(matches!(slot.begin(), Begin::Start(_)));
    }

    #[test]
    fn a_window_that_closes_before_creation_reports_failure_and_frees_the_slot() {
        let slot = OpenSlot::<u32>::new();
        let attempt = start(&slot);
        slot.closed(&attempt);
        assert!(matches!(attempt.wait(NOW), OpenResult::Failed(_)));
        assert!(matches!(slot.begin(), Begin::Start(_)));
    }

    #[test]
    fn created_then_closed_reports_success_and_frees_the_slot() {
        let slot = OpenSlot::new();
        let attempt = start(&slot);
        slot.created(&attempt, 5);
        slot.closed(&attempt);
        assert_eq!(attempt.wait(NOW), OpenResult::Opened);
        assert!(matches!(slot.begin(), Begin::Start(_)));
    }

    #[test]
    fn a_late_creation_after_close_never_reports_success_or_reopens() {
        let slot = OpenSlot::new();
        let attempt = start(&slot);
        slot.closed(&attempt);
        slot.created(&attempt, 5);
        assert!(matches!(attempt.wait(NOW), OpenResult::Failed(_)));
        assert!(matches!(slot.begin(), Begin::Start(_)));
    }

    #[test]
    fn open_results_serialize_for_flutter() {
        let parse = |result: OpenResult| {
            serde_json::from_str::<Value>(&result.to_json()).unwrap_or_default()
        };
        assert_eq!(
            parse(OpenResult::Failed("x".into())),
            serde_json::json!({"result": "failed", "detail": "x"})
        );
        assert_eq!(
            parse(OpenResult::AlreadyOpen),
            serde_json::json!({"result": "already_open", "detail": ""})
        );
    }
}
