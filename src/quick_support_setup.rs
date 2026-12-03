//! Native setup for the release-pinned Provider and protected workstation identity.

use crate::quick_support_provider_session::{open_system_browser, ProviderConfig, ProviderHost};
use quick_support_guard::Denied;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};

const UNAVAILABLE: &str = "the Quick Support Provider is not configured in this build";
const INVALID_RELEASE: &str = "the release configuration is invalid";

/// Provider origin and workflow id pinned at build time into the signed release
/// artifact, so they inherit its signature. There is no runtime, invitation,
/// registry or user-setting override: absent or invalid pins leave setup
/// `unavailable`. Both are public coordinates, not credentials.
const RELEASE_PROVIDER: Option<(&str, &str)> = match (
    option_env!("RUSTDESK_QUICK_SUPPORT_PROVIDER_ORIGIN"),
    option_env!("RUSTDESK_QUICK_SUPPORT_PROVIDER_WORKFLOW_ID"),
) {
    (Some(origin), Some(workflow_id)) => Some((origin, workflow_id)),
    _ => None,
};

type ReleasePins = Option<(&'static str, &'static str)>;
type SharedHost = Arc<Mutex<ProviderHost>>;

struct Setup {
    host: Option<SharedHost>,
    release: ReleasePins,
    technician_id: Option<String>,
    signing_in: bool,
    enrolling: bool,
    enrollment_request: Option<uuid::Uuid>,
    detail: String,
    fingerprint: Option<String>,
}

fn release_host(release: ReleasePins) -> Option<SharedHost> {
    let (origin, workflow_id) = release?;
    let config = ProviderConfig::new(origin, workflow_id).ok()?;
    Some(Arc::new(Mutex::new(ProviderHost::new(config))))
}

impl Setup {
    fn new() -> Self {
        Self {
            host: None,
            release: None,
            technician_id: None,
            signing_in: false,
            enrolling: false,
            enrollment_request: None,
            detail: UNAVAILABLE.into(),
            fingerprint: None,
        }
    }

    #[cfg(test)]
    fn with_host(host: ProviderHost) -> Self {
        Self {
            host: Some(Arc::new(Mutex::new(host))),
            release: None,
            technician_id: None,
            signing_in: false,
            enrolling: false,
            enrollment_request: None,
            detail: "signed out".into(),
            fingerprint: None,
        }
    }

    /// Setup from the release pins. Malformed pins are reported, never repaired.
    fn from_release(release: ReleasePins) -> Self {
        if release.is_none() {
            return Self::new();
        }
        match release_host(release) {
            Some(host) => Self {
                host: Some(host),
                release,
                technician_id: None,
                signing_in: false,
                enrolling: false,
                enrollment_request: None,
                detail: "signed out".into(),
                fingerprint: None,
            },
            None => Self {
                detail: INVALID_RELEASE.into(),
                ..Self::new()
            },
        }
    }

    fn state(&self) -> &'static str {
        if self.signing_in {
            return "signing_in";
        }
        if self.enrolling {
            return "enrolling";
        }
        match &self.host {
            Some(_) if self.fingerprint.is_some() => "enrolled",
            None => "unavailable",
            Some(_) if self.technician_id.is_some() => "signed_in",
            Some(_) => "signed_out",
        }
    }

    fn status_json(&self) -> String {
        let state = self.state();
        let body = json!({
            "state": state,
            "detail": self.detail,
            "technician_id": self.technician_id,
            "fingerprint": self.fingerprint,
        });
        body.to_string()
    }

    fn sign_in(&mut self) -> String {
        if self.signing_in || self.technician_id.is_some() {
            return self.status_json();
        }
        let Some(host) = self.host.clone() else {
            self.detail = UNAVAILABLE.into();
            return self.status_json();
        };
        self.signing_in = true;
        self.enrollment_request = None;
        self.technician_id = None;
        self.fingerprint = None;
        self.detail = "waiting for browser sign-in".into();
        let status = self.status_json();
        // Never hold the setup lock while the blocking browser flow runs.
        std::thread::spawn(move || {
            let (result, technician) = match host.lock() {
                Ok(mut host) => {
                    let result = host.login(open_system_browser);
                    let technician = host.technician_id().map(str::to_owned);
                    (result, technician)
                }
                Err(_) => (Err(Denied), None),
            };
            if let Ok(mut setup) = service().lock() {
                setup.complete_sign_in(&host, result.is_ok(), technician);
            }
        });
        status
    }

    /// Applies a finished sign-in. A completion from a host that has since
    /// been replaced (sign-out during sign-in) is ignored.
    fn complete_sign_in(&mut self, host: &SharedHost, succeeded: bool, technician: Option<String>) {
        if !self.is_current_host(host) {
            return;
        }
        self.signing_in = false;
        if succeeded && technician.is_some() {
            self.technician_id = technician;
            self.detail = "signed in".into();
        } else {
            self.technician_id = None;
            self.fingerprint = None;
            self.detail = "sign-in failed or was cancelled".into();
        }
    }

    fn is_current_host(&self, host: &SharedHost) -> bool {
        self.host
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, host))
    }

    fn sign_out(&mut self) -> String {
        if self.signing_in || self.enrolling {
            // Detach the worker's host without waiting for browser or HTTP I/O.
            // Detached operations cannot publish results into the new session.
            self.host = release_host(self.release);
        } else if let Some(host) = self.host.as_ref() {
            if let Ok(mut host) = host.lock() {
                host.logout();
            }
        }
        self.technician_id = None;
        self.detail = if self.host.is_some() {
            "signed out".into()
        } else {
            UNAVAILABLE.into()
        };
        self.fingerprint = None;
        self.signing_in = false;
        self.enrolling = false;
        self.enrollment_request = None;
        self.status_json()
    }

    fn begin_enrollment(&mut self) -> Option<(SharedHost, uuid::Uuid)> {
        if self.state() != "signed_in" {
            return None;
        }
        let host = self.host.clone()?;
        let request = *self
            .enrollment_request
            .get_or_insert_with(uuid::Uuid::new_v4);
        self.enrolling = true;
        self.detail = "enrolling this workstation".into();
        Some((host, request))
    }

    fn complete_enrollment(&mut self, host: &SharedHost, result: Result<String, &'static str>) {
        if !self.enrolling || !self.is_current_host(host) {
            return;
        }
        self.enrolling = false;
        match result {
            Ok(fingerprint) => {
                self.fingerprint = Some(fingerprint);
                self.detail = "this workstation is enrolled".into();
            }
            Err(detail) => self.detail = detail.into(),
        }
    }
}

static SETUP: OnceLock<Mutex<Setup>> = OnceLock::new();

fn service() -> &'static Mutex<Setup> {
    SETUP.get_or_init(|| Mutex::new(Setup::from_release(RELEASE_PROVIDER)))
}

pub(crate) fn status() -> String {
    match service().lock() {
        Ok(setup) => setup.status_json(),
        Err(_) => unavailable("setup state is unavailable"),
    }
}

pub(crate) fn sign_in() -> String {
    match service().lock() {
        Ok(mut setup) => setup.sign_in(),
        Err(_) => unavailable("setup state is unavailable"),
    }
}

pub(crate) fn sign_out() -> String {
    match service().lock() {
        Ok(mut setup) => setup.sign_out(),
        Err(_) => unavailable("setup state is unavailable"),
    }
}

#[cfg(windows)]
pub(crate) fn enroll() -> String {
    let Ok(mut setup) = service().lock() else {
        return unavailable("setup state is unavailable");
    };
    if let Some((host, request)) = setup.begin_enrollment() {
        let worker_host = host.clone();
        let started = std::thread::Builder::new().spawn(move || {
            let result = enroll_on_worker(&worker_host, request);
            if let Ok(mut setup) = service().lock() {
                setup.complete_enrollment(&worker_host, result);
            }
        });
        if started.is_err() {
            setup.complete_enrollment(&host, Err("enrollment could not start"));
        }
    }
    setup.status_json()
}

#[cfg(windows)]
fn enroll_on_worker(host: &SharedHost, request: uuid::Uuid) -> Result<String, &'static str> {
    use crate::{
        quick_support_child::windows_parent::profile::workstation_store::WorkstationStore,
        quick_support_key_store::initialize_explicitly,
    };
    use hbb_common::rand::{rngs::OsRng, RngCore as _};
    use windows::Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath, KF_FLAG_DEFAULT},
    };

    const SESSION: &str = "sign in again before enrolling";
    const STORAGE: &str = "the protected workstation key could not be opened or saved";
    let session_is_current = || {
        service()
            .lock()
            .is_ok_and(|setup| setup.enrolling && setup.is_current_host(host))
    };
    let provider = host.lock().map_err(|_| SESSION)?;
    if provider.technician_id().is_none() || !session_is_current() {
        return Err(SESSION);
    }

    let runtime = hbb_common::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "enrollment could not start")?;
    let directory = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None) }
        .map_err(|_| STORAGE)?;
    let path = unsafe { directory.to_string() };
    unsafe { CoTaskMemFree(Some(directory.0.cast())) };
    let root =
        std::path::PathBuf::from(path.map_err(|_| STORAGE)?).join("MTG-QuickSupport-Workstation");
    let mut store = WorkstationStore::open_or_create(&root).map_err(|_| STORAGE)?;
    if !session_is_current() {
        return Err(SESSION);
    }
    initialize_explicitly(&mut store, || {
        let mut seed = [0; 32];
        OsRng
            .try_fill_bytes(&mut seed)
            .map_err(std::io::Error::other)?;
        Ok(seed)
    })
    .map_err(|_| STORAGE)?;

    runtime
        .block_on(provider.enroll_existing(&mut store, &request.to_string(), session_is_current))
        .map(|workstation| workstation.fingerprint())
        .map_err(|_| "enrollment could not be confirmed")
}

fn unavailable(detail: &str) -> String {
    json!({
        "state": "unavailable",
        "detail": detail,
        "technician_id": Value::Null,
        "fingerprint": Value::Null,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKFLOW: &str = "ed5ebe1c-9326-5863-bccc-c79f3d9f7c38";

    fn host() -> ProviderHost {
        ProviderHost::new(ProviderConfig::new("https://provider.example.test", WORKFLOW).unwrap())
    }

    fn state(status: &str) -> (String, String) {
        let value: Value = serde_json::from_str(status).unwrap();
        (
            value["state"].as_str().unwrap().into(),
            value["detail"].as_str().unwrap().into(),
        )
    }

    #[test]
    fn fresh_setup_reports_unavailable_without_identity() {
        let value: Value = serde_json::from_str(&Setup::new().status_json()).unwrap();
        assert_eq!(value["state"], "unavailable");
        assert!(value["technician_id"].is_null());
        assert!(value["fingerprint"].is_null());
        assert!(!value.to_string().contains("Bearer"));
    }

    #[test]
    fn installed_configuration_is_signed_out_until_a_login_completes() {
        let setup = Setup::with_host(host());
        assert_eq!(state(&setup.status_json()).0, "signed_out");
        assert_eq!(state(&Setup::new().sign_in()).0, "unavailable");
    }

    #[test]
    fn repeated_sign_in_while_running_does_not_admit_another_worker() {
        let mut setup = Setup::with_host(host());
        setup.signing_in = true;
        let status = setup.sign_in();
        assert_eq!(state(&status).0, "signing_in");
        assert_eq!(state(&status).1, "signed out");
    }

    #[test]
    fn in_flight_sign_in_is_reported_and_logout_clears_it() {
        let mut setup = Setup::with_host(host());
        setup.signing_in = true;
        let value: Value = serde_json::from_str(&setup.status_json()).unwrap();
        assert_eq!(value["state"], "signing_in");
        assert!(value["technician_id"].is_null());
        setup.technician_id = Some("33333333-3333-4333-8333-333333333333".into());
        setup.signing_in = false;
        assert_eq!(state(&setup.status_json()).0, "signed_in");
        let value: Value = serde_json::from_str(&setup.sign_out()).unwrap();
        assert_eq!(value["state"], "signed_out");
        assert!(value["technician_id"].is_null());
    }

    #[test]
    fn enrollment_is_refused_without_a_signed_in_host() {
        let mut setup = Setup::with_host(host());
        assert!(setup.begin_enrollment().is_none());
        assert_eq!(state(&setup.status_json()).0, "signed_out");
        assert!(Setup::new().begin_enrollment().is_none());
    }

    #[test]
    fn enrollment_reuses_the_request_after_failure_and_ignores_late_results_after_sign_out() {
        let mut setup = Setup::from_release(Some(("https://provider.example.test", WORKFLOW)));
        let host = setup.host.clone().unwrap();
        setup.complete_sign_in(&host, true, Some(WORKFLOW.into()));
        let (_, request) = setup.begin_enrollment().unwrap();
        assert_eq!(state(&setup.status_json()).0, "enrolling");
        assert!(setup.begin_enrollment().is_none());
        setup.complete_enrollment(&host, Err("enrollment could not be confirmed"));
        assert_eq!(state(&setup.status_json()).0, "signed_in");
        assert_eq!(setup.begin_enrollment().unwrap().1, request);

        assert_eq!(state(&setup.sign_out()).0, "signed_out");
        let current = setup.host.clone().unwrap();
        setup.complete_sign_in(&current, true, Some(WORKFLOW.into()));
        assert_ne!(setup.begin_enrollment().unwrap().1, request);
        setup.complete_enrollment(&host, Ok("stale fingerprint".into()));
        assert_eq!(state(&setup.status_json()).0, "enrolling");

        let fingerprint = "a".repeat(64);
        setup.complete_enrollment(&current, Ok(fingerprint.clone()));
        let value: Value = serde_json::from_str(&setup.status_json()).unwrap();
        assert_eq!(value["state"], "enrolled");
        assert_eq!(value["fingerprint"], fingerprint);
    }

    #[test]
    fn sign_out_is_idempotent_and_clears_fingerprint() {
        let mut setup = Setup::with_host(host());
        setup.fingerprint = Some("fingerprint".into());
        let value: Value = serde_json::from_str(&setup.sign_out()).unwrap();
        assert_eq!(value["state"], "signed_out");
        assert!(value["fingerprint"].is_null());
        assert_eq!(state(&setup.sign_out()).0, "signed_out");
    }

    #[test]
    fn release_pins_are_required_and_validated() {
        assert_eq!(
            state(&Setup::from_release(None).status_json()).0,
            "unavailable"
        );
        for pins in [
            ("http://provider.example.test", WORKFLOW),
            ("https://provider.example.test", "workflow"),
            ("https://provider.example.test/path", WORKFLOW),
            ("https://user@provider.example.test", WORKFLOW),
        ] {
            let mut setup = Setup::from_release(Some(pins));
            assert_eq!(
                state(&setup.status_json()),
                ("unavailable".into(), INVALID_RELEASE.into())
            );
            assert_eq!(state(&setup.sign_in()).0, "unavailable");
        }
        let setup = Setup::from_release(Some(("https://provider.example.test", WORKFLOW)));
        assert_eq!(state(&setup.status_json()).0, "signed_out");
    }

    #[test]
    fn sign_out_during_sign_in_keeps_release_setup_available() {
        let mut setup = Setup::from_release(Some(("https://provider.example.test", WORKFLOW)));
        let worker_host = setup.host.clone().unwrap();
        setup.signing_in = true;
        assert_eq!(state(&setup.sign_out()).0, "signed_out");
        let current = setup.host.as_ref().unwrap();
        // A late completion from the abandoned worker must not match.
        assert!(!Arc::ptr_eq(current, &worker_host));

        let mut unpinned = Setup::with_host(host());
        unpinned.signing_in = true;
        assert_eq!(state(&unpinned.sign_out()).0, "unavailable");
    }

    #[test]
    fn a_late_completion_from_a_replaced_host_cannot_sign_in() {
        const TECH: &str = "33333333-3333-4333-8333-333333333333";
        let mut setup = Setup::from_release(Some(("https://provider.example.test", WORKFLOW)));
        let abandoned = setup.host.clone().unwrap();
        setup.signing_in = true;
        assert_eq!(state(&setup.sign_out()).0, "signed_out");

        setup.complete_sign_in(&abandoned, true, Some(TECH.into()));
        let value: Value = serde_json::from_str(&setup.status_json()).unwrap();
        assert_eq!(value["state"], "signed_out");
        assert!(value["technician_id"].is_null());

        // The current host's completion still applies.
        let current = setup.host.clone().unwrap();
        setup.signing_in = true;
        setup.complete_sign_in(&current, true, Some(TECH.into()));
        let value: Value = serde_json::from_str(&setup.status_json()).unwrap();
        assert_eq!(value["state"], "signed_in");
        assert_eq!(value["technician_id"], TECH);
    }
}
