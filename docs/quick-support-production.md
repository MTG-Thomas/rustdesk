# Quick Support production acceptance

Target: an attended support product for MTG staff and, after a supervised pilot,
T&M customers. It must work through the upstream-compatible Bifrost Provider
install and the existing Cloudflare Worker/Durable Object/on-demand Container.
Preserve ACA, existing resources/keys, ordinary RustDesk and unrelated work.

This is a release contract, not a statement that production acceptance is complete.
Every acceptance receipt must identify source SHA, artifact digest, configuration,
environment, test actors, result and cleanup. Do not equate merge, compilation,
synthetic Windows execution, deployment and device acceptance.

## Evidence at client master 445f7127

| Boundary | Proven | Still required |
| --- | --- | --- |
| Receiver verifier | Worker-generated synthetic vectors; issuer/session/install/generation/workstation binding; replay, expiry and terminal revocation tests | Real pinned issuer and authenticated expected launch identity |
| Windows launcher | Signed-download verification, pinned private directory, restricted inherited handle, suspended/atomic Job Object containment and cleanup fixtures | Releasable application composition and signed receiver artifact |
| Native interoperability | PR34/35 Windows Go/Rust private pipes, workstation proof, separate synthetic consent, renewal/revocation, process/directory teardown | Actual application login, real consent UI and two-device acceptance |
| Receiver I/O | Real Windows pending-read cancellation and stalled partial-frame expiry | Independent control-priority scheduling throughout the application lifecycle |
| Desktop startup | Private invocation refuses ordinary startup | Authenticated, isolated application entry; no fallback |
| Cloudflare/Provider runtime | Historical transport/deployment receipts exist separately | Current readback, qualified issuer deployment and final integrated acceptance |

PR35 Windows job 125685375140 exercised the required interoperability fixture
and both cancellation/expiry tests. The synthetic parent/config oracle and
consent implementation do not establish production trust or customer approval.

The full client `Cargo.lock` also needs remediation: an offline baseline against
RustSec database commit `263a4d951a0867d4bddc29dddd6d59427c78f9a7` (November 2)
reports 29 vulnerability entries and 46 warning entries. A preliminary
Windows-target tree with `--no-default-features --features quick-support-child`
contains 16 of those vulnerability entries and 30 warnings. This tree includes
host/build dependencies; it is not proof that every finding is device-exploitable
or that it matches the final signed release's feature set. Map the exact release
producer/target/features, remediate affected chains and refresh the database
before release. The clean guard/server audits do not qualify this client graph.

## Application integration sequence

1. **Authenticate and isolate before initialization.** Validate the release and
   retained parent, independently signed launch configuration and expected
   install/session/generation/receiver. Pin the private directory; fix the
   configuration, home, log and IPC roots before any ordinary settings are read.
   Reject late initialization and never load cached passwords/trusted sessions
   or reuse an installed RustDesk connection-manager channel.
2. **Run a real native connection.** Keep identity/key-exchange and BytesCodec
   processing in the existing native stream. Bind the workstation proof and
   grant to exactly one child connection and challenge. Authenticated control
   remains on its separate channel. Neither a pipe connection nor a native
   password/trusted-device/recent-session path can grant Quick Support authority.
3. **Obtain actual receiver consent.** Present authenticated technician/support
   identity, organization, requested capabilities and session lifetime. Use an
   isolated receiver-local callback bound to that connection. Denial, window
   dismissal, customer stop and delayed callbacks must remain terminal. Display
   a persistent session indicator and an accessible stop action while active.
4. **Enforce admission on the application path.** Classify decrypted native
   messages before privileged handlers. Process control/revocation and expiry
   independently of blocked reads, a pending UI prompt and a slow peer. An
   approved transport does not authorize a different login mode or capability.
5. **End and prove cleanup.** Latch revocation first, discard buffered input,
   close controls and both native routes, stop the child/Job Object and remove
   private state. Verify the runtime's idle-stop behavior and key continuity.
   Cleanup failure is visible and cannot be reported as success or resumed.

Source integration findings:

- `src/core_main.rs` handles the paired private invocation before global
  initialization. The Windows host checks compiled trust pins and keeps every
  private invocation out of ordinary startup.
- `hbb_common::FramedStream::from` already accepts a generic asynchronous
  read/write transport. A new loopback TCP listener or replacement of the shared
  stream abstraction is not necessary merely to attach a private pipe.
- Inspect/decrypt in the native connection before capability classification.
  Ciphertext at the outer pipe is not a protobuf message to classify.
- `Connection::on_message`, `ipc::Data::Authorize` and
  `send_logon_response_and_keep_alive` are separate authorization paths. The
  Quick Support admission must cover all of them, including cached/recent and
  alternate login paths. Generic installed IPC is not an isolated consent source.
- `Config::path` uses `directories_next::ProjectDirs`, whose Windows
  implementation uses Known Folder APIs. The launcher's `APPDATA` environment
  override alone does not isolate it. This is addressed in source: with the
  `hbb_common/quick-support-profile` feature, `Config::path`, `log_path`, the
  home lookup and the IPC path return the private profile. That profile is set
  once by `install_after_parent_verification()` and cannot be switched back.
  CI tests the hook in "Test actual Quick Support profile Config hooks". It is
  still unproven on a real Windows device, and startup must run that install
  before any Config access.

## Pilot capability policy

The first pilot is attended desktop viewing/control for identified internal
technicians and identified internal Windows machines. Clipboard, file transfer,
camera, microphone/voice, terminal, tunneling, elevation, remote restart, privacy
mode/blocking local input, unattended installation and persistent access remain
unavailable until separately scoped and qualified. Reject attempts to select
those modes, including mixed login options and post-login messages.

Do not silently expand capabilities on reconnect. New connections need fresh
proof and consent. The customer can always stop. No session/screen recording or
automatic billing is implied by this release.

## Release and operational gates

- **Identity and provenance:** reviewed source, successful applicable checks,
  dependency/security coverage, reproducible producer receipts and exact signed
  artifact digests. Use the approved publisher/trust lane. Synthetic keys and
  fixture signatures cannot enter application trust. Rotation must preserve
  revocation and a recoverable rollback; no trust-store/security bypass.
- **Provider/tenant boundary:** assigned technician role and workstation proof
  verified by authority; cross-install, cross-customer, wrong-session and stale
  generation requests denied at issuer, transport and receiver. Customer links
  grant no administrative role or persistent credential.
- **Audit and support operations:** correlate organization/install/session,
  generation, receiver, technician and workstation with consent, control start,
  rejection, stop/revoke/expiry and cleanup outcomes. Keep tokens, keys, screen
  contents and keystrokes out of logs. Set access/retention before customer use.
  T&M duration may use authenticated start/end evidence; it is not consent or
  an automatic charge. Document failure handling and escalation.
- **Cost/resource bounds:** use existing Workers Paid; no new subscription or
  fixed capacity. Verify current instance/concurrency, session/time, byte/frame
  and idle bounds; reject admission beyond them. Prove overlapping leases do not
  stop an active session, and the last release/expiry stops idle compute. Billing
  read denial remains an uncertainty, never a zero-cost guarantee. No silent
  resource expansion when a limit is reached.
- **Rollback:** close admission and revoke active generations before rollback;
  ensure old signed clients cannot resurrect retired sessions. Keep the previous
  known-good artifact/configuration and verify disabled-state readback. Preserve
  ACA and unrelated infrastructure throughout.

## Acceptance before rollout

| Stage | Required proof | Exit condition |
| --- | --- | --- |
| Application source | Actual startup/stream/login/consent/capability hooks; synthetic malformed/replay/cross-scope/expiry/cleanup regressions; feature-off behavior | Normal reviewed CI on the exact composed head |
| Signed release rehearsal | Publisher/trust verification, artifact digest and producer/source binding; tampered/mismatched artifact denial | Reviewed release receipt; no fabricated signatures |
| Internal two-device session | Real technician authentication and visible customer approval; actual desktop control; rejection/stop/expiry/revocation; disconnect, clock rollback, restart and cleanup | Both operators confirm behavior, exact device/artifact receipts and cleanup |
| Team pilot | Supervised normal use and outage exercises, capacity/idle metering observations, usable consent/stop UX, audit and rollback runbook | Recorded operational review and no unresolved acceptance failures |
| T&M customer rollout | Customer/privacy/retention/support policy, tenant isolation and customer-facing instructions, bounded staged enablement | All acceptance evidence complete; staged enablement within the owner's authorized scope |

The real-device stage requires exact internal devices/accounts to be named and
available. Existing signing workflow approvals, human-only identity verification
and actual customer consent cannot be synthesized. Prepare source, tests and
release evidence while those steps are unavailable; do not replace them with
synthetic acceptance or bypass normal approval/security controls.

## Technician relay and grant preparation

A Windows pilot build pins the Provider origin and enrollment workflow and adds
`RUSTDESK_QUICK_SUPPORT_PREPARE_TRANSPORT_WORKFLOW_ID` and
`RUSTDESK_QUICK_SUPPORT_REQUEST_CONNECTION_WORKFLOW_ID`. The two operations
use the same signed-in Provider host and an ephemeral Windows CNG RSA key.
Prepare reserves the paired relay. Finish consumes that attempt after the
receiver launches and checks the signed grant against the pinned receiver issuer,
the exact relay context, and the existing protected workstation key.

The prepared connection owns one verified relay ticket and the signer for the
native challenge. The paired receiver presents a one-session signing identity
pinned by the authority in both the signed launch and the technician grant.
The verified launcher gives the ephemeral signing seed to the child over its
separate control pipe before bootstrap. The child checks it against the launch
pin and signs the receiver ID and fresh native exchange key. The technician
authenticates that offer before accepting the split-key stream.

The desktop session loop accepts a prepared connection once. It upgrades the
fixed TLS relay, verifies the receiver's native identity, and submits the signed
grant in response to the receiver challenge. Failed and disconnected attempts
require a new authorized connection. Wire the technician interface to this
entry point and qualify the composed Windows build with an attended receiver
before enabling the pilot.

## Isolated pilot package and acceptance

The Windows x64 launcher consumes an adjacent `quick-support-release.jwt`.
Build the launcher with the approved release descriptor public key, issuer,
artifact origin and exact receiver version and source. Keep the receiver issuer
key separate from the release descriptor key.

1. Build the unsigned launcher from reviewed source with
   [Build-PilotLauncher.ps1](../tools/quick-support-launcher/scripts/Build-PilotLauncher.ps1).
   Retain its build receipt. Sign it through an approved pilot artifact lane.
   The existing private-signing workflow rehearses signing a test executable.
2. Record the final signed launcher SHA-256, byte length and Authenticode
   publisher. Pin those values in the reviewed private receiver build together
   with the expected receiver issuer, organization and Provider install. The
   receiver reads the public values at build time:
   `RUSTDESK_QUICK_SUPPORT_LAUNCHER_SHA256`,
   `RUSTDESK_QUICK_SUPPORT_LAUNCHER_BYTES`,
   `RUSTDESK_QUICK_SUPPORT_LAUNCHER_PUBLISHER` (certificate thumbprint),
   `RUSTDESK_QUICK_SUPPORT_RECEIVER_ISSUER`,
   `RUSTDESK_QUICK_SUPPORT_RECEIVER_ISSUER_KEY` (unpadded base64url Ed25519),
   `RUSTDESK_QUICK_SUPPORT_RECEIVER_ORGANIZATION_ID` and
   `RUSTDESK_QUICK_SUPPORT_RECEIVER_INSTALL_ID`.
   Qualify the private child entry and the rendezvous-to-relay transition on
   that build. Sign the receiver and record the final artifact digest and
   publisher.
3. Issue the release descriptor for the exact signed receiver and its approved
   HTTPS URL. Place it beside the signed launcher. On a named internal Windows
   machine, run `--check-release` and verify the signature, trust and producer
   receipts for both executables. Also test descriptor substitution and a
   mismatched receiver digest. After approval, install the URI handler for that
   launcher on the two named devices.

Record the exact Provider install, technician account and enrolled workstation,
receiver machine, Worker revision, deployed image digest and server key
fingerprint before a pilot enablement decision. Preserve the prior Worker
version, existing server key and deployment settings for rollback.

| Trial | Pass evidence |
| --- | --- |
| Attended session | An eligible technician signs in through Provider with the enrolled workstation. The customer sees the technician and requested scope and consents locally. Desktop input works only during the approved session. |
| Denial and stop | Rejection, dismissal and local Stop close the receiver and both routes. A later approval callback or replayed request cannot reopen the session. |
| Expiry and revocation | Provider end, missed renewal, forced disconnect and receiver restart terminate input and capture. Reusing the generation, workstation proof or invitation fails. |
| Cleanup and rollback | Both normal and interrupted runs close the contained job and transports. Verify removal of private state or record and recover any crash residue. Close admission, revoke active sessions and verify disabled-state readback before restoring the previous Worker version and pilot configuration. |

Use the existing Workers Paid allocation and the existing on-demand instance.
The Worker source caps each lease at ten minutes and reserves at most ten
lease-hours per UTC month. It bounds admitted channels and frames and
destroys the instance after the last active lease is released or expires.
Verify these settings and the deployed instance size before the first trial.
Start with one technician-receiver pair. Limit the first run to eight leases
of at most ten minutes each, including an overlap check after sequential
sessions pass. Record actual reserved time, instance start and stop times,
CPU, memory, disk, egress and Worker and Durable Object usage around the run.
Stop the trial on unexpected capacity, startup repetition, persistent instance
activity or unexplained usage. [Cloudflare Containers pricing](https://developers.cloudflare.com/containers/platform/pricing/)

Compare the observed usage with available account-level included usage before
expanding the pilot. Keep denied billing reads in the acceptance receipt as
unresolved cost evidence. A lease reservation measures reserved time and
aggregate billed usage also depends on the deployed instance, traffic and
account-wide usage.

### Native login protocol plumbing (source only)

The optional desktop client now has in-memory workstation login material and a
separate `LoginRequest.quick_support_auth` field (1000; it was 18 until upstream used 18 and 19) for the grant and
challenge-bound workstation signature. The supplied signer creates no keys here.
The adapter refuses alternate-service requests, wrong receivers, short legacy
challenges and signer failures; it clears password, device trust, OS login and
legacy option fields instead of sending two authorization paths.

Ordinary native connections explicitly close any login containing this field
before password authorization. A separate source-only native host factory now
verifies retained parent/configuration and the initial signed control envelope,
binds its receiver to the internally allocated connection ID, and routes native
login through grant verification and receiver-local consent. It uses a dedicated
parent control reader, expiry checks, capability-filtered service output and a
final authorization check at the queued input sink. Consent holds no guard lock,
so parent revocation can cancel the modal dialog. Teardown cancels and joins the
parent reader. The opt-in Windows paired startup invokes the factory only
through the pinned parent and signed launch checks. Actual Windows receiver
execution and an attended two-device session still require qualification.

Local proof: two synthetic workstation tests; the existing verifier/control/
profile/startup suite; and the native adapter test compiled against newly
generated message types. Existing desktop CI additionally runs the adapter test
with the opt-in feature. Full application build results and Windows runtime
results must be recorded separately. The next integration is
independently authenticated signed startup/profile configuration and an always-visible receiver-local Stop surface. The
native host API must consume exactly the verified pipe handles, use the same
monotonic cancellation flag and bounded parent reader, and run only after private
profile installation. No default trust, credentials or production keys are added.

Regression surface: the client gains an optional in-memory field and opt-in
login hook; ordinary clients keep the existing message construction. The
protobuf adds an unused optional field. The server's only feature-off
behavior change is refusing that field, preventing unsupported authorization
fallback. Feature-on hooks attach only a registered private connection: ordinary
connections retain the old authentication and input paths. The private factory
uses explicit two-bit capability denial (all slots except keyboard/input), a
4 MiB authorized frame bound and no installed Connection Manager IPC. Safe video
decoder/quality/cursor options remain available; privacy, input blocking, file,
clipboard, audio and terminal capabilities are refused. No shared function
signatures, infrastructure permissions, signing material or startup policy change.

Additional local receiver proof uses the existing signed synthetic issuer fixture
and a deterministic workstation proof from its existing test identity. It covers
exact connection-ID binding, proof removal before native retention, required
consent, revocation during the prompt, replay, expiry, malformed/oversized/truncated
control, EOF, queued-input denial after revoke, desktop capability bits and safe
video options. The four native login/receiver tests compile against the generated
protocol and pass. This isolated source test does not execute the whole desktop,
real OS input, Windows visual consent or real device sessions. Full desktop
build/runtime CI remains required. A heavy local desktop build was deferred
because other owners' Docker test stacks were active on the shared host.
## Dependency patch batch

The first compatible patch batch reduces the same cached RustSec baseline from
29 to 19 vulnerability entries, and from 46 to 31 warning entries (23
unmaintained, 6 unsound, 2 yanked). It updates channels, Rustls/WebPKI and roots,
compression, RNG, mmap, async runtime and error handling within existing version
requirements. Remaining findings are open; no advisory or warning is waived.

Rust 1.90 local validation passes the existing 19 key-exchange/wire, framing,
compression-limit, stream and TLS tests, plus actual profile Config integration.
The linked local Zstd reports 1.5.7. These are package/runtime regression results,
not a signed Windows release or device acceptance receipt. Existing full desktop
CI remains required; the protocol checks are additional checks in its current job.

The desktop's declared Rust 1.75 floor is already inconsistent with its lock:
existing `openssl-sys` 0.9.117 requires Rust 1.80, while desktop CI uses `stable`.
Qualify and pin the actual release compiler before production. The standalone
verifier's successful Rust 1.75 tests do not qualify the entire desktop graph.

## Retained Windows native pipe consumer (source only)

The Windows source host now opens bounded control/native pipes, authenticates the
retained parent and independent configuration, and hands the verified native
handle into Tokio and RustDesk's framed stream. This entry generates a fresh
32-byte OS-random receiver challenge after configuration verification; a parent
or peer cannot choose its challenge. The conversion consumes the same
overlapped handle; it never reopens the pipe path. Cancelled, expired or previously
failed synchronous readers cannot transfer. Tokio owns the transferred handle on
both successful registration and error. No default startup route is enabled.

The existing Windows receiver test binary includes a foreign-process pipe fixture:
verify both pipe servers against the owned child process, transfer the handle,
assert handle continuity, exchange native-framed messages in both directions,
observe EOF, and deny cancellation before handoff. The fixture owns and cleans up
its own process and ephemeral local pipes, with bounded waits. Its Tokio API is
pinned to the desktop's tested 1.51.6 version in Windows-only dev dependencies;
all 67 existing locked packages are preserved, with six test dependencies added.

Local Windows MSVC cross-check/Clippy with denied warnings passes, and the Linux
verifier tests pass on 1.75/1.90. The complete 73-package primitive graph has no
findings in the cached audit; CI still performs its normal fresh audit. These
facts are not Windows execution or whole-desktop acceptance. The existing Windows
CI job must execute the new native pipe fixture. Production still requires signed
startup/private-profile configuration, persistent customer Stop UI, signed release qualification and internal device
acceptance. Synthetic fixture trust is not a production issuer or consent.

## Concrete parent-origin verifier (source only)

The inherited Windows entry now requires an exact launcher image pin: SHA-256,
byte count and publisher thumbprint supplied by the signed application/release
configuration. It no longer accepts an arbitrary origin callback. The verifier
queries the retained foreign process handle, rejects dead/self processes, checks
an exact local fixed-drive non-reparse file, holds it without write/delete sharing,
hashes it, and requires Windows Valid Authenticode with the expected publisher
and timestamp. It rechecks process liveness afterward. No PID lookup, environment
value, customer link or downloaded payload supplies the trust pin.

The bounded OS verification process uses protected system PowerShell, a constant
UTF-16 encoded script, cleared environment, fixed system module path and no
forwarded output. Origin verification and pipe opening run on a blocking worker.
An origin match does not authorize a session or establish customer consent.

MSVC cross-check/Clippy with warnings denied passes. The Windows tests inspect
our existing pinned, unmodified signed fixture and reject wrong publishers/hashes;
they never execute that vendor program. Missing fixture data fails the required
CI lane. The tests also cover nonlocal-path and dead-parent denial; those Windows
runtime results are still pending. Actual Windows execution of this new verifier and signed launcher/child acceptance
still need normal CI/release evidence. The production pins are not provisioned,
private startup stays refused, and no trust root or credential is created.

The next profile handoff must retain the same private directory object across
parent failure, before any Config lookup or Server construction. The launcher
already creates a fresh protected user-owned directory and holds a no-delete-share
handle with DELETE access. Reopening a child handle that denies delete sharing
would conflict with that existing access; an explicit inherited duplicate of the
same directory object is needed instead. Validate owner/protected DACL, directory
identity/reparse status and the current-directory binding, clear inheritance, and
hold the pin through process exit. Session/generation/issuer inputs must still
come from independent authoritative configuration, never the token under check.
Do not wire the default startup path until these conditions are implemented.

Customer release inventory must also confirm Public Trust signing. The launcher's
existing signing documentation records a purchased Basic account and an older
Private Trust rehearsal; that inventory is not current Public Trust evidence.
Keep private root imports confined to the approved ephemeral rehearsal and never
install a private root on customer machines to obtain a passing signature check.

The receiver-control launcher now duplicates the creator's pinned profile-directory
handle with read/synchronize rights, binds its file ID to the child's working
directory, and includes only that handle and the restricted parent-process handle
in the explicit inheritance list. The original parent-only API remains available
without a profile handle. The launcher closes its temporary duplicates before
normal child/job teardown and directory cleanup.

The composed Windows helper fixture consumes the inherited profile handle,
checks owner/protected DACL, directory/reparse attributes and working-directory
file identity, then exercises authenticated IPC and cleanup. A mismatched
working directory is rejected before launch. Local Windows cross-compilation and
vet are preparation; native CI execution is required evidence. This does not yet
install the profile in the Rust child: validated adoption and lifetime retention
must precede any Config/Server initialization. The environment's numeric handle
is an identifier, not independent origin/session authority. Startup remains off.

The Rust Windows inherited entry now validates the profile handle after parent
origin verification and before constructing the server. It consumes the handle
identifier once, requires inheritance, duplicates read-only rights without
inheritance, and checks fixed-local-drive placement, the private namespace,
non-reparse directory identity, current-user ownership and the protected
single-owner inheritable DACL. Ancestors are pinned from the drive root inward
without delete sharing; the inherited profile and ancestry pins remain alive
until process exit. An earlier configuration/profile selection causes refusal,
not a fallback into the ordinary user's profile.

The feature-specific entry accepts a server factory, so an already-initialized
Server cannot accidentally precede profile installation through that API. No
ordinary server constructor or startup path changes. The existing Go/Rust
Windows interoperability fixture now hands the real launcher-created directory
handle to the synthetic receiver before its bootstrap/consent/revocation flow.
Additional isolated-process fixtures cover malformed/non-inheritable handles,
file objects, mismatched directories, ordinary ACLs and immutable installation.
Windows cross-checks are not native execution; these additions still require
actual Windows CI and later complete signed application/device acceptance.
Authoritative session configuration and default startup routing remain separate;
profile isolation does not create an issuer, consent or control authority.

## Persistent receiver Stop surface (source only)

The private receiver keeps the existing explicit local Allow dialog, then creates
an owned, topmost Stop window before returning approval to the native guard. The
guard rechecks the grant/lease after UI readiness. Readiness is bounded by the
verified request deadline; failure, expiry, cancellation or invisible creation
denies access. Closing the window, Escape or Stop sets the shared cancellation
signal before dismissal. Hiding/minimizing the window ends access on its timer;
parent revocation and lease expiry close it through the same monotonic signal.
No consent is inferred from a pipe connection or status-window readiness.
The private protocol also refuses secure-attention, lock-screen and power-key
commands (including modifier slots); those native helpers can remove the local
Stop surface. Normal text/keyboard and pointer input remains available.

The connection retains the UI worker until teardown. Shutdown signals first and
joins UI work on a blocking worker, then joins the control reader even if UI
cleanup reports an error. Drop only signals cancellation and never blocks Tokio;
the launcher's existing kill-on-close Job Object remains the final process bound.
There is no new startup route, service, trust default, key, deployment or activation.

Focused synthetic Windows policy tests cover one-use readiness, actual callback
cancellation before dismissal, invisible/expired/cancelled/API-failed creation,
and failed worker joins. They do not show a valid consent dialog or simulate real
customer acceptance. Native receiver tests additionally prove that local Stop
denies queued input before the connection loop observes it and cannot resurrect
admission. MSVC cross-check/Clippy passes with warnings denied; actual Windows
execution, visual/focus/accessibility behavior, session lock/secure-desktop/outage
behavior and full internal-device teardown remain mandatory acceptance work.

Regression surface: the existing consent module gains an attended wrapper; only
the private receiver stores that UI owner and uses it for approval. The private
host cleanup joins it outside the async loop. Ordinary client authentication,
installed Connection Manager IPC, public signatures, dependency locks and CI
permissions/matrices remain unchanged. Signed startup/profile verification and
release/dependency/security gates are still outstanding before activation.

## Signed launch identity before server creation

The optional inherited entry now requires a release-pinned launch issuer/public
key and organization/install scope instead of a caller-provided identity callback.
After parent-origin and profile validation, it reads only `receiver-launch.jwt`
from the pinned directory, rejects non-regular/reparse/oversized/invalid UTF-8
files, verifies a distinct `rd-qs-launch+jwt` signature and profile nonce, then
constructs the server. The prepared identity is consumed once and separately
compared with subsequent control tokens. Missing configuration fails closed.

The existing unwired Worker receiver issuer signs at most one launch for a live,
exactly matched generation and fresh launcher profile nonce, with expiry bounded
by 60 seconds and the active lease. Its durable marker survives recreation and
concurrent attempts. No signing identity, route or real credential is created.
The launcher source entry requires an authoritative configuration callback and
writes the bounded token with exclusive creation after artifact verification.
Its callback has no implementation that fabricates session/role/consent authority.

The exact synthetic Worker JWS is a native verifier fixture. Native contract tests
cover purpose/scope/nonce/signature/expiry/replay denial. The existing Windows
Go/Rust fixture signs a current synthetic launch using its existing test issuer,
passes the real pinned directory handle, and exercises the child file verifier
before its independent bootstrap, grant, consent and revocation assertions.
Native Windows execution remains CI evidence to collect. Production release pins,
the authenticated Provider/session-authority adapter and registration, actual
startup routing, public release signing and full device acceptance remain open.
Default startup and remote control are still disabled.
## Control-gated private server construction (source only)

The private host's server factory is now invoked only after the initial `rd-qs-control+jwt`
envelope is verified on the dedicated parent-control stream first; only then may
the factory read the pinned profile and settings. An absent, malformed, wrongly
bound, replayed or expired control envelope still refuses the connection before
any native conversion or privileged dispatch, and a valid revoke stays terminal.
The separate control/native streams, exact-sequence checks, terminal revocation
and receiver-local consent path are unchanged; no wire format, claim, issuer or
startup route changes.

Focused guard tests add that the signed inner bootstrap alone never initializes
control, and that an outer control envelope delivered as native peer bytes
neither authorizes nor replaces the parent-control channel. The full desktop
feature build was not re-qualified here; ordinary startup still refuses a
private launch and no production host is enabled.

## Additional client patch candidate

The next local security candidate updates quinn-proto 0.11.15 to 0.11.19 and
libz-sys 1.1.18 to 1.1.31. Registry checksums and publisher continuity were checked;
the Quinn patch requires its newer random-number dependency family. Other package
versions remain unchanged. An unrelated resolver change to libloading's allowed
Windows target edge was restored to the previously locked, compatible version.
Quinn's minimum Rust version remains 1.85; this does not establish the desktop's
older declared Rust 1.75 claim.

The published Quinn source passed 306 protocol tests in an isolated copy, with
its main dependency versions retained from the application lockfile. The updated
zlib binding passed a Linux compress/decompress round trip and malformed-input
rejection. These are focused component checks, not a Windows release/application
build. Direct selection of the host-only libz dependency hit a Cargo 1.90 resolver
panic, so no passing desktop build is inferred from that attempt.

Against the same cached advisory database, vulnerability entries decrease from
19 to 13; all 31 warnings remain and the audit still fails. No finding is waived.
Remaining vulnerable roots include crypto-bigint, idna, libgit2-sys, quick-xml,
ringbuf, time and users. Fresh release audit, complete application CI and actual
Windows acceptance remain required before production.
