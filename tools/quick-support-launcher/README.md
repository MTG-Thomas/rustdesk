# Portable Quick Support launcher components

The unmanaged Windows launcher has a separate Windows x64 entry point.
The signed release manifest must authenticate the URL, exact origin, byte count,
SHA-256 and publisher certificate before a download is requested. Redirects,
plaintext HTTP, embedded credentials and a missing Authenticode verifier fail
closed. Files are created exclusively in a caller-owned private directory.
Failed downloads are removed; pre-existing files are never overwritten.

`VerifyRelease` authenticates compact Ed25519 release descriptors before they
become download policies. Pin the release key, issuer and HTTPS origin in the
signed launcher; require the exact approved version and source revision from
trusted configuration. The verifier rejects forged signatures, cross-purpose
tokens, duplicate/unknown JSON fields, oversized data and unsafe artifact
metadata. These immutable release descriptors have no session authority: live
consent, lease expiry and revocation remain mandatory. The release signer must
remain separate from session-grant issuance.

Windows signature verification invokes protected system PowerShell with a
constant, noninteractive script and an explicit system security module. It
requires Windows `Valid` Authenticode, the expected publisher certificate and a
timestamp. Environment fields carry file/publisher values; they are not script
interpolation. No OS output is forwarded. Windows CI verifies the pinned,
unmodified signed RustDesk 1.5.0 fixture and rejects a different publisher,
without executing the fixture. This qualifies the verification component;
our patched client and launcher still need their own signatures and device tests.

Construct the explicit module path with language primitives. `Join-Path` loads
the unrelated Management module in the restricted process environment and can
exhaust the 30-second deadline. A same-run Windows comparison measured 26.3
seconds with the helper and 0.42 seconds without it in
[run 37687026630](https://github.com/MTG-Thomas/rustdesk/actions/runs/37687026630).
Temporary probes were removed; the public trust/publisher test remains in CI.

Remaining launcher gates include embedding the production release trust pins,
owner-only Windows ACLs, isolated RustDesk configuration and IPC, private credential
handoff, session-owned Job Objects, lease renewal, expiry/crash teardown, and
separate consent-preserving elevation. Do not substitute ordinary RustDesk
startup for those gates or advertise this package as customer-ready.

Artifact verification and ticket cryptography use the Go standard library. The
binary WebSocket adapter pins [coder/websocket v1.8.15](https://github.com/coder/websocket/tree/v1.8.15) to avoid
implementing a separate WebSocket framing/handshake stack; it adds no transitive
module dependencies.
The Windows private-pipe component additionally pins Microsoft go-winio v0.6.4
and golang.org/x/sys v0.49.0. Its Windows runtime tests are a separate required
gate; cross-compilation and Linux tests cannot qualify its ACL or peer checks.
Run `go test -race ./...` and `go vet ./...`. A Windows build/runtime check is
separate from the Linux test results. Signing uses the operator's already
purchased Basic account `mtg-sopdet-signing` in East US. The protected October 9,
2026 inventory confirmed `mtg-lab-profile` as active Private Trust. Public identity
validation remains blocked; a Public Trust profile must precede customer distribution.

`Rehearse Quick Support private signing` is a manual, merged-`master` workflow.
It tests the verification package, signs its Windows test executable through a
dedicated profile-scoped OIDC identity, and verifies the exact approved publisher,
RFC3161 timestamp, private code-signing EKU and pinned Microsoft private root.
The root is imported only into the ephemeral runner's CurrentUser store and
removed afterward if this run added it. The seven-day artifact includes a
source/run/attempt-bound hash and signature receipt. It is a signing rehearsal,
not the portable support launcher or a patched-client release.

Infra owns the identity setup in `bifrost-infra`'s protected
`Configure Quick Support private signer` workflow. Before dispatch, the fork's
`private-artifact-signing` environment must allow only the exact `master` branch
and contain nonsecret `AZURE_SIGNING_CLIENT_ID`, `AZURE_TENANT_ID`, and
`LAB_PUBLISHER_SUBJECT` values from the approved identity/profile. The consumer
checks this policy before login. No PR signing, private key export, customer root
installation or public distribution is enabled. The existing public-trust
verification component remains unchanged.

## Invitation redemption

The native transport package accepts the exact invitation link emitted by the
Quick Support landing page and makes one bounded HTTPS POST to the pinned
Worker. It keeps the ephemeral RSA private key in memory so the next stage can
accept a transport receipt encrypted to the same recipient. The handoff binds
that recipient to the redeemed session and the next lease request. It rejects
a second handoff, an expired redemption or a lease beyond the receiver expiry.

For authority delivery, call `RedeemForReceiverLease` followed by
`AwaitReceiverLease`. The launcher opts in to `quick-support-redeem/2` and keeps
the pickup token in memory alongside the original RSA key. The Provider session
owner prepares the lease for the redeemed receiver. The launcher sends the
pickup token only to the pinned HTTPS pickup route and waits on a uniform 404
at eight-second intervals, for at most the original 60-second bootstrap window.
Successful pickup checks the receiver generation, exact session, lease ID,
recipient, expiry and fixed WebSocket routes before transferring the capability
once. Close or context cancellation stops pickup. A failed wait requires a fresh
invitation rather than another redemption of the consumed code.

The control envelope and customer token stay separate from the transport
receipt. The receiver must still authenticate its independently signed launch
configuration and control envelope and obtain local consent. The pickup fixture
uses a synthetic Worker response and starts no child or device session.

`lifecycle.RunInvitedReceiver` verifies the signed release and stages the
Authenticode-verified client in the private profile before redeeming the
invitation. It rechecks the image digest after opening a Windows file handle
that excludes writes and deletion, and keeps that handle through child teardown.
The startup deadline covers receipt pickup, issuer configuration and transport
handshakes. The transport lease bounds connected
sockets after startup. The first frame on the dedicated control pipe is the
bootstrap from redemption.

The invited path registers an ephemeral Ed25519 proof key and the private
profile nonce through `quick-support-redeem/3` and opts in to paired relay.
The Worker prepares both tickets under the same lease and pairs the sockets.
After encrypted pickup, the launcher signs a request for the Worker-issued
launch file and starts the contained child with a private relay pipe and
a separate control pipe. It signs subsequent
renewal requests in order. Renewal denial, malformed replies, expiry and
cancellation close the control stream and stop the contained receiver. Signed
release settings supply the trust pins. The receiver independently validates
the launch file and every control, and requires local consent before
privileged dispatch. The configured pilot release still needs signing and
acceptance.

## Pilot launcher build

Run `scripts/Build-PilotLauncher.ps1 -PublicPins <pins.json> -OutputDirectory <new-directory>`
from a clean reviewed checkout. It builds an unsigned Windows x64 launcher and
records the executable digest, both source revisions, build trust inputs digest
and Go toolchain. The public JSON inputs are `issuer`, `public_key` (unpadded
base64url Ed25519), `origin`, `version` and `source_revision`. The last two
identify the approved receiver build. `public_key` is the release descriptor
verification key. The receiver-control issuer has a separate key.

Build and sign the launcher first. Pin its final signed size, SHA-256 and
publisher in the receiver build, then build and sign the receiver. Publish the
reviewed receiver artifact at the pinned origin and sign its release descriptor
for the exact artifact and source. Place that descriptor beside the launcher as
`quick-support-release.jwt`. The descriptor is an external signed input so
adding it preserves the signed launcher digest. See the
[production acceptance and signing order](../../docs/quick-support-production.md#isolated-pilot-package-and-acceptance).

`quick-support-launcher.exe --check-release` verifies the adjacent descriptor
against the executable's embedded release pins. It performs no invitation
redemption or download. The normal entry accepts exactly one invitation URI
from BiFrost. A build with absent pins refuses both paths. Registration of
`mtg-quick-support` on the named Windows pilot machines belongs to the approved
installation step.

## Cloudflare ticket consumer

The opt-in `internal/transport` package creates an ephemeral RSA-2048 recipient
for one expected session/request UUID. Only its public `kty/n/e` fields leave the
helper. It accepts the Bifrost preparation workflow's bounded, strict encrypted
receipt, validates fixed routes, context label and expiry, then decrypts the
RSA-OAEP-SHA256 ticket in memory. Successful acceptance consumes the private-key
handle so another receipt cannot reuse it. Invalid receipts permit reconciliation
with the same request/key while its original ten-minute window remains open.
Go does not guarantee zeroization of RSA private-key memory after release.

The capability can authorize only GET upgrades to the two exact HTTPS routes.
The native `Lease.Dial` adapter disables redirects and proxy configuration,
verifies TLS normally and never returns raw handshake errors or response bodies.
Callers must never log credential-bearing requests or deliberately inspect
private state.
`Lease.Close` clears the retained binary token, blocks future helper
authorization and signals all sockets opened from that lease to close. It does
not erase previously constructed headers or revoke a server lease. Session end
must still revoke the remote lease. Pointer
formatting and JSON serialization redact private helper state, but callers must
never serialize or log internal credentials deliberately.

The adapter exposes only message-based binary `Read`/`Write` on the two fixed
routes. It preserves empty RustDesk heartbeat messages, disables compression,
limits messages to 4 MiB and bounds the handshake to ten seconds. Parent-context
cancellation, lease expiry or local lease close terminates the socket; closing a
socket does not end the remote lease. It neither prepares/wakes a container nor
starts RustDesk. It cannot authorize a receiving device, record customer consent, renew a receiver grant or enforce
Windows process cleanup. Native RustDesk/launcher wiring, signed client delivery
and receiver acceptance remain required before remote control can be enabled.
Local TLS WebSocket tests verify both routes, exact binary/empty payloads,
post-handshake lifetime, redirect/TLS denial, blocked-read expiry, lease-close
teardown and rejection of text/oversized messages. They use synthetic tickets,
an ephemeral local certificate and a private test transport; the exported API
accepts no transport, URL, TLS or proxy override. Existing artifact verification,
signing and ordinary RustDesk startup are unchanged. Native CI and actual Windows
execution remain required; these Linux tests are not device acceptance.

`Socket.Bridge` consumes an already authenticated private `net.Conn`, translates
RustDesk's compact little-endian BytesCodec framing into WebSocket messages in
both directions, and closes both transports when either fails or the lease ends.
It bounds declared lengths before allocation, handles fragmented reads and short
writes, preserves empty heartbeats, and joins both copying goroutines before
returning. The existing client-only path can wrap a private Windows pipe with
`hbb_common::tcp::FramedStream::from`; no shared submodule or ordinary transport
implementation needs to change for this framing interface.

The bridge creates no pipe, listener, process or authorization policy. The
launcher must authenticate the session-owned child/pipe before calling it and
enforce owner-only Windows ACLs and process cleanup. Receiver grants and local
consent remain separate. This interface supports framed desktop traffic, not
RustDesk's raw port-forward mode; unsupported capabilities must be denied by the
receiver. Neither a random pipe name nor this bridge proves isolation. Linux
`net.Pipe`/TLS tests establish framing and teardown, not Windows pipe security or
actual RustDesk/receiver integration.

`internal/privateipc` creates a local Windows named pipe with a protected DACL
for the current logon SID, rather than the default pipe ACL. The pinned library
creates the pipe with remote-client rejection. The endpoint accepts once and
verifies the client's PID against a duplicated live child-process handle; the
client must use the corresponding `DialParent` check against its trusted live
parent handle before sending application data. Names are random, strictly
validated and never accepted as authentication. Wrong peers consume the endpoint
and fail closed; they are not retried with a broader policy.

The logon ACE grants the pipe rights needed by the library, including instance
creation. Consequently, checking the server PID on the client is mandatory:
the DACL and a random name alone do not prevent another process in the same
logon from attempting to serve another instance. Both expected process handles
must come from trusted launcher/child ownership, never a browser or IPC-supplied
PID. The private transport does not authenticate signed bootstrap claims or
record consent, and `Close` on the endpoint listener does not close a connection
already handed to `Socket.Bridge`.

Windows tests launch only their own test subprocess with a minimal environment.
They cover the protected logon DACL, private round trip, wrong client/server
identity, one-use accept and cancellation. These tests are prepared but have not
run on Windows while the repository's Actions control remains unresolved.
Launcher Job Objects, private configuration, RustDesk hooks and receiver-side
grant/consent enforcement still precede activation.

`internal/contained.StartSuspended` is the process-containment component. Its
unnamed job uses kill-on-last-close with no breakaway permission. The Windows
job-list creation attribute assigns the child during creation, avoiding the
orphan interval between creating a suspended process and later assigning a job.
Unsupported job-list creation fails closed. No handles or caller environment are
inherited; the explicit minimal environment points temporary/profile fields to
the caller's session directory. That environment is not proof that RustDesk's
configuration and ordinary IPC paths have been isolated.

The caller must first verify the release/Authenticode artifact and establish an
owner-only directory; this component does neither. It requires a context with a
hard deadline no more than 24 hours away, returns a suspended child and exposes
only duplicated query/synchronization handles for private-pipe authentication.
`Resume` is explicit and one-use. Context cancellation/expiry or `Close` closes
the job and waits boundedly for the direct child. Arguments must contain no
credentials, and bootstrap/consent still belongs on authenticated private IPC.

Prepared Windows tests query job membership before resume and check direct-child
and descendant exit on close/expiry, with a synthetic environment-leak marker.
Those tests have only been cross-compiled, not executed. Actual Windows process
tree/crash cleanup, artifact-to-launch ownership, private configuration and the
complete consent-preserving native path remain gates before activation. The
component follows [Microsoft's atomic job-assignment guidance](https://devblogs.microsoft.com/oldnewthing/20230209-00/?p=107812).

`internal/sessiondir.New` provides the directory precondition for artifact fetch
and contained launch. It uses the OS LocalAppData location, creates a fresh
directory relative to a retained parent handle, and sets its protected,
inheritable current-user DACL during that same creation call. Existing names are
never adopted. The returned directory handle denies delete sharing, so the owned
root cannot be renamed while in use. `FilePath` accepts only a local basename.
This creates storage; it does not direct RustDesk's configuration or IPC there.

After the owned process tree has stopped, `Cleanup` removes children using a
root-scoped view and deletes the empty root by its retained handle. It never
recursively deletes an absolute path. Content-removal failure retains the locked
directory for a deliberate retry and prevents new path use. Handle-release errors
remain errors on later calls. Cleanup is explicit: a launcher crash can leave
private files behind, so crash recovery/receipt reconciliation remains a gate.
An initialization failure before any artifact is written may also retain an
empty directory if the OS rejects its handle-based removal; it is never adopted
or recursively removed by guessing its name.

The module and both helper CI/signing toolchains require Go 1.26.10. Earlier
Go 1.26 releases before 1.26.9 have the Windows root-operation vulnerability
[GO-2026-6604](https://pkg.go.dev/vuln/GO-2026-6604). The source toolchain change
does not enable Actions or change its permissions. Prepared Windows tests cover
inherited file ACLs, rename denial, filename rejection, busy-file retry and an
outside junction sentinel. Cross-compilation and audit do not replace executing
these tests or proving the complete Windows launcher/receiver lifecycle.

A composed Windows fixture now launches its own test executable in the private
directory, authenticates both ends of the pipe against retained process handles,
exchanges a synthetic ping, stops the contained child and cleans the directory.
It specifically checks that the retained directory handles permit using that
directory as the child's working directory. This fixture is cross-compiled only;
Windows execution, RustDesk startup, signing and receiver consent remain unproven.

An optional, local cross-repository check executes the reviewed authority's actual
TypeScript encryption function under a Node runtime with type stripping, then
passes its ciphertext directly to the Go consumer. It uses a synthetic ticket;
only the public recipient enters Node, and the child receives no caller credentials:

```sh
BIFROST_QS_AUTHORITY_SOURCE=/absolute/path/to/services/quick-support-authority/src/ticket-envelope.ts \
  go test -race -tags quick_support_interop -run TestAuthorityWebCryptoEnvelope ./internal/transport
```

Normal `go test` does not require Node or the authority checkout. This interoperability
check is cryptographic wire-contract proof, not a live Cloudflare or Windows test.

`internal/lifecycle.Run` now owns artifact verification, a private directory,
lease-bounded dual transport routes, suspended Job Object launch, child-bound
pipes and joined teardown. It consumes the supplied lease. The release trust
must be pinned in a signed launcher; cancellation must come from trusted session
end/revocation or local customer stop. It never represents customer consent.

This is an internal integration API, not an executable launcher. The reviewed
child's `--quick-support-private-pipes` entry point, authenticated signed receiver
bootstrap and consent/privileged-packet hooks still need implementation before
this API can launch a usable support client. No fallback to ordinary RustDesk
startup is supplied. The synthetic lifecycle child is only the Go test binary.
Prepared Windows tests cover authenticated dual-pipe stop/expiry, job exit and
private-directory cleanup. Cross-compilation does not establish their execution.

The native child entry point is currently blocked on an absent bootstrap delivery
interface. `Run` passes only the two transport-pipe names and `serve` starts
opaque bridges immediately after process-bound pipe authentication. It sends no
signed `Receiver::from_bootstrap` payload, expected receiver/session identity or
lease-renewal/revocation control messages. Unsolicited remote frames can therefore
be the first framed bytes delivered to the child; they are not launcher metadata.
`TestUnsolicitedPeerFrameIsNotLauncherBootstrap` preserves that boundary and checks
teardown without a live endpoint. Before implementing native startup, define and
implement the authenticated parent-to-child control/bootstrap contract, pin its
issuer in the child, and bind it to the expected session/receiver generation.
Keep receiver consent and privileged-packet admission mandatory after that step.
No production issuer/signing credentials or executable startup path are added here.

The existing verifier fixes claim vocabulary but does not establish these native
control-envelope prerequisites:

- Which reviewed signed application configuration supplies `pinned_issuer` and
  `pinned_key`? They are caller arguments today, with no native application caller.
- Which authoritative record supplies the expected `session_id`, `receiver_id`
  and `generation` independently of the received bootstrap, and how is a consumed
  generation rejected after child restart? The transport lease is not this record.
- What authenticated envelope orders bootstrap, signed lease renewal and terminal
  revocation? `Lease.sequence` orders renewals within one `Receiver`; `revoke` is a
  local method, not an issuer-signed wire event. Neither defines a control channel.

Once resolved, the child must deny peer-frame forwarding until bootstrap is
verified against that independent expected identity, reject stale/replayed or
out-of-order control, and require fresh local consent before privileged traffic.
Revocation and expiry must terminate admission and transport before cleanup.
These are acceptance requirements, not an implemented or authorized new issuer.
Synthetic keys used by verifier tests must never become application trust roots.

## Source-only retained-parent handoff

`contained.StartSuspendedWithParent` is an additive launch variant for the future
receiver host. The existing `StartSuspended` and `lifecycle.Run` are unchanged.
It creates a query/synchronization-only handle to the launcher process and uses
an explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` containing only that handle,
alongside the atomic Job Object attribute. Attribute or process-creation failure
does not fall back to broad inheritance or post-creation containment. The local
copy is closed after creation; the child owns its inherited copy.

The private environment includes `BIFROST_QS_PARENT_HANDLE`, a decimal handle
identifier, without copying the caller environment. This value is not a trust
root, bootstrap signature, PID assertion or consent. The child must capture the
inherited object once, clear its inheritance flag/remove the environment entry
before creating descendants, retain it through the session, verify actual pipe
server identities and independently verify signed launch configuration. This
handoff is not connected to ordinary RustDesk startup and does not enable a
control session. The dedicated control producer, real consent UI and bounded
cancellable receiver host remain required source integration work.

Synthetic Windows fixtures inspect the inherited access mask with NtQueryObject,
compare a deliberately unrelated inheritable event by kernel object identity,
check atomic containment before resume and verify close/cancellation cleanup.
The handle-list API is implemented in a parallel feature function to preserve
the established launch path under the repository's regression-surface rules.
Cross-compilation and vet are source evidence; actual Windows execution in the
existing helper CI job is required before claiming the fixture behavior passed.

## Source-only receiver control delivery

`lifecycle.RunWithReceiverControl` composes the existing verified download,
private session directory, retained-parent contained launch and both transport
routes with a third private pipe dedicated to receiver issuer envelopes. The
existing `Run` path is unchanged. Its child arguments identify the two existing
native pipes and the separate `--quick-support-control-pipe`; these arguments
are names, not authority, and default RustDesk startup remains disabled.

`receivercontrol.Forward` consumes opaque source envelopes, writes one four-byte
big-endian length plus UTF-8 payload per control (1..16 KiB), and closes on source
EOF, invalid framing, write failure, cancellation or bounded deadline. It has no
issuer key, signature bypass or consent flag. The receiver must independently
verify issuer, scope, sequence, expiry and terminal revocation, with an actual
local consent event before dispatch. The caller's source must come from its
existing authorized issuer/session path; this component does not mint controls.

Control pipe acceptance pins the created child exactly as both native routes do.
A control failure cancels the shared lifecycle, closes both transport routes,
terminates the Job Object and joins the control worker boundedly. The synthetic
Windows fixture reads an opaque control before connecting both native routes,
then proves source EOF triggers contained-process/directory teardown. It is
framing/lifecycle evidence, not receiver authorization or consent acceptance.
The independent receiver tests supply that component's cryptographic coverage;
combined real-client, UI, expiry and device acceptance remain unfinished.

Linux in-memory fixtures exercise the maximum frame size, malformed input,
source closure, missing deadline and cancellation after a partial header write.
No live Worker, device, production artifact or new credential is used by these
fixtures. Actual Windows execution is required in normal CI; cross-compilation
alone does not establish the lifecycle result. A cancellable receiver scheduler,
real signed configuration/origin verification and UI/capability wiring are still
required before connecting an application startup hook or enabling control.
