# One desktop session, optional SSH work

This is the architecture decision for release convergence. It distinguishes
implemented mechanisms from product acceptance. It does not promote an
experimental visual mode or claim a new latency result.

![LanPilot channel ownership and data flow](assets/lanpilot-architecture.svg)

## Decision

Keep two independently buffered TCP/TLS connections for the desktop, bound to
one authenticated desktop session. Use the existing SSH service only when a
user or authorized tool needs remote workspace operations. Ordinary desktop
viewing must not depend on an SSH session being alive.

The product presents one remembered computer and one Connect action. Visual and
control sockets are internal details, not separate profiles or permissions the
user must configure. Screen viewing, input, clipboard and Agent operations are
distinct grants; a successful socket handshake does not grant all of them.

| Plane | Payload | Connection / lifetime | Owner in current source |
| --- | --- | --- | --- |
| Visual | RWV2 H.264, full snapshots, exact rectangles and state transitions | Desktop TLS socket; shares admission and cancellation with control | `desktop-agent/tls_preview.hpp`, `viewer/tls_preview.hpp` |
| Control | RWC1 input, canonical framebuffer ACKs, recovery requests; opt-in text clipboard | Separate desktop TLS socket to the same listener port | `viewer/main.cpp`, `desktop-agent/main.cpp` |
| Workspace | Commands, builds and file operations explicitly requested through SSH tools | Independent SSH connection, created when needed | Existing OS SSH service; not a third desktop TLS role |

The two desktop wrappers each hold an array of two channels. Their shared
admission is defined in `transport/include/rwn/transport/channel_session.hpp`.
SSH login works independently; a fully integrated, workspace-scoped Agent
product must not be inferred from that capability. See the
[engineering study guide](engineering-study-guide.zh-TW.md).

## Windows LAN host preview

The Windows agent can share the logged-in user's unrotated primary display
with the existing Windows Viewer. It uses the same visual and control TLS
channels. An idle desktop receives an initial snapshot, and the host sends
byte-exact rectangular updates for changes within the rectangle budget.
Larger updates use a fresh snapshot. Interactive control requires the host's
explicit `interactive` setting and respects Windows session and input privileges.

This development entry point uses pre-provisioned identities. Each computer
needs its own certificate and private key in CurrentUser/My. The host certificate
needs server authentication usage and a subject alternative name that matches
the address used by the Viewer. The peer needs client authentication usage.
Both sides need the pairing CA and its current signed CRL. Use the peer's
SHA-256 fingerprint and the local certificate's SHA-1 store thumbprint.

Run the host in the desktop user's session. Use a private IPv4 address that
belongs to that computer. Keep the host process open for the connection.

```powershell
rwn-desktop-agent.exe --stream-windows-lan <host-ip> <port> <host-sha1> <viewer-sha256> <absolute-root.der> <absolute-crl.der> view-only
```

On the other computer, open a connection to that address and port.

```powershell
rwn-viewer.exe --tls <host-ip> <port> <viewer-sha1> <host-sha256> <absolute-root.der> <absolute-crl.der> view-only exact-only
```

Use `interactive` in both commands when you want to share keyboard and mouse.
The host preview handles one session per process. The Windows host installer,
first-time pairing UI and cross-machine acceptance are follow-up work.

## Optional system audio

For a development session with matching Mac and Windows builds, append
`--system-audio` to the Mac agent's existing `--stream-visual-tls` arguments,
after the client OCSP response path. It can be used with `--clipboard-text`.
The Mac host grants audio explicitly and the updated Viewer opens a third TLS
socket to the same listener. Leave the option off for older Viewers.

The audio socket uses the same verified peer and desktop session identity.
ScreenCaptureKit captures Mac system output, and the Viewer plays it via
WASAPI. The wire format is stereo PCM16 LE at 48 kHz, in fixed 20 ms frames
(3,840 bytes each, 1.536 Mbit/s before transport overhead). Playback starts
as frames arrive. This mode provides independent playback without clock
synchronization to the visual stream.

Audio is available to a paired viewer independently of keyboard/mouse and
clipboard grants. Audio failure after connection stops audio without cancelling
the desktop. Closing the desktop closes audio too. SSH remains the independent
workspace connection. The personal installers do not enable the audio option.

## Why keep separate visual and control connections?

A snapshot is a bulk transfer, while a mouse-button edge or exact commit ACK
has a small payload and a latency-sensitive deadline. Separate application
queues, socket buffers and cancellation paths let these workloads be scheduled
independently. Agent build output must not own the desktop writer or its locks.

This is isolation, not a measured speed guarantee. Both connections still share
the LAN, CPU, memory bandwidth and OS scheduling. TCP ordering still applies
within each connection. Also, a single TCP connection is full duplex: outbound
visual bytes do not inherently sit ahead of reverse-direction input bytes in
one queue. Comparing architectures requires a workload experiment, not merely
counting sockets. The historical ACK improvement came from removing synchronous
framebuffer readback/hash work before ACK creation, not from socket count.

Control currently includes text clipboard. Its writer selects input before a
pending clipboard message, but a message already being written is not preempted.
Measure large-text transfer against input/ACK tails before claiming complete
isolation. Do not put general file payloads on this writer. Independent SSH
file transfers should also be rate-limited when competing with desktop traffic.

## Simplification boundaries

1. **One configuration owner:** remember the peer and protected identity
   references once; never ask users to configure visual and control separately.
2. **One desktop lifetime:** authenticate both sockets, then admit input. If
   either fails, cancel the sibling and release pressed input. Reconnect creates
   a new session, decoder/framebuffer state and input epoch. It must not replay
   old key events or silently re-enable clipboard synchronization.
3. **Optional workspace access:** desktop control does not confer shell rights.
   SSH stays independent; disconnecting it must not freeze the remote desktop.
4. **One installed entry per OS:** one launcher, one supported install location,
   protected state outside replaceable program files. Preserve working legacy
   state until migration and rollback have been verified.
5. **Explicit release selection:** package from the allowlisted source export.
   Keep research logs, private profiles, keys and Git history local. Keep useful
   historical v0.1/v0.2 sources in version control, not duplicate user shortcuts.

Do not remove the SSH compatibility implementation merely because direct TLS
exists: personal installations and rollback can still depend on it. Its removal
requires a call-site/package audit plus a successful replacement installation.
Do not introduce a new transport, cryptographic scheme or generic scheduler to
achieve this cleanup.

## Visual correctness contract

- SCK buffers are temporary sources, not retained exact bases. Persistent
  Metal-owned resources hold canonical BGRA8 source/base/target pixels.
- Exact means byte equality in the canonical format. It is not a perceptual
  threshold and does not imply equality with a color-managed physical monitor.
- Snapshot/rect transfers update a Windows working texture. Only a complete,
  validated transaction can replace the committed texture.
- ACK means canonical framebuffer commit, not `Present`, scan-out or photon time.
- Session, representation epoch and frame/base IDs serve different purposes.
  Stale callbacks and ACKs cannot restore a cancelled epoch.
- Returning from exact to video cancels incompatible work and requires a fresh
  video epoch/IDR. A previous P-frame must not become an accidental recovery base.
- Latest wins during motion; the final valid state must drain without another
  input or capture event. Compressed reference-dependent frames cannot be dropped
  as if they were independent cursor positions.

## Release gates and next evidence

| Gate | Required evidence |
| --- | --- |
| Source closure | Export includes every build/test/installer resource; no private state/history; exact manifest hashes |
| Native build | Windows and Mac build/CTest from the same exported source; record commit and toolchains |
| Installation | Install, relaunch, update, rollback and uninstall on the supported personal pair; settings/keys preserved |
| Desktop lifetime | Offline start, rapid reopen, disconnect, sleep/reconnect, close with no owned process left behind |
| Correctness | Snapshot/rect hash probes, stale-epoch rejection, final generation convergence, input release |
| Performance | Same workload/mode/resolution: p50/p95/p99 input and ACK, callback-to-present, bandwidth, queue depths, exact residency |
| Public claims | Separate automated evidence, human observations, unrun gates and signed production distribution |

Native signing/notarization and clean-machine first-pair acceptance remain
separate from the explicitly requested personal, existing-pair installers.
Neither route permits disabling trust checks or silently granting OS consent.

See [product status](product-status.md), [personal installers](personal-installers.md)
and [release acceptance](install-once-release-acceptance.md). Historical reports
do not replace acceptance of the exact candidate being published.
