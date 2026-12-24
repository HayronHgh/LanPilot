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

## The LanPilot app (Windows entry point)

Windows has one entry point, `<install>\LanPilot.exe`
(`%LOCALAPPDATA%\Programs\LanPilot`), the target of the desktop shortcut,
the single Start menu entry and the sign-in Run value. Screens:
[screenshot index](assets/app-2026-12/README.md).

**Launcher routes** (`viewer/product_launcher.cpp`). With no arguments, or
with `--tray` (the Run value `"<install>\LanPilot.exe" --tray`, plus
`--data-root "<root>"` for a non-default data root), the launcher first runs
the unchanged startup check (bootstrap `-CheckOnly`: recovery and integrity).
Only when it passes does it start `<install>\runtime\rwn-viewer.exe` with the
fixed argument `--app` or `--tray`. A failed check shows its reason, except
for a quiet `--tray` launch, which returns an exit code instead.
`--maintenance`, `--check-startup` and an explicit `--connection` still go to
the PowerShell bootstrap; `--connection tls` is the Mac connect.

**App shell** (`viewer/app_window.cpp`). `rwn-viewer.exe --app` / `--tray`
opens one owner-drawn window (the UI kit in `viewer/ui`: theme, DPI scale and
`strings.hpp`, zh-TW and en) per user session (`Local\LanPilot.App`). A
second launch activates the first window; `--tray` starts it hidden. Closing
the window hides it; only the tray menu quits. While it runs, the app holds
the runtime lease (`<data>\maintenance\runtime-in-use.lock`), so an update or
uninstall cannot replace the runtime under it. An update asks it to quit
through a registered message instead.

- **連到其他電腦** (`app_connect_tab.cpp`, `device_list_model.cpp`) merges the
  paired Windows hosts (`hosts.json`), the Mac profile and DNS-SD discovery
  into 我的裝置 and 附近的裝置. DNS-SD does not cross Tailscale or another
  VPN, so a paired Windows host it does not see is checked off the UI thread
  (`host_reachability.cpp`), at most once per 15 s: a plain TCP connect to its
  stored address on port 45444, closed at once without sending a byte. A
  connect that completes shows the host online; the real connect still runs
  the full mTLS. On the host, a connection that closes before its first four
  bytes is dropped without a log line, a policy decision or a prompt.
  This computer's own host service is never listed, probed or offered: a
  discovered entry at one of its adapter addresses (VPN adapters included),
  on loopback, or whose TXT id starts with the device code the 這台電腦 tab
  read, and a paired record with that device id, are left out.
  Pairing by address or MagicDNS name runs the
  existing enrollment in an in-window panel; only the local 相符，配對 click
  approves it. A connect starts fixed commands:
  `rwn-viewer.exe --connect-host <pairing-id> interactive` for a Windows host
  (any route, see [Connecting to an unattended host](#connecting-to-an-unattended-host)),
  and `LanPilot.exe --connection tls` for the Mac.
- **這台電腦** (`app_host_tab.cpp`) shows the hosting switch, this computer's
  name, 8-digit device code and addresses, and the trusted devices with
  一律接受 / 鍵鼠 / 聲音, rename and remove. Its only path to the host's
  trust is the **management-pipe client** (`host_admin_client.cpp`):
  `\\.\pipe\LanPilot.Host`, served by the LanPilotHost service, with the
  server verified (`connect_secure_pipe`, `pipe_server_matches`). Replies are
  untrusted input (at most 64 KiB, parsed strictly). The tab shows only what a
  fresh `list` returns after each change. It never reads
  `trusted-devices.json` or `%ProgramData%`, never creates trust and never
  shows keys. The service refuses changes from anyone but the user signed in
  at the console.
- **Notification-area icon.** The menu has 開啟 LanPilot and 結束 LanPilot, and
  回應連線要求 (the default item) while a consent prompt is open.
- **Consent client.** Plan 1's consent client (`host_tray.cpp`,
  `EmbeddedHostTray`) runs on the app's UI thread. It connects to
  `\\.\pipe\LanPilot.Consent.<session>`, shows prompts only for a pipe served
  by the SYSTEM agent from its own directory, and writes the Run value. The
  prompt and the "being controlled" bar are `WS_EX_NOACTIVATE` windows that
  never take focus by themselves. 回應連線要求 gives the prompt the keyboard
  with the focus on 拒絕 (or 取消 for pairing), never on accept.

**Verified elevation** (`viewer/installed_runtime.cpp`). Installing or
removing the LanPilotHost service is the one elevated step. Setup's optional
host checkbox and the 允許遠端控制 switch use the same helper. It elevates only
the installed runtime's own `rwn-desktop-agent.exe`, and only after the
unelevated caller has:

1. opened the agent share-read only, so neither the file nor any folder above
   it can be replaced while it is open;
2. matched its SHA-256 against the runtime hash inventory the install
   recorded (`<data>\maintenance\program-transaction.json`);
3. found nothing in `runtime\` that the inventory does not list.

The caller then starts it with `runas` (`--install-service` /
`--uninstall-service`) and keeps the handle open until the elevated process
ends. That agent copies itself into `%ProgramFiles%\LanPilot\host`. A
development build outside an installed runtime elevates nothing, so never run
the agent elevated from a build folder.

`rwn-desktop-agent.exe`, `rwn-viewer.exe` and `LanPilot-Setup.exe` take no DLL
from the folder they run from (`platform/windows/System32Only.cmake`). Windows
looks there first for every DLL it does not keep for itself, so a file planted
in a downloads folder beside the installer would otherwise run inside it. Three
rules together prevent it: what the program imports comes from System32 (PE
DependentLoadFlags); every DLL Windows does not keep for itself is loaded late,
when one of its functions is first called; and before any other code of the
program runs, Windows is told to look in System32 only. The first rule alone is
not enough: what an imported DLL needs in turn (`secur32.dll` brings
`sspicli.dll`) is still taken from the program's folder.

No program needs a DLL that Windows does not bring. The Visual C++ runtime is
part of each program: a new computer does not have it, and the installer could
not start there to install it.

## One hybrid visual algorithm for both hosts

The Mac host and the Windows host choose the picture's representation with
one shared implementation, `rwn::desktop::HybridVisualController`
(`desktop/include/rwn/desktop/hybrid_visual.hpp`). A change to the policy is
made there once and reaches both hosts. On the same RWV2 messages:

- while the screen moves: H.264 video (STATE_RESET, IDR, then P-frames);
- after 150 ms without a change: STATE_RESET, then a full exact snapshot,
  drained in bursts that give way to video (STATE_RESET and IDR, never a
  commit) when the screen changes again. The Viewer's ACK of its digest makes
  the picture exact;
- while exact: small changes are exact RAW_RECT transactions, each
  acknowledged. Small means at most 1% of the 16 px tiles changed, at most 8
  merged rectangles and 128 KiB;
- anything larger, an ACK that does not match, a timeout or a recovery
  request: back to video with STATE_RESET and an IDR, then a 500 ms
  cooldown before the next snapshot;
- exact-only: no video at all. Every change is a RAW_RECT transaction up to
  the protocol's limits, every resync a new snapshot. This mode serves a
  Mac in exact-only mode, a Viewer without H.264 and a Windows host whose
  encoder failed.

Each host supplies only small parts through interfaces:

- the exact source (latest capture, its snapshot, the dirty-rectangle
  candidate against the exact base). On the Mac this is the Metal tile
  analyzer; on Windows it is `CpuHybridExactSource`, which uses the same
  tiles, ratio, merge (`merge_dirty_tiles`) and limits on the CPU;
- the video producer's controls: the Mac's VideoToolbox worker behind its
  submission gate, or Windows' Media Foundation encoder, called on the
  visual loop (`WindowsHybridVideo`);
- the wire, the clock and the diagnostics sink.

Platform differences are `HybridVisualPolicy` values, never a second code
path. The Windows host differs in its ACK timeouts and in what it does on a
slow link (`windows_hybrid_policy`). It serves VPN and relay links where the
Mac's LAN values are too short, and every timeout costs a full snapshot:

- RAW_RECT ACK: 1 s (Mac: 100 ms);
- snapshot ACK: at least 4 s, and as long as the snapshot's bytes need at
  1 MiB/s (`snapshot_ack_bytes_per_second`; a 1080p snapshot 7.9 s). The
  Mac starts at 1 s whatever the size.

On both hosts a snapshot whose ACK did not come in time doubles the next
one's timeout, up to 8 s (`snapshot_ack_timeout_max_us`), and an ACK that
comes makes it short again: a Viewer that needs longer (a busy
computer) gets its exact picture after a few tries instead of never. The
Windows host gives up on a snapshot the link would need more than 1.5 s for;
it judges that from half this time on, so that one short stall of a busy
Viewer does not count as a slow link.

The video producers keep
their own encoder settings: the Mac uses a keyframe every second, Windows
every 600 frames, plus the IDR at every transition. Both producers repeat
the last frame up to 5 times after the last change (the tail refresh).

## Windows LAN host preview

The Windows agent can share the logged-in user's unrotated primary display
with the existing Windows Viewer. It uses the same visual and control TLS
channels and the shared hybrid algorithm above
(`desktop-agent/windows_lan_visual.hpp`). Interactive control requires the
host's explicit `interactive` setting and respects Windows session and input
privileges.

A Windows host offers H.264. The 16-byte offer (`RWVO`,
`VisualCapabilityOffer`) follows the 32-byte channel admission in the same
TLS record; an older Viewer reads only the admission. Two of its flags are no
picture formats and never part of the answer: the host shares the text
clipboard, and it reads the mark of a window that comes back by itself (`LPW1`,
4 bytes after the control hello in the same TLS record). A Viewer sends the
mark only to a host whose last offer had the flag, because an earlier one
refuses it. A Viewer that reads
the offer answers once with the `visual_capabilities` reverse-control message
(an older Windows host never receives it, because it never offered): H.264
when its Media Foundation decoder starts, zero otherwise. The first picture
waits for the answer, at most 3 s (`visual_answer_wait`): sent before it, it
could only be a raw snapshot, 15 MB at 1440p. Without an answer the stream is
exact-only for the whole session.
With H.264 negotiated it is the full hybrid policy:

- video at up to 30 fps and the capture size (RWV2 video goes up to
  3840x2160). The bitrate starts at half of 8 Mbps per 1080p of pixels,
  drops when writing a frame blocks the socket for more than half a frame
  interval, and climbs back after a calm second;
- after an IDR request, P-frames that an asynchronous hardware encoder still
  held are dropped until the IDR comes out;
- a new desktop size resyncs and makes a new encoder;
- encoders are made one at a time on threads of their own (`EncoderThreads`):
  a hardware one takes half a second at best and several on a busy computer.
  Until it is there, a Viewer that takes patches gets the picture as those;
  then video covers whatever part of it is still on its way. A session that
  ends does not wait for its encoder, the host's process does;
- an encoder that cannot start or fails (the GPU's Media Foundation encoder
  first, then Microsoft's software encoder), or an odd desktop size, switches
  the session to exact-only; it never ends the session.

The host no longer offers exact restore. After video the shared policy always
refreshes with a full snapshot, so the Viewer does not keep an exact frame.

Each visual message has a deadline that grows with its size: at least 10 s,
or the time to send it at 32 KiB/s. Each 64 KiB piece within it may block
for at most 5 s. A large exact frame over a slow link is therefore limited
by progress, not by one fixed deadline, and a Viewer that stops reading
cannot hold the session.

In a Windows control session, the Viewer shows a local hardware arrow when
DXGI reports a separate visible pointer on the host display. When the pointer
is captured in the desktop image or hidden, the Viewer suppresses that arrow.
Windows pointer shapes and a separate view-only pointer overlay are pending.

A Windows computer can host in two ways. The unattended host (the
LanPilotHost service, below) runs whether or not anyone is at the computer
and serves every device it trusts. The interactive preview host (the
Windows LAN panel, or `--host-windows`) serves one pairing while its window
is open. The Mac path is separate and unchanged by either.

### Unattended host

**Processes.** `rwn-desktop-agent --install-service` (administrator) copies
the agent and its DLLs into the protected `%ProgramFiles%\LanPilot\host`,
registers the LanPilotHost service (LocalSystem, delayed automatic start,
restarted 5 s, 30 s and 60 s after a failure) to run that copy, adds the
firewall rules, sets `SoftwareSASGeneration=1` for services, registers the
event source and creates the host's device id. The service refuses to run
when its program folder is not protected. `--uninstall-service` removes all
of that and keeps the data in `%ProgramData%\LanPilot\host`
(`trusted-devices.json` and the pairings). The service never creates a
window. While hosting is on, it keeps one helper,
`rwn-desktop-agent --host-session`, running as SYSTEM in the active console
session (`winsta0\default`). It starts the helper again for a logon, logoff
or console switch, and after an exit with a backoff from 1 s doubling to
30 s. The service owns the session policy, the pairing gate and every
write to `trusted-devices.json` (`HostServiceCore`), and serves them to that
helper alone on `\\.\pipe\LanPilot.Helper`. A policy grace therefore
survives a helper restart. The helper owns the sockets: TCP 45443 for the
desktop channels and TCP 45444 for pairing and signed status, on every
interface. It shows nothing itself. Every prompt goes to the signed-in
user's tray, `rwn-viewer --tray` (started at sign-in by the HKCU `Run` value
`LanPilot`; it has no notification-area icon), over
`\\.\pipe\LanPilot.Consent.<session>`.

**Pairing.** On TCP 45444, a connection that starts with `LPP1` is a
pairing. The tray shows the comparison to the signed-in user, and the Viewer
side is `--pair-windows-host <host-ip>`. One pairing runs at a time on the
whole host. A source IPv4 whose pairing was rejected or timed out (120 s)
is refused for 60 s. An approved pairing adds a trusted device (at most 64)
with input, sound and the text clipboard on (`allow_input`, `allow_audio`,
`allow_clipboard`) and `always_accept` off. Anything else on 45444 is a status
request, answered only for the pairing it matches.

**Selector and pins.** The desktop listener holds the credentials of every
trusted device. Before TLS the Viewer sends a 16-byte selector, `LPH1`
followed by the 12-byte pairing tag (the first 12 bytes of SHA-256 over the
pairing root certificate). It only chooses which pairing's server
certificate the host presents and carries no trust. Schannel then checks
both sides against that pairing: the Viewer checks the host's pinned
certificate under the pairing's exclusive root, with the paired address as
the certificate label, and the host checks the Viewer's pinned client
certificate. A tampered selector makes the host present another pairing's
certificate, which the Viewer's pin rejects (`TlsPeerNotPinned`; the
Viewer then asks for a new pairing). Both checks use only what the two
computers hold and never look anything up on the network. Credentials are
renewed before expiry between sessions. A failed renewal is retried sooner and
logged.

**Consent and always-accept.** After TLS and the selector lookup, the
service's `SessionPolicy` decides, in this order:

1. another device's session is active → refused as busy ("another device is
   in control"). Two sessions make room first: its own old one, which the
   host has not yet seen drop, and one without input for 15 minutes when this
   device is always accepted;
2. this device was refused less than 10 s ago → refused;
3. `always_accept` is set, or the device's own session dropped less than
   2 min ago → admitted without a prompt;
4. no tray (nobody signed in, the tray not running, or the screen locked)
   → refused ("nobody signed in to answer");
5. otherwise → the tray shows a consent prompt.

The prompt offers Accept, Reject and an **Always accept** checkbox. No
answer within 30 s counts as Reject. A rejection starts the device's 10 s
cooldown. **Always accept** is saved only once the admitted session has
started. Input is granted only to a device with `allow_input`. Only then
does the session offer Ctrl+Alt+Del, which the service sends with SendSAS.
Audio is granted only with `allow_audio`.

**Session policy.** One session at a time. While it runs, the tray shows a
"being controlled" bar with **Disconnect**. A tray that starts during a
session is shown the bar too. The computer and its display stay awake during
a session. The session ends, and the Viewer is told why and does not
reconnect, when:

- 15 minutes pass without activity (input, release-all-input or text
  clipboard; nothing else counts), unless the device is always accepted;
- the device is removed from the trust list (a registry that cannot be
  read is not a removal);
- the Viewer closes;
- the same device connects again: the new session takes the old one's place;
- an always accepted device connects after 15 minutes without input, so that a
  window left open elsewhere does not lock its owner out. A window that comes
  back by itself is not such a device: it reads "busy", and its own session
  counts as used from its last input before the loss
  ([details](session-reconnect.md));
- the person at the host presses **Disconnect**.

**Disconnect** is final. The device gets no grace and is refused for 10 s,
even with `always_accept`. This holds even when the session fails
(an ACK timeout or a transport error) after Disconnect was pressed and
before the helper next checks it. A session that ends with no reason (a
transport error, or the helper stopping for a logoff or restart) is an
unexpected drop. The Viewer reconnects, and within 2 min the same device
is admitted again without a prompt. The grace is used up by that next
session. Idle, removal, Viewer close, Disconnect and a rejected prompt end
it.

**Management pipe.** `rwn-desktop-agent --host-admin <command>` sends one
command to the service on `\\.\pipe\LanPilot.Host`. Only the user signed in
at the console may use it. The commands are:

- `list` (the trusted devices as JSON);
- `set <id> always_accept|allow_input|allow_audio 0|1`;
- `rename <id> <name>`;
- `remove <id>` (it revokes the device at once: its running session ends
  as revoked, then its pairing files, certificate and keys are deleted);
- `hosting [0|1]`.

`hosting 0` ends a running session in the service's policy as a disconnect
on this computer, with no grace and the 10 s cooldown. It then stops the
helper and withdraws DNS-SD. The Viewer sees a drop and cannot reconnect
until hosting is on again. At start the service forgets pairings that no
trusted device refers to.

**Firewall scope.** One inbound allow rule for TCP 45443 and 45444, in the
group `LanPilot`: "LanPilot Host 45443/45444", on every profile and
interface. VPN adapters (Tailscale, Radmin VPN, Hamachi, ZeroTier) are often
on the Public profile, and any unicast IPv4 may pair and connect. The
firewall does not decide who connects: the host closes every peer that is not
a unicast IPv4 before reading a byte, a pairing needs the signed-in user's
consent with the 16-group code comparison (one at a time, with its cooldown),
and a desktop session needs mTLS with the pinned certificates, the policy
decision and the single session slot. The Tailscale-interface rule of older
versions ("LanPilot Host 45443/45444 (Tailscale)") is removed at install,
service start and uninstall. An installed service keeps its old Private-only
rule until the service is installed again. An install that fails puts both
rules back exactly as they were (every property, read and rebuilt through the
rule's automation interface), or removes the rule it added.

Since both ports are open on every profile, silent and flooding peers are
expected. Neither listener reads on its accept loop: a 45444 request head is
read on its own thread within 15 s (a Viewer makes its key after connecting,
which a busy computer can hold up), the rest of a status request within 3 s
more, and 45443 selectors are read, within 2 s, while the listener waits for
the next connection (`core::AcceptGate`). That pre-read stage holds at most 8 connections on 45444
and 32 on 45443; when it is full, a newcomer evicts the oldest connection in
it (reset), so a few sources holding silent connections cannot refuse
everyone. One source may hold 4 of them at once and open 10 connections per
10 s on 45444 and 30 on 45443 (a session opens three channels); a connection
over a per-source limit is reset at once, unread (the [debug
log](debug-log.md) counts them, in one line per 5 s). The 15 s
reachability probe and a normal connect stay far below.

**DNS-SD.** While hosting is on, the service registers
`<computer name>._lanpilot._tcp.local` on each connected Private interface
for port 45443. The TXT is exactly `v=2`, `id=<32 hex device id>` and
`os=windows`. Discovery is only a route hint: a failure to advertise does
not stop hosting, and what it reports never changes trust.

**Event log.** The service writes to the Application log with source
`LanPilot`:

| Event | Meaning |
| --- | --- |
| 100 | connection request (the decision or the prompt answer follows) |
| 101 | accepted |
| 102 | rejected |
| 110 | session start |
| 111 | session end |
| 120 | trust or hosting change |
| 121 | paired |
| 130 | refused to run |
| 131 | service warning, including a failed credential renewal or a helper that cannot start |

Entries hold the device name and a short reason, such as "no activity for
15 minutes", "disconnected on this computer" or "rate-limited: rejected
less than 10 seconds ago". They hold no keys, certificates or other secrets.
The same lines, and how each connection went, are in the [debug
log](debug-log.md).

### Interactive preview host

1. Open the Windows LAN panel on both computers: `rwn-viewer.exe --windows-lan`
   (or `rwn-viewer.exe` alone), from the install's `runtime\` folder or a
   portable build. `LanPilot.exe` opens the LanPilot app instead.
2. On the host, choose its detected Wi-Fi or Ethernet IPv4 address and click
   **Pair this computer as host**. Enter the address shown in the host's
   pairing window on the Viewer, then click **Pair with a Windows host**.
   Approve after comparing the information on both screens.
3. Click **Start sharing** on the host and **Connect to saved Windows host** on
   the Viewer. Either device can select keyboard and mouse control before starting.
   The host must allow it before the Viewer can use it.
4. Close the Viewer when finished. The host keeps listening for the paired
   computer until you click **Stop sharing** or close the host window.

Between sessions the host refreshes signed status and TLS credentials before
expiry, keeping the desktop port bound. New connections use the refreshed
credentials. The status endpoint advertises the credentials installed on the
listener.

Both devices save native keys and pairing state for subsequent connections.
On Windows, this also works over an existing VPN (Tailscale, Radmin VPN,
Hamachi, ZeroTier) or any other unicast IPv4 route. Select the
host's VPN IPv4 address in the Windows LAN panel and enter that address
on the Viewer. The pairing and TLS certificates bind to the selected host
address. A pairing saved for a different address still uses its original
address. The VPN's policy and the host firewall must permit the Viewer to
reach TCP 45444 for pairing and signed status, and TCP 45443 for the desktop.
A Mac host binds only a private LAN address (10.0.0.0/8, 172.16.0.0/12,
192.168.0.0/16; `is_mac_host_ipv4`, exactly what its service profile
accepts): its pairing UI opens no listener for any other address, so it never
commits a pairing its profile would refuse.

The host address is needed only for pairing. The CLI variants remain available:
`--pair-windows-lan <host-ip>`, `--host-windows view-only` on the agent, and
`--connect-windows view-only` on the Viewer. Use `interactive` for explicitly
authorized input. To pair this computer as a Windows LAN host, use the
Windows LAN panel.

### Connecting to an unattended host

A Windows computer running the LanPilotHost service is paired with
`--pair-windows-host <host-ip>` on the Viewer. Each such pairing gets a record
of its own in `%LOCALAPPDATA%\LanPilot\hosts\hosts.json`, with its pairing
state in `hosts\<pairing-id>\`. `--list-hosts` prints the records as JSON.
`--connect-host <pairing-id> [view-only|interactive]` then reaches the host
by any route: the address DNS-SD reports for its device id, then the
record's stored addresses (the paired address, those added with
`--add-host-route` and those that worked before), other addresses before
Tailscale (100.64/10).
DNS-SD does not cross Tailscale or another VPN, so to reach a host paired over the LAN
through its VPN address, add that address once with
`--add-host-route <pairing-id> <ipv4>` (for Tailscale, `tailscale ip -4` on the host shows
it). The command accepts any unicast IPv4 (LAN, Tailscale, Radmin VPN 26.x,
Hamachi 25.x, ZeroTier or public; not 0.x, 224.x-239.x or 240.x and above),
for a pairing id that `--list-hosts` shows, and at most 8 addresses per
host; it changes nothing but the record's address list. Every route is
verified with the same pairing and the paired address as the certificate
label, so pairing over the LAN and connecting over a VPN needs no new
pairing. An
interactive session adds **傳送 Ctrl+Alt+Del** to the window menu.

On first use, a pairing saved by `--pair-windows-lan` is imported as the
first record. Its pairing state stays in the old location until the first
connect through the record verifies the host, and then moves under `hosts\`.

## Optional system audio

For Windows-to-Windows, check **Share this computer's system audio** on the
host's Windows LAN panel before starting sharing, or append `--system-audio`
to `--host-windows`. The default is off. WASAPI loopback captures the host's
default system output, and the paired Viewer opens a separate authenticated
audio socket. This also works with view-only connections. Stop sharing to
change the host's audio permission for the next session.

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
- With exact restore negotiated, the Viewer keeps the last exact frame's id,
  digest and texture while video is shown. A RAW_RECT transaction after
  video, in a new epoch, may name that frame as its base; its pixels are
  patched onto the kept texture, never onto video pixels. No current host
  offers it (the shared hybrid policy refreshes with a snapshot), but the
  Viewer still supports it.
- A picture is shown whole or not yet. A Windows host sends one as a move, a
  coarse picture and exact blocks, in many messages; when both sides speak
  `visual_capability_whole_pictures`, the message that completes the picture
  carries `visual_flag_frame_final`, and the host finishes a picture before it
  starts the next one (for at most 250 ms: then the newest one goes first).
  Without video that next one is planned in the same epoch however much
  changed, and a block counts as half as expensive for every plan that was
  replaced before its turn: a film the link cannot carry goes on everywhere, a
  few pictures a second, and what is typed beside it still goes first. Nothing
  is shown as a coarse picture first then: the exact one waits for quiet, which
  never comes beside a film. The Viewer (`viewer/picture_hold.hpp`) applies the
  parts at once and presents at that message, at a commit or at a video picture.
  Parts still without their end after 250 ms are shown as far as they got; from
  an older host, which marks nothing, after 30 ms. Without this,
  `rwn_visual_bench` had parts of two pictures on the screen together for half of
  the time while a window was dragged over a relay.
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
