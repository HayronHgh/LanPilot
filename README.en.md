# LanPilot

[繁體中文](README.md) · [Documentation](doc/README.md) · [Engineering study guide (繁體中文)](doc/engineering-study-guide.zh-TW.md)

![LanPilot — connected desktops over your local network](doc/assets/lanpilot-cover.png)

LanPilot lets a Windows computer view and control another Windows computer or
a Mac, directly over a local network or a VPN. It combines native capture and
persistent GPU framebuffers: hardware video while the picture moves, exact
pixels once it stops. The controlling side is Windows only. The cover is a
conceptual illustration, not a claim of additional platform support.

**[Download the Windows installer](https://github.com/HayronHgh/LanPilot/releases/latest)**
(`LanPilot-Setup-<version>.exe`; `SHA256SUMS.txt` on the same page verifies it).
The controlling and the controlled computer use the same installer; update both.

## One entry point: LanPilot

Windows has one entry point. Opening **LanPilot** (the desktop shortcut, the
Start menu entry or `LanPilot.exe`) runs the startup check and then opens the
one LanPilot window; at sign-in it starts with `--tray` in the notification
area. There is one window per user session; closing it only hides it.

<p>
<img src="doc/assets/app-2026-12/app-connect-devices_en_light_96dpi.png" width="300" alt="Connect to other computers: my devices and nearby devices">
<img src="doc/assets/app-2026-12/app-this-pc-hosting-on_en_light_96dpi.png" width="300" alt="This computer: allow remote control and trusted devices">
</p>

- **Connect to other computers:** *My devices* lists the paired Windows
  computers and the Mac; *Nearby devices* lists computers found on the LAN.
  *+ Add by address (LAN or VPN)* takes any IPv4 address or a MagicDNS
  name; compare the pairing code on both computers and choose *Match, pair*
  only when every group matches. *Connect* works per paired device: one
  pairing reaches the same computer over the LAN or a VPN. A paired computer
  that LAN discovery cannot see (it is reachable only over a VPN) is checked
  every 15 s and shows *Online* when it answers. This computer never lists
  itself.
- **This computer:** *Allow remote control* decides whether the LanPilotHost
  service accepts connections; when the service is missing, turning it on
  installs it (Windows asks once for administrator approval). *Trusted
  devices* sets *Always accept*, *Keyboard and mouse*, *Sound* and *Clipboard* per device,
  or renames and removes one. Every read and change goes through the host
  service's management pipe; this tab never creates trust or shows keys.
  Windows lets no program use the clipboard while the screen is locked: text
  copied meanwhile arrives once it is unlocked.
- **Connection requests:** when a trusted device asks for control, a prompt
  appears (Deny / Accept, and *Always accept this device*) and declines by
  itself when its countdown ends. While this computer is controlled, a
  *Being controlled by …* bar offers *Disconnect*, and *Hide*, which puts it
  away for this connection only; the tray icon stays red. The prompt never takes the
  keyboard focus; keyboard users choose *Respond to connection request* in the
  tray menu, which puts the focus on *Deny*.
- **Tray menu:** *Open LanPilot*, *Quit LanPilot*, *Respond to connection
  request* while a request is open, and *Show control bar* while the bar is
  hidden.

<img src="doc/assets/app-2026-12/consent-desktop-request_en_light_96dpi.png" width="432" alt="Connection request prompt">

<img src="doc/assets/app-2026-12/controlled-bar_en_light_96dpi.png" width="552" alt="The being-controlled bar with Hide and Disconnect">

**Optional unattended host in setup.** Setup installs into
`%LOCALAPPDATA%\Programs\LanPilot` without administrator rights. With *Allow
this computer to be controlled remotely (needs administrator)* checked,
Windows asks once for administrator approval after the install, and the
LanPilotHost service is installed; unchecked, it can be turned on later in the
*This computer* tab. Only the installed programs elevate for it: before
elevating, `runtime\rwn-desktop-agent.exe` is checked against the hashes the
install recorded, and the folder may hold nothing that list does not name.
Never run the agent elevated from a build folder.

**Tailscale and other VPNs.** Any unicast IPv4 pairs and connects (Radmin
VPN's 26.x, Hamachi's 25.x, ZeroTier and others; only 0.x and 224.x and above
are refused); the pairing code comparison and mTLS still decide who connects.
This is for Windows hosts; a Mac host still binds only a private LAN address
(10.x, 172.16-31.x, 192.168.x), what its service profile accepts.
You can also pair directly with the host's Tailscale address
(`tailscale ip -4`) or MagicDNS name. To reach a computer paired on the LAN
over a VPN later, no new pairing is needed: find its pairing id with
`rwn-viewer.exe --list-hosts`, then run
`rwn-viewer.exe --add-host-route <pairing-id> <VPN IPv4>` once (both in
the install folder's `runtime\`). *Connect* then tries the address LAN
discovery reports and the recorded addresses, other addresses before Tailscale, each
verified with the same pairing.

**A dropped connection comes back by itself.** After a network outage, sleep or
a changed IP address, the remote window stays where it is and keeps connecting
until it succeeds or you close it. The picture then comes as exact blocks, without
waiting for the video encoder; click it to go on. A computer
does not go to sleep while it is controlled. While another program keeps every
processor of a Windows PC busy, the connection and the picture go ahead of it.
A device set to *Always accept* is not disconnected after 15 minutes without
input. Only when another such device wants to connect does a session without
input for that long make room, so a window left open elsewhere does not lock
you out, and a window that comes back by itself pushes nobody out. See
[when a connection drops](doc/session-reconnect.md).

**When it does not connect, read the logs.** Both computers record how far each
connection got and why it failed. In LanPilot choose ⋯, *Open logs*: the folder
holds `viewer.log` (the controlling side) and `host.log` (the controlled side).
They hold no keys, pairing codes, typed text or clipboard text, but they do
hold computer names and IP addresses. See [how to read them](doc/debug-log.md).

See every screen in the [screenshot index](doc/assets/app-2026-12/README.md)
and the manual run in the
[LanPilot app checklist](doc/verification/unified-app-checklist.md).

## Current architecture

**One desktop connection, two or three TLS channels, optional SSH workspace access.**

| Channel | Payload | Product behavior |
| --- | --- | --- |
| Visual TLS | H.265/H.264 video and exact pixels | One remote desktop view |
| Control TLS | Input, framebuffer ACKs, recovery and text clipboard | Input and clipboard require separate grants |
| Audio TLS | The controlled computer's system sound | Opened only when *Sound* is allowed |
| Independent SSH | Commands, builds and file tools | Used when needed; desktop control does not imply shell access |

The channels use separate sockets to the same service port, bound to one
desktop session. Users do not configure independent connection profiles.
Updates preserve pairing, permissions and the selected visual mode; an existing
Exact-only connection must not silently become H.264 or legacy SSH.

**How the picture is sent.**

| | Windows host | Mac host |
| --- | --- | --- |
| Moving | H.265 when the host has a hardware encoder and the Viewer decodes it, else H.264 | H.264 |
| At rest | Patched to exact pixels block by block, the latest changes first | Lossless snapshots/RECT |
| Scrolling, dragging a window | Only the move is sent, then what it uncovered | As any other change |
| A new page, typing | Compressed exact pixels when they cost less than video | RECT for small changes |

A controlled Windows computer adapts its update rate to what is being done. A
picture sent in many small pieces is shown once all of them are there (it waits
0.25 s at most), so that the screen does not mix two pictures; both computers
need a version that can do this.

The Windows window can be resized from every edge or maximized. The remote image
stays centered and proportional, with black bars in unused space. `Ctrl+F` selects
Fit; `Ctrl+1` selects 1:1. Emergency input release: `Ctrl+Alt+Shift+F12`.
Mac-native IME handles composition. Copied text is shared both ways; the
controlled computer can turn it off per device, and the remote window's title bar
menu turns it off there. Text copied before the connection, text a password
manager marks as private, images and files are never sent. At most 8 MB at a
time with a Windows host, 32 KB with a Mac host.

Read the [architecture decision](doc/architecture.md) for tradeoffs. Separate
connections do not eliminate all contention. A commit ACK confirms canonical
framebuffer state, not physical monitor scan-out.

## Installation and testing

The Windows installer is under [Releases](https://github.com/HayronHgh/LanPilot/releases/latest).
**It is not code-signed and has not passed all public-release acceptance gates
yet**; Windows may warn about an unknown publisher. There is no Mac download,
only an installer builder and a personal route for already-paired computers. Never distribute a developer's keys, certificates or personal profile
as another user's setup material.

**Windows 11 or Windows Server 2022, or later**, is needed: connections use TLS 1.3
only, which Windows 10 does not have. The installer checks this first and says so.
A Windows without the media features (N and KN editions without the Media Feature
Pack, a Server without the Media Foundation feature) has no video codec: between
two Windows computers the picture then goes as exact pixels, and connecting to a
Mac needs the Media Feature Pack (on a Server, the feature).

- **Two Windows computers:** run the installer on both, turn on *Allow remote
  control* on the one to be controlled, then pair from *Connect to other
  computers* on the other. Running a newer installer updates a paired computer
  and keeps its pairing. A Windows computer that was paired by 0.4.2 or earlier
  and could never be connected to: update both, then choose *⋯* → *Pair again* for
  it on the other one ([why](doc/debug-log.md)).
- **An existing paired Windows/Mac installation:** use its
  [personal installers](doc/personal-installers.md), then open the single Windows
  **LanPilot** shortcut and choose *Connect* on the remembered computer. No certificate
  entry is needed; native OS consent may still be required.
- **A new Mac/account:** do not use someone else's personal package.
  Native pairing, installation and update code exists, but complete clean-account
  acceptance, production signing and notarization remain separate gates.
- **macOS consent:** Screen Recording is needed for desktop capture and
  Accessibility for input. The app must not approve these silently. Testing the
  existing-pair personal route does not require buying an Apple Developer
  membership or disabling security checks.

[Product status](doc/product-status.md) · [Convergence checklist](doc/release-convergence.md) ·
[Install/update acceptance](doc/install-once-release-acceptance.md)

## Preserved version lines

| Line | Architecture | Role |
| --- | --- | --- |
| v0.1 | H.264 + SSH | Historical baseline |
| v0.2 | Snapshots/RECT + SSH, with H.264 available | Historical evolution |
| v0.3 | Visual TLS + control TLS + audio TLS; Windows hosts, H.265 | Previous line |
| v0.4 | Block-by-block exact pictures, move detection, exact pixel coding (Windows hosts) | Current line |

These describe evolution, not completed acceptance. Changes per version are under
[Releases](https://github.com/HayronHgh/LanPilot/releases). The previous public
source remains in the [historical branch](https://github.com/HayronHgh/LanPilot/tree/legacy/pre-convergence-20261115)
and existing commits. Private research history is not imported. The
[legacy SSH installation guide](doc/desktop-preview-install.md) remains available
for explicitly selected compatibility use.

## Build and verify

Use CMake 3.25+, a C++23 compiler and native SDKs. On Windows, use a configured
Visual Studio development environment. The Mac installer requires universal2:

```sh
# Windows
cmake -S . -B build/dev -DRWN_BUILD_TESTS=ON

# macOS
cmake -S . -B build/dev -DRWN_BUILD_TESTS=ON "-DCMAKE_OSX_ARCHITECTURES=arm64;x86_64" -DCMAKE_OSX_DEPLOYMENT_TARGET=13.0

# After configuring on the selected platform
cmake --build build/dev --config Release --parallel 4
ctest --test-dir build/dev -C Release --output-on-failure
```

CI covers Windows/MSVC and Mac universal2. Workflow/security tests and native
package probes do not replace human display/input, restart/update, soak or
physical input-to-photon acceptance. Follow the [build/package guide](doc/public-guide.md)
to stage the product component; do not distribute a development directory.

## License

Personal, non-commercial use is free. Commercial use, including company work and
freelance services, requires prior written permission from **HayronHgh**. See
[LICENSE](LICENSE). This is source-available software, not an unrestricted
open-source license.

[Contributing and English commit conventions](CONTRIBUTING.md)
