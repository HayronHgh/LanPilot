# When a connection drops

A Viewer window that had a session keeps itself connected until the user
closes it or the other computer ends the session for a reason. This covers
the paired TLS connections (Windows and Mac hosts); `--trace` and
`--probe-seconds` runs keep single-session semantics.

## What counts as a drop

| What happened | The window |
| --- | --- |
| The connection broke, timed out or cannot be made | tries again without end |
| The other computer is there, but closes every connection before it is secure: the pairing was removed there, or it cannot serve it | tries again without end; after a minute of nothing else it also says what helps |
| This computer lost its graphics device (driver restart, sleep) | tries again, at most 3 times in a row |
| The host still holds the session that was lost ("busy") | tries again for 60 s, then it is another device's |
| The host ended the session: Disconnect, revoked, idle, busy, rejected | says so and stops |
| An untrusted certificate, a protocol or decoding error | says so and stops |
| The very first connection fails | says so and stops |

`transport::TlsTransportInterrupted` is the only network error that is
retried, and `cancelled` is not one. When several workers fail together, an
error that may not be retried wins over a lost picture, and that over the
network.

The waits are 1, 2, 4 and then 5 s. A session that held for 30 s starts again
at 1 s; one that dropped sooner does not. The rules are in
`desktop/session_reconnect.hpp` and `viewer/session_loop.hpp`, apart from the
window.

An attempt can lose the network between its first connection and its second.
The host notices within a tenth of a second that the Viewer gave it up and is
ready for the next one. Up to 0.4.2 a Windows host waited 10 s for the second
connection (the interactive preview, `--host-windows`, still does) and took the
next attempt's first one for it, and that attempt's second for the start of
another: a window that tried every 5 s could stay one connection out of step
with a healthy host for ever. After such an attempt the Viewer therefore waits
11 s, whichever Windows host it is. A Mac host starts over after an attempt that
failed, so it cannot stay out of step.

The attempts begin at the address that worked last and go on to the others only
when nobody lets the Viewer in there. What an address of the second kind answers
does not count as the paired computer's answer: that one may be asleep, and
another computer may have its old address by now. Only one that completes the
handshake with another certificate than the paired one ends the attempts from
any address.

## How a dead connection is noticed

- TCP keepalive after 10 s of silence, then every second for 10 s, and at
  most 20 s of resending. A sleeping or unplugged computer is noticed in
  about 20 s on either side, with or without traffic.
- One message may take 20 s to arrive (`connection_stall_limit`): a short
  outage of the network, or a VPN that changes its path, does not end the
  session. A larger message gets the time it needs at 32 KB/s.
- The Viewer sends a heartbeat every 5 s. When the other computer has
  acknowledged nothing for 3 s, a message over the picture says that the
  network is not responding; it goes away by itself.

## A computer that is busy with something else

A build, a game or a long calculation can keep every processor busy. On
Windows the programs that carry a session, on both ends, run one priority step
above ordinary ones (`put_session_first`), still below Windows' own work and
sound. On a 24-thread PC with 49 busy threads, a model of the Viewer's threads
(receive, 4 ms to decode, 2 ms to draw, 60 pictures a second) drew each picture
1.2 to 2.4 s late as an ordinary program and 15 ms late with the step. Ten runs
of `--host-session-loopback` at once under that load were not done after 90 s
before, and took 68 s with it (one alone takes 57 s on a quiet PC). A Mac that
is being controlled tells macOS so (`MacosSessionActivity`): it stays awake and
its timers are not put off; what that brings has not been measured.

The certificates are LanPilot's own, and each end brings what proves them.
Windows does not know their root and could go and look for one on the network:
with a certificate that names a web address where nobody answers, it held up
its own by 15 s and the other computer's by 5 s. Now it does not look there
(`rwn-schannel-fallback-loopback-probe --offline`), and a certificate whose
revocation list is missing or too old is refused as before.

## Reconnecting

The window stays where it is, keeps its size, and shows the attempt over the
last picture. Closing it stops the attempts. Each attempt tries the address
that worked last. Only when nobody lets it in there does it search the LAN
(1.5 s) and try what it found and the recorded addresses: a computer whose
address changed is found again, and one that did not move is not kept waiting.

A new session has new sockets, session identity, decoder, framebuffer and
input state. Nothing of the old one is replayed. Control resumes with a click
on the picture, which is not passed on; until then the keyboard belongs to
this computer. Whether the clipboard is shared stays as the user left it.

The picture comes about a second after the host let the Viewer in: 1.0 s over
14 Mbit/s and 1.1 s over 8 Mbit/s for a 1440p desktop (both ends on one
computer, the link simulated). It is exact blocks until the host's encoder is
made, and video from then on. Up to 0.4.2 a session began with a raw snapshot
of the whole screen: 8.4 s and 14.8 s on the same links.

On the host, a device that drops is admitted again within 2 minutes without a
prompt. When it connects while the host still holds its old session, that one
ends and the new one takes its place at once. A second window of the same
computer does the same; the older window then says that it was replaced and
does not reconnect, so that two windows never take the session from each
other in turn.

Another device reads "busy" and ends nothing, with one exception: a session
that has had no input for 15 minutes gives way to a device that is always
accepted, and its window says that it was idle too long. Nothing else ends the
session of a window that was left open on another computer of yours, and that
window would lock you out. A device that has to ask never ends another's
session. One that is over may still be closing its devices for some 300 ms, so
the host looks again for a second before it says busy. A pointer that rests on
the window is no input: Windows reports a move also when a notification comes or
goes under it, and the Viewer sends the position only when it changed.

A window that comes back by itself is nobody's decision, and perhaps nobody
sits in front of it. It says so after its control hello
(`transport::encode_channel_return`), and the host lets it in only when no
other device is there: it never ends another's session, not even that of
somebody who has only watched for an hour. Told "busy" later than a minute
after the loss, it gives up like any other; connecting anew from there is a
decision again and takes the place of a session without input as above. A
session that came back so counts as used from its last input before the loss,
not from its return: a forgotten window whose connection breaks every now and
then still gives way at once. A Viewer up to 0.4.2 does not say so and counts
as somebody who connects. A Viewer stops saying so to a host that closes the
connection over it, as one before 0.4.3 does. A network that breaks in that
moment changes nothing, unless it stands still for the 5 s after which the host
closes the connection itself.

## What no longer ends a session on the host

- **15 minutes without input** end only the session of a device that has to
  ask. One that is always accepted could come back at any time anyway; its
  session goes on until another always accepted device wants to come in.
- **A changing display.** A mode change, a full-screen app, another desktop
  (UAC, the lock screen), a display driver that restarts, a monitor that is
  plugged in, unplugged or switched off: GDI shows the screen until the
  duplication can be made again. Only a display that gives no picture at all
  for 10 s ends the session. While the primary monitor is not the one in the
  picture, clicks are dropped, because they would land where nobody sees them.
- **Sleep.** The computer and its display stay awake while they are being
  controlled.

## Verification

- `tests/session_loop_tests.hpp`: waits, the busy window, picture failures,
  stable and flapping sessions, on a simulated clock.
- `tests/channel_session_tests.hpp`, `tests/socket_io_retry_tests.hpp`,
  `tests/windows_session_io_tests.hpp`: acknowledgements, keepalive on real
  sockets, deadlines, input while the monitor changes, duplication retries.
- `rwn-input-queue-probe --check-reconnect` and `--check-queues`: the real
  window procedure with a hidden window: the message over the picture, stale
  restart messages, which error wins, closing during a wait, and a network
  that stands still while input goes on.
- `rwn-enrollment-setup-probe --host-session-loopback --capture` (by hand; it
  captures the screen): a host and Viewers with real TLS on this computer:
  the grace, the same device taking its session's place, a window that was
  left open giving way, one that comes back by itself pushing nobody out,
  Disconnect. Without `--capture` it is part of the test
  suite: an attempt whose second connection never came, and one whose second
  is slow.
- `rwn-schannel-fallback-loopback-probe --offline`: a connection between
  certificates that name a web address nobody answers at.
  `--returning-window`: what a window that comes back by itself says to this
  host and to an earlier one, which would refuse it.
- `tests/windows_first_picture_tests.hpp`: the picture while an encoder is
  made, replaced or not to be had, and a session that ends meanwhile.
  `rwn-schannel-fallback-loopback-probe --first-picture` (by hand; it captures
  the screen) does it with the real encoder and real TLS.

Not covered by them: an installed pair of computers over a real network that
drops, a display driver that really restarts, and the Mac host's side.
