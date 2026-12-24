# Debug log

Both computers keep a log of what happened to their connections. It is plain
text with the local time and the process id, at most 2 MB, and the one before
it (`.old.log`).

| File | Written by |
| --- | --- |
| `%LOCALAPPDATA%\LanPilot\logs\viewer.log` | the app and its remote windows |
| `host.log`, in the service's data folder | the LanPilotHost service and its helper |

**To get them:** open LanPilot, ⋯, **Open logs**. The folder that opens holds
`viewer.log`, and on a computer that can be controlled also a copy of
`host.log` (the original is only for administrators). For a connection that
fails, take the folder from both computers.

They never hold keys, certificates, pairing codes, typed text or clipboard
text. They do hold computer names, IP addresses, pairing ids and errors.

## Reading them

The Viewer, in the order of a connection:

| Line | Meaning |
| --- | --- |
| `session: connecting` | an attempt starts; `connecting again` after a drop |
| `connect <address>: status checked after … ms` | the pairing port answered |
| `connect <address>: admitted after … ms` | the host let it in |
| `connect <address> failed after … ms while …: …` | the step that failed, and why. `opening the secure channels: … wsa=10054` means that the host took the connection and closed it: its `host.log` says why |
| `session: first picture shown after … ms` | since the host let it in |
| `network: nothing sent has been acknowledged for … ms` | the network stands still |
| `picture channel: round trip … ms, sent …, sent again …` | once a minute, for each channel |
| `pictures shown whole=… unfinished=… longest_wait_ms=…` | in that minute; `unfinished` were shown before all of them had arrived |
| `tls_reconnect attempt=… delay_ms=…` | waits, then connects again. `refused=1`: for a minute the other computer has closed every connection before it was secure |
| `clipboard: this computer's cannot be used, trying on: …` | the screen is locked, or which program has the clipboard open; what waits is shared once it `can be used again` |

The host, for the same connection:

| Line | Meaning |
| --- | --- |
| `desktop connection from <address>, pairing <id>: secure channel ready in … ms` | one of the session's channels |
| `desktop connection from <address>, pairing <id> failed after … ms: …` | the secure channel could not be set up |
| `pairing <id> cannot be connected with, …` | Windows does not serve with that pairing's key: `key in Microsoft Platform Crypto Provider` is the TPM, where 0.4.2 and earlier put it. Pair again |
| `desktop connection from <address> refused: …` | not a pairing it knows, or too many at once |
| `pairing from <address> refused: …` | why nobody was asked: a session or another pairing is running, one from there was declined a moment ago, or nobody can be asked |
| `pairing from <address> did not complete: …` | it began, and what ended it |
| `<address> connected to pair or to ask for its status, but said nothing for … s` | a very slow computer, or something else that tries the port |
| `admission for <name>: …` | let in, asking the user, or refused and why |
| `<name> connected again: its session here ends first` | the same computer takes its own session's place |
| `<name> connected: the session here has had no input for a while and ends first` | a window that was left open on another computer gives way |
| `desktop connection from pairing <id> dropped: the Viewer gave this connection up` | the network broke while the session's channels were being made; the next attempt starts from the beginning |
| `Windows video encoder ready after … ms` | until then the picture went as exact blocks |
| `sent in 10 s: video_frames=… kbps=… whole=… unfinished=… link_kbps=…` | what the picture was made of; `unfinished` pictures gave way to a newer one |
| `picture channel: round trip … ms, …` | how the connection fared in those 10 s |
| `Windows clipboard cannot be used, trying on: …` | the same as in `viewer.log`, for this computer's clipboard |
| `Windows desktop session ended: …` | the reason |

Each process also writes its version, the Windows build, and where it crashed
if it did.
