# Update reminder (A: notify only) — short design

Approved 2026-12-20 (user picked A first; B, signed auto-install, comes later).

## Intent
LanPilot users learn about a new version without watching GitHub. The app
checks the public GitHub Releases of `HayronHgh/LanPilot` and tells the user;
the user downloads and runs the installer themselves.

## Goals
- The per-user app (`rwn-viewer --app/--tray`) checks
  `https://api.github.com/repos/HayronHgh/LanPilot/releases/latest`
  10 s after start and every 24 h while running; the last check time is kept
  so restarts do not re-check within 24 h.
- A release counts only when its tag is exactly `vMAJOR.MINOR.PATCH`
  (decimal, no leading zeros beyond `0`), is not a draft or prerelease, and is
  greater than `PROJECT_VERSION`.
- Newer version: a banner at the top of the app window
  「有新版本 X.Y.Z」 [下載] [略過這個版本], and one tray notification per version.
- [下載] opens `https://github.com/HayronHgh/LanPilot/releases/tag/vX.Y.Z`,
  built from the validated tag, never from a URL in the response.
- [略過這個版本] hides that version for good; a later version shows again.
- ⋯ menu: 「自動檢查更新」 toggle, default on. Off means no network request.
- Release workflow: pushing a `v*` tag builds `LanPilot-Setup.exe` on
  windows-latest, refuses a tag that differs from `PROJECT_VERSION`, and
  creates the GitHub Release with `LanPilot-Setup-X.Y.Z.exe` and
  `SHA256SUMS.txt`.

## Non-goals / anti-goals
- No download, no install, no running anything from the network (that is B,
  and B needs signature verification first).
- The LocalSystem host service never contacts the network for updates.
- No telemetry: the request carries only `User-Agent: LanPilot/<version>`
  and the GitHub Accept header; nothing about the user, device or pairings.
- A failed, slow or odd check is silent (no error UI) and never blocks or
  slows the UI; the response is capped (1 MiB) and parsed defensively.

## Approaches
- A (chosen): notify and open the release page. Safe without signing.
- B (later): download, verify an offline-key signature and hash, one-click
  install. Needs a signing key and manifest; deferred by the user.

## Left to the builder
WinHTTP vs another system HTTPS API (system TLS validation required); where
the three settings live (enabled, skipped version, last check) as long as it
is the app's existing per-user data root and written atomically; the
banner's exact layout within the UI kit; how the response's `tag_name`,
`draft` and `prerelease` are extracted (the strict trusted-devices JSON
reader rejects unknown keys, so a tolerant top-level scan or reader is fine).
