# Update Reminder Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The app tells the user when a newer LanPilot release is on GitHub; tags publish releases.

**Architecture:** A platform-free `UpdateCheck` core (tag parsing, version compare, due/skip policy, response scan) with an injectable fetch; a WinHTTP fetch; the AppWindow banner, tray notice and ⋯ toggle; a tag-triggered release workflow.

**Tech Stack:** C++23, Win32/WinHTTP, CMake/CTest, GitHub Actions.

**Spec:** docs/superpowers/specs/2026-12-20-update-reminder-design.md

## Global Constraints
- Endpoint exactly `https://api.github.com/repos/HayronHgh/LanPilot/releases/latest`; headers only `User-Agent: LanPilot/<PROJECT_VERSION>` and `Accept: application/vnd.github+json`.
- Release page opened exactly `https://github.com/HayronHgh/LanPilot/releases/tag/v<X.Y.Z>` from the validated tag.
- Tag grammar `v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})`; draft or prerelease true → ignored.
- First check 10 s after start, then every 24 h; last-check time persisted; response cap 1 MiB; request timeouts ≤ 15 s; off the UI thread.
- Strings (zh-TW / en) in `viewer/ui/strings.hpp`: 有新版本 {v} / Version {v} is available; 下載 / Download; 略過這個版本 / Skip this version; 自動檢查更新 / Check for updates automatically.
- Tests never touch the network. Never start the real app, write the Run key, or touch HKLM/Program Files.
- Host service unchanged.

## Review Focus
1. A response with unexpected shape (HTML error page, 403 rate limit JSON, truncated body, nested `tag_name` inside `assets`) → no banner, no crash.
2. Tag `v0.3.0-beta`, `v00.3.1`, `V0.3.1`, `0.3.1`, huge numbers → ignored.
3. Network down / proxy / DNS failure / slow server → UI stays responsive; quitting the app while a check runs does not hang or crash.
4. Skipped version then an even newer release → banner returns; toggle off → zero requests.
5. A tag that differs from PROJECT_VERSION → release workflow fails before creating a release.

---

### Task 1: Update check in the app

**Files:** Create `viewer/update_check.hpp/.cpp` (core + WinHTTP fetch); modify `viewer/app_window.cpp/.hpp`, `viewer/ui/strings.hpp`, `viewer/ui/render.cpp` (screens), `viewer/CMakeLists.txt`, `tests/CMakeLists.txt`, the probe in app_window.cpp.

**Interfaces (produces):**
- `std::optional<Version> parse_release_tag(std::string_view tag)`
- `std::optional<Version> latest_release_version(std::string_view response)` — top-level `tag_name`, `draft`, `prerelease` only; refuses > 1 MiB or malformed.
- `bool update_check_due(std::optional<std::chrono::system_clock::time_point> last, time_point now)`
- `std::wstring release_page_url(const Version&)`
- `UpdateSettings { bool enabled = true; std::optional<Version> skipped; std::optional<time_point> last_check; }` load/save in the app data root (atomic).
- `using UpdateFetch = std::function<std::optional<std::string>()>;` production = WinHTTP.

- [ ] Write failing unit tests for the five Review Focus inputs (1, 2, 4) and the URL/due policy; run; expect FAIL.
- [ ] Implement the core; tests pass.
- [ ] Wire AppWindow: background check with injected fetch, banner with 下載 / 略過這個版本, one tray notice per version, ⋯ toggle; quitting cancels or detaches safely (Review Focus 3).
- [ ] Extend the app-layout probe with a fake fetch: banner shown, skip hides it, newer shows again, toggle off → fetch never called; `--render-screens` adds the banner (light/dark, 100 %/200 %).
- [ ] Full ctest green; commit `feat(app): remind about new releases on GitHub`.

### Task 2: Release workflow

**Files:** Create `.github/workflows/release.yml`; modify `doc/public-guide.md` (how to release).

- [ ] On `push: tags: ['v*']`, windows-latest, `permissions: contents: write`: configure Release with tests off, fail unless the tag equals `v` + `PROJECT_VERSION` (read from CMake), build `LanPilot-Setup`, copy to `LanPilot-Setup-X.Y.Z.exe`, write `SHA256SUMS.txt`, `gh release create` with both assets (not draft, not prerelease).
- [ ] Only first-party actions (`actions/checkout`), pinned by full commit SHA.
- [ ] Document: bump `project(... VERSION)`, commit, `git tag vX.Y.Z`, push the tag.
- [ ] Commit `build(release): publish tagged releases with the installer`.
