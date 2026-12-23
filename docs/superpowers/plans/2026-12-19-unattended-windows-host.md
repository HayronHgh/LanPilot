# Unattended Windows Host (Plan 1 of 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Execution (user's choice):**
> - Each task is done by a fresh implementer subagent and then checked by a fresh reviewer subagent before the next task starts.
> - The implementer receives the task's **Review criteria** and the **Review gate** below *before* writing any code.
> - The reviewer checks exactly those items, plus correctness against the spec. It reports pass or fail per item, with file:line evidence.
> - A failed item goes back to the same implementer; the task is not done until every item passes.

**Goal:** A Windows PC runs a LocalSystem service that keeps a SYSTEM helper listening in the console session. Several paired controllers can reach it over LAN or Tailscale by any address, with consent, always-accept, per-device permissions, activity-based expiry, LAN discovery and lock-screen control.

**Architecture:**
- Keep the existing LPP1 enrollment unchanged: one root, server leaf and client leaf per pairing.
- Two small transport changes:
  - The certificate's IP is used only as a verification label, separate from the address the controller connects to.
  - A 16-byte pre-TLS selector (`LPH1` + 12-byte root tag) lets one listener choose that pairing's credentials.
- A new `rwn_host` library holds the platform-free policy (trust registry, session policy, consent wire format).
- Windows-only code lives in `platform/windows` (stores, pipes, service, desktop following) and `desktop-agent` (helper orchestration).
- Plan 2 (`docs/superpowers/plans/2026-12-19-unified-lanpilot-app.md`: unified LanPilot window, restyled setup, installer elevation, Mac import) runs after this plan is merged. This plan ships a minimal Win32 consent prompt and a CLI for testing.

**Tech Stack:** C++23, CMake/Ninja, MSYS2 UCRT64 GCC. Win32: Schannel, CNG, WTS, SCM, DnsServiceRegister/Browse/Resolve, named pipes, ReportEventW, INetFwPolicy2. Existing test runners: `tests/flow_unit_tests.cpp` (`runner.run`) and the probe executables in `tools/` registered in `tests/CMakeLists.txt`.

**Spec:** `docs/superpowers/specs/2026-12-19-unified-app-and-unattended-host-design.md`. §5.4 was revised while planning; read the revised version.

## Global Constraints

- **Ports:** desktop TCP 45443, pairing and status TCP 45444 (`platform::enrollment::pairing_port`). IPv6 is not opened.
- **Admissible source addresses:** 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, 127/8. Every other source is closed before any bytes are read.
- **Firewall:** TCP 45443 and 45444 are allowed on the Private profile and on the Tailscale interface whatever its profile. Never on other Public networks. DNS-SD is advertised only on Private interfaces.
- **Session expiry:** deadline = last activity + 15 min.
  - Activity counts: input_event, release_all_input, text_clipboard.
  - Activity does not count: keyboard_state, frame_commit_ack, request_full_snapshot.
- **Consent:**
  - 30 s timeout counts as reject.
  - No tray in the session counts as reject.
  - A device rejected less than 10 s ago is rejected again without asking.
  - Grace: the same device reconnecting within 2 min of a drop is admitted without asking. Explicit disconnect and idle expiry cancel the grace.
- **Pairing:**
  - Always accepted on 45444; the controller initiates.
  - One pairing at a time.
  - After a reject or the 120 s timeout, the same source IPv4 is closed without reading for 60 s.
  - No tray means pairing is rejected.
- **Sessions:** one active session; a second admitted device gets `busy`.
- **Grants:** each session gets exactly the device's stored `allow_input` and `allow_audio`.
- **Storage** (DACL: SYSTEM and Administrators full control, nothing else):
  - `%ProgramData%\LanPilot\host\trusted-devices.json`
  - `%ProgramData%\LanPilot\host\device-id`, 16 random bytes as 32 hex characters
  - `%ProgramData%\LanPilot\host\pairings\<pairing-id>\`, where pairing-id is 24 hex characters equal to the tag
- **Host keys:** machine-scope CNG (`NCRYPT_MACHINE_KEY_FLAG`, non-exportable). Certificates go in `LocalMachine\MY`.
- **Service:** name `LanPilotHost`, auto start, failure restarts after 5 s, 30 s and 60 s.
- **Pipes:**
  - Management: `\\.\pipe\LanPilot.Host`.
  - Consent: `\\.\pipe\LanPilot.Consent.<session-id>`.
  - Helper to service: `\\.\pipe\LanPilot.Helper`.
- **DNS-SD:** service `_lanpilot._tcp.local`, port 45443, TXT `v=2`, `id=<device-id>`, `os=windows`. The instance name is the computer name.
- **Event log:** source `LanPilot`, Application log.
- **Mac host:** never send the selector to it, and do not change Mac code paths.
- **Commits:** author `HayronHgh <92578582+HayronHgh@users.noreply.github.com>`, with the `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` trailer. Work on branch `feat/unattended-host`, fast-forward into `main` and push when the plan is done. No PR.

## Review Gate (applies to every task)

The reviewer fails the task if any of these is not true:

- **G1 Tests:** the task's new tests exist, failed before the change (the implementer shows the failing run), and pass after it. Full `ctest` on Windows passes with output shown, and no existing test was weakened or deleted.
- **G2 Fail closed:** every parse, verify, pipe, store or policy error ends in "reject / no session / no trust". No path turns an error into admission, and no `catch (...)` swallows an error and continues serving a peer.
- **G3 Bounds:** every length, count or size that comes from the network, a pipe or a file is checked against a fixed cap before allocation or use.
- **G4 Privilege:** no window, message box or other UI is created by a SYSTEM process. No secret, key, PIN, token or private path is printed or logged.
- **G5 Scope:** only the task's listed files change, unless there is a stated reason. No new third-party dependency. The Mac code paths are byte-for-byte unchanged unless the task says otherwise.
- **G6 Style:** follows the surrounding code. Line endings match each file's existing ones, and new files use LF.
- **G7 Commit:** one commit with the task's message, the author from Global Constraints, the Co-Authored-By trailer, and nothing unrelated staged.

## Review Focus

1. **Host IP changes after pairing** (DHCP renew, or paired on LAN and reached over Tailscale). The connection must still succeed with the same pins. Test in Task 1: connect by a different address with `expected_server_name` set to the label.
2. **A controller whose pairing was revoked keeps reconnecting.** It must be closed at the selector with no prompt and no event flood. Test in Task 2: unknown tag closes. Test in Task 4: revoked device removed from `find_by_tag`.
3. **The user logs in or out while connected.** The helper restarts; the controller reconnects within 2 min without a new prompt. Test in Task 5: grace admits the same device after a drop and denies it after idle expiry.
4. **The tray is not yet running right after logon** while a non-always-accept device reconnects. Grace must still admit it. Test in Task 5: `decide()` with `tray_available=false` and a valid grace returns `admit`.
5. **`trusted-devices.json` is corrupt or truncated** (power loss). The host must fail closed (no devices) and must not crash-loop. Test in Task 4: a truncated file loads as an error, `TrustRegistry::load` throws, and the helper logs it and serves no sessions.

---

### Task 1: Separate connect address from verification name (controller side)

**Files:**
- Modify: `platform/windows/include/rwn/platform/windows/schannel_transport.hpp`, `platform/windows/src/schannel_transport.cpp`
- Test: `tools/schannel_fallback_loopback_probe.cpp` (new case `--label-mismatch`), registered in `tests/CMakeLists.txt` as `lanpilot-schannel-label-address`

**Interfaces:**
- Produces: `SchannelFallbackClientOptions::expected_server_name` (`std::wstring`, empty means use `endpoint.host`). It feeds both `InitializeSecurityContextW`'s target name and `SSL_EXTRA_CERT_CHAIN_POLICY_PARA::pwszServerName`. The socket still connects to `endpoint.host`.

**Review criteria:**
- R1.1 The server certificate SHA-256 pin and the exclusive-root chain check still run on every connect, whatever `expected_server_name` is.
- R1.2 The probe shows both outcomes: a matching label passes, and a mismatched name with no override fails.
- R1.3 With the field empty, behaviour is identical to before (all existing Schannel tests unchanged and passing).
- R1.4 Names over 253 characters, and names with embedded NUL, are rejected by validation.

- [ ] **Step 1: Write the failing probe case.** Use the probe's existing loopback certificate (IP SAN 127.0.0.1).
  - Connect to endpoint `localhost` with `expected_server_name=L"127.0.0.1"`: expect success.
  - Connect to `localhost` with the field empty: expect a chain-policy failure exception.
- [ ] **Step 2: Run `ctest -R lanpilot-schannel-label-address`.** Expected: FAIL (unknown field / first connect fails).
- [ ] **Step 3: Implement.** Store `target_name_` from `expected_server_name` when it is non-empty; leave the connect path alone. `validate_schannel_fallback_client_options` rejects names over 253 characters.
- [ ] **Step 4: Run the test.** Expected: PASS. All existing ctest tests still pass.
- [ ] **Step 5: Commit** `feat(transport): verify Windows hosts by paired label, not connect address`.

### Task 2: Pre-TLS pairing selector

**Files:**
- Create: `transport/include/rwn/transport/pairing_selector.hpp`, `transport/src/pairing_selector.cpp` (add to `transport/CMakeLists.txt`)
- Modify: `schannel_transport.hpp/.cpp` (client option and listener)
- Test: `tests/flow_unit_tests.cpp` (codec), `tools/schannel_fallback_loopback_probe.cpp` (case `--selector`)

**Interfaces:**
- Produces (`rwn::transport`):
  - `inline constexpr std::size_t pairing_selector_bytes = 16;`
  - `using PairingTag = std::array<std::byte, 12>;`
  - `PairingTag pairing_tag(std::span<const std::byte> root_der);` gives the first 12 bytes of `core::sha256(root_der)`.
  - `std::array<std::byte,16> encode_pairing_selector(const PairingTag&);` gives ASCII `LPH1` + tag.
  - `std::optional<PairingTag> decode_pairing_selector(std::span<const std::byte,16>);` returns `nullopt` on a bad magic.
  - `std::string pairing_id(const PairingTag&);` gives 24 lowercase hex characters.
- Produces (`rwn::platform::windows`):
  - `SchannelFallbackClientOptions::pairing_tag` (`std::optional<transport::PairingTag>`), written immediately after TCP connect.
  - `SchannelDesktopServerOptions` gains `bool certificate_in_machine_store{}` and `bool legacy_no_selector{}`.
  - `SchannelDesktopListener(std::vector<SchannelDesktopServerOptions>, std::string_view bind_ipv4, std::uint16_t port)`; the old single-option constructor delegates.
  - `update_credentials(std::vector<SchannelDesktopServerOptions>)`.
  - Accepted channels expose `transport::PairingTag pairing_tag() const` through a new `SchannelDesktopChannel` interface returned by `accept`.
- Listener behaviour:
  - The listener reads exactly 16 bytes within 5 s and selects the options whose `pairing_tag(root_der)` matches.
  - An unknown tag, bad magic or timeout closes the socket and continues the accept loop. It is not returned and not thrown to the caller.
  - With exactly one options entry whose `legacy_no_selector` is true, the listener keeps today's behaviour (no selector read). The existing `--host-windows` path uses this until Task 9 replaces it.

**Review criteria:**
- R2.1 The listener reads exactly 16 bytes before the handshake, never more, so no TLS byte is consumed. A slow sender is cut at 5 s.
- R2.2 An unknown tag, bad magic, short read or timeout closes only that socket. Accept continues, and nothing about which tags exist is revealed (same close behaviour for every failure).
- R2.3 The chosen credentials come only from the tag; the client pin in that credential set is still enforced (the probe shows client B cannot complete with A's pin).
- R2.4 `update_credentials` swaps the whole set atomically for later accepts, and in-flight handshakes keep their set.
- R2.5 The client writes the selector only when `pairing_tag` is set. Every Mac and legacy call site leaves it unset.
- R2.6 `legacy_no_selector` works only with exactly one credential set, and the constructor rejects any other combination.

- [ ] **Step 1: Write failing tests.**
  - `pairing_selector_round_trips_and_rejects_bad_magic`: `decode(encode(t))==t`; flipping byte 0 gives `nullopt`; `pairing_id` of tag `00 01 … 0b` is `"000102030405060708090a0b"`.
  - Probe `--selector`: the listener has two credential sets A and B. A client with tag B connects and pins B's server cert. A client with an unknown tag gets a connection reset, and the listener still accepts the next valid client.
- [ ] **Step 2: Run them.** Expected: FAIL (symbols missing).
- [ ] **Step 3: Implement** the codec, then the client write and the listener selection.
- [ ] **Step 4: Run flow tests and the probe.** Expected: PASS. Existing tests pass.
- [ ] **Step 5: Commit** `feat(transport): select Windows host pairing credentials before TLS`.

### Task 3: Machine-scope enrollment stores and admissible-source filter

**Files:**
- Modify: `platform/windows/include/rwn/platform/windows/enrollment_{key,identity,journal}.hpp` and their `.cpp`, plus `schannel_transport.cpp` (server store selection and source filter)
- Create: `platform/windows/include/rwn/platform/windows/host_paths.hpp`, `platform/windows/src/host_paths.cpp`
- Test: `tools/enrollment_journal_fixture.hpp` users and `tests/flow_unit_tests.cpp`

**Interfaces:**
- Produces:
  - `enum class EnrollmentScope { user, machine };`
  - `std::unique_ptr<core::enrollment::KeyStore> enrollment_key_store(EnrollmentScope = EnrollmentScope::user);`
  - `std::unique_ptr<core::enrollment::IdentityStore> enrollment_identity_store(EnrollmentScope = EnrollmentScope::user);`
  - `std::unique_ptr<core::enrollment::FileEnrollmentJournal> enrollment_journal_at(const std::filesystem::path& directory, EnrollmentScope);` (`machine` applies the SYSTEM and Administrators DACL)
  - `host_paths.hpp`:
    - `std::filesystem::path host_data_root();` gives `%ProgramData%\LanPilot\host`, created with the protected DACL.
    - `std::filesystem::path pairing_directory(const transport::PairingTag&);`
    - `std::string host_device_id();` creates the value on first call.
  - `bool admissible_source_ipv4(std::array<std::byte,4>) noexcept;` in `platform/common/include/rwn/platform/enrollment_tcp.hpp`. It uses the Global Constraints list.
- (Corrected 2026-12-24: only the authority key may be in the TPM. Schannel refuses a TPM-held key of a TLS server.) Machine scope: try `MS_PLATFORM_CRYPTO_PROVIDER` (TPM) first. If opening it or creating a P-256 key fails, use `MS_KEY_STORAGE_PROVIDER`. Either way, `NCryptCreatePersistedKey(..., NCRYPT_MACHINE_KEY_FLAG)` with the `LanPilot.` key-name prefix and `CERT_SYSTEM_STORE_LOCAL_MACHINE`. The listener applies `admissible_source_ipv4` to the peer address before reading the selector.

**Review criteria:**
- R3.1 Machine-scope keys are created with `NCRYPT_MACHINE_KEY_FLAG`, and the export policy is never set to allow export. The TPM-to-software fallback is logged once, without key names.
- R3.2 Directories are created with a protected DACL (inheritance off) holding exactly SYSTEM and Administrators. An existing directory with a wider DACL is a hard error, not silently fixed. Reparse points anywhere in the path are rejected.
- R3.3 `admissible_source_ipv4` matches the Global Constraints list exactly, including the edges 172.15/172.32 and 100.63/100.128 in the test.
- R3.4 The source filter runs before any byte is read from the socket.
- R3.5 User-scope behaviour and paths are unchanged for existing callers.
- R3.6 `host_device_id()` uses `BCryptGenRandom`, is created once, and a malformed file is an error (no silent regeneration).

- [ ] **Step 1: Write failing tests.**
  - `admissible_source_accepts_private_and_tailscale_only`: accept 10.1.2.3, 172.31.0.1, 192.168.0.15, 169.254.9.9, 100.96.8.10, 127.0.0.1. Reject 172.32.0.1, 100.128.0.1, 8.8.8.8, 0.0.0.0.
  - `enrollment_journal_at_machine_scope_dacl` (Windows-only, skipped when not elevated): the created directory's DACL has exactly SYSTEM and Administrators ACEs.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement** the scope parameter, host paths and source filter.
- [ ] **Step 4: Run all tests.** Expected: PASS (user-scope callers unchanged).
- [ ] **Step 5: Commit** `feat(windows): machine-scope host stores and private-source admission`.

### Task 4: Trust registry (`rwn_host`)

**Files:**
- Create: `host/CMakeLists.txt`, `host/include/rwn/host/trust_registry.hpp`, `host/src/trust_registry.cpp`. Add `add_subdirectory(host)` to the root `CMakeLists.txt`; target `rwn::host` links `rwn::core` and `rwn::transport`.
- Test: `tests/flow_unit_tests.cpp`

**Interfaces:**
- Produces (`rwn::host`):

```cpp
struct TrustedDevice {
    transport::PairingTag tag;      // pairing id = pairing_id(tag)
    std::string name;               // 1..64 UTF-8 bytes, no control chars
    bool always_accept{};           // default false
    bool allow_input{true};
    bool allow_audio{false};
    std::chrono::sys_seconds paired_at;
};
class TrustRegistry {
public:
    static TrustRegistry load(const std::filesystem::path&);   // missing file -> empty; invalid -> throws
    void save(const std::filesystem::path&) const;              // write temp + MoveFileEx replace
    const TrustedDevice* find_by_tag(const transport::PairingTag&) const;
    void upsert(TrustedDevice);
    bool remove(const transport::PairingTag&);
    const std::vector<TrustedDevice>& devices() const;
};
```

- JSON format: `{"version":1,"devices":[{"id":"<24hex>","name":"…","always_accept":false,"allow_input":true,"allow_audio":false,"paired_at":1766140800}]}`.
- Write the small JSON reader and writer in this file. There is no JSON library in the tree.
- Load rejects: an unknown version, more than 64 devices, duplicate ids, a non-hex id, a bad name.

**Review criteria:**
- R4.1 The JSON reader is strict:
  - It rejects trailing data, duplicate keys, unknown keys, non-boolean flags, numbers out of range, files over 64 KiB, nesting beyond the schema, and invalid UTF-8.
  - There is a test for at least three of these.
- R4.2 `save` writes a temp file in the same directory, flushes it (`FlushFileBuffers`), then `MoveFileExW(REPLACE_EXISTING|WRITE_THROUGH)`. A crash at any point leaves the old file or the new one, never a partial one.
- R4.3 Defaults for a new device are `always_accept=false`, `allow_input=true`, `allow_audio=false`.
- R4.4 Names are validated on load and on upsert: 1–64 bytes, no control characters.
- R4.5 There is no Windows include in `rwn_host`; it builds on macOS CI.

- [ ] **Step 1: Write failing tests.**
  - `trust_registry_round_trips_devices`: save two devices, load them back, and compare equal.
  - `trust_registry_rejects_truncated_file`: remove the last byte, then `load` throws.
  - `trust_registry_remove_hides_device`: after `remove`, `find_by_tag` is `nullptr`.
  - `trust_registry_missing_file_is_empty`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(host): persistent trusted-device registry`.

### Task 5: Session policy (`rwn_host`)

**Files:**
- Create: `host/include/rwn/host/session_policy.hpp`, `host/src/session_policy.cpp`
- Test: `tests/flow_unit_tests.cpp`

**Interfaces:**
- Produces (`rwn::host`), all pure with an injected `std::chrono::steady_clock::time_point now`:

```cpp
enum class Admission { admit, ask, reject_busy, reject_cooldown, reject_no_tray };
enum class EndReason : std::uint8_t { idle=1, revoked=2, busy=3, rejected=4, host_disconnect=5, viewer_closed=6 };
class SessionPolicy {
public:
    Admission decide(const TrustedDevice&, bool tray_available, time_point now) const;
    void on_consent(const transport::PairingTag&, bool accepted, time_point now);
    void on_session_start(const transport::PairingTag&, time_point now);
    void on_activity(time_point now);                    // deadline = now + 15 min
    bool expired(time_point now) const;
    void on_session_end(EndReason, time_point now);       // idle/host_disconnect/viewer_closed cancel grace; others keep it
    bool active() const;
};
bool counts_as_activity(desktop::ReverseControlType) noexcept;
class PairingGate {                                       // one in flight; 60 s per-source cooldown
public:
    bool try_begin(std::array<std::byte,4> source, time_point now);
    void end(std::array<std::byte,4> source, bool approved, time_point now);
};
```

- Order inside `decide`:
  1. If active, `reject_busy`.
  2. If rejected less than 10 s ago, `reject_cooldown`.
  3. If `always_accept`, or within 2 min of an unexpected drop (end reason not idle, viewer_closed or host_disconnect), `admit`.
  4. If no tray, `reject_no_tray`.
  5. Otherwise `ask`.
- The grace window survives a helper restart: the service owns the `SessionPolicy` and the helper asks it over `LanPilot.Helper` (Task 8).

**Review criteria:**
- R5.1 The decision order matches the list exactly. The tests cover each branch, including the boundaries 10 s, 2 min and 15 min, each at ±1 s.
- R5.2 Grace is per device tag. Device A's grace never admits device B.
- R5.3 Grace is created only by an accepted consent or an admitted always-accept session, and only for an unexpected drop. Idle, viewer_closed and host_disconnect clear it.
- R5.4 Only steady_clock is used, with no wall clock, so clock changes cannot extend sessions or grace.
- R5.5 `counts_as_activity` is an explicit allow-list (input_event, release_all_input, text_clipboard). Unknown or new types default to false.
- R5.6 `PairingGate` allows one in-flight pairing globally. The cooldown is per source IPv4 and is applied on reject or timeout, not on approval. The map of cooldowns is bounded: entries older than 60 s are pruned and there are at most 256 entries.

- [ ] **Step 1: Write failing tests** (values from Global Constraints):
  - `policy_rejects_second_session_as_busy`.
  - `policy_rejected_device_cools_down_10s`: `reject_cooldown` at 9 s, `ask` at 10 s.
  - `policy_grace_admits_reconnect_within_2min_without_tray`: `admit` at 119 s, `reject_no_tray` at 121 s.
  - `policy_idle_expiry_cancels_grace`: after `on_session_end(idle)`, the next result is `ask`.
  - `policy_activity_extends_15min`: activity at t=10 min means not expired at 24 min 59 s, expired at 25 min.
  - `keyboard_state_and_acks_are_not_activity`.
  - `pairing_gate_single_flight_and_60s_cooldown`.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(host): admission, grace, cooldown and idle policy`.

### Task 6: Session end signal and activity expiry in the stream

**Files:**
- Modify: `desktop/include/rwn/desktop/desktop.hpp`, `desktop/src/desktop.cpp` (new visual message), `desktop-agent/windows_lan_host.hpp`, `viewer/main.cpp`
- Test: `tests/flow_unit_tests.cpp`

**Interfaces:**
- Consumes: `host::EndReason`, `host::counts_as_activity` (Task 5).
- Produces:
  - `VisualMessageType::session_end` (next free value) with a 1-byte payload `EndReason`.
  - `encode_visual_session_end(std::uint8_t reason)` and `decode_visual_session_end`.
  - `serve_windows_lan_session` gains `SessionGrants{bool input, bool audio}` and `std::function<void()> on_activity`, and returns `host::EndReason`. The fixed `expires = 30min` is replaced by a callback `std::function<bool()> expired`.
- Viewer:
  - On `session_end` idle, show a modal saying the session ended because it was idle too long. In English: "Disconnected after 15 minutes without activity."
  - On `busy`, show the message for "this computer is being controlled by another device".
  - On `rejected`, show the message for "the remote computer declined the connection".
  - None of these auto-reconnect. Any other drop keeps today's reconnect.

**Review criteria:**
- R6.1 The host sends `session_end` before closing, for idle, busy, revoked and rejected, then closes. The viewer handles the close-before-message race (treats an abrupt close as an ordinary drop).
- R6.2 Activity resets the deadline only through `on_activity` from messages that pass `counts_as_activity`. keyboard_state (sent every 250 ms) does not keep a session alive. There is a test or probe assertion.
- R6.3 The grants come from the device (`allow_input`, `allow_audio`). View-only devices still get `Windows desktop input unavailable` for input messages.
- R6.4 The viewer does not auto-reconnect after idle, busy or rejected, and does auto-reconnect after other drops (as before).
- R6.5 The Mac viewer path is unchanged; an old Mac host never sends `session_end`.

- [ ] **Step 1: Write the failing test** `visual_session_end_round_trips_and_rejects_unknown_reason`: reasons 1–6 round-trip; 0 and 7 throw.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement** the codec, host wiring and viewer handling.
- [ ] **Step 4: Run all tests.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(desktop): end idle Windows sessions after 15 minutes without input`.

### Task 7: Consent pipe and minimal tray

**Files:**
- Create: `host/include/rwn/host/consent_wire.hpp`, `host/src/consent_wire.cpp`, `platform/windows/include/rwn/platform/windows/secure_pipe.hpp`, `platform/windows/src/secure_pipe.cpp`, `viewer/host_tray.cpp`
- Modify: `viewer/CMakeLists.txt`, `viewer/main.cpp` (`--tray` entry)
- Test: `tests/flow_unit_tests.cpp` (codec), `tools/secure_pipe_probe.cpp` (new; ACL plus a round trip)

**Interfaces:**
- Produces (`rwn::host`), frames `LPC1` | `u8 kind` | `u16 length` | payload, at most 512 bytes:
  - `ConsentRequest{std::uint64_t id; std::string device_name; bool wants_input; bool pairing; std::string comparison;}`. `comparison` is the 8×4 binding groups and is only set when `pairing` is true.
  - `ConsentReply{std::uint64_t id; bool accept; bool always_accept;}`
  - `SessionNotice{std::string device_name; bool started;}` drives the "being controlled" bar.
  - `encode`/`decode` for each type.
- Produces (`rwn::platform::windows`):
  - `class SecurePipeServer { SecurePipeServer(std::wstring name, std::vector<PSID> allowed); std::unique_ptr<SecurePipe> accept(std::chrono::milliseconds); };`
  - `class SecurePipe { void write(std::span<const std::byte>); std::optional<std::vector<std::byte>> read(std::chrono::milliseconds); DWORD client_session_id() const; DWORD server_process_id() const; };`
  - `std::unique_ptr<SecurePipe> connect_secure_pipe(std::wstring name, std::chrono::milliseconds);`
- Tray (`rwn-viewer.exe --tray`):
  - Runs as the user and registers `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LanPilot` = `"<exe>" --tray`.
  - Connects to `LanPilot.Consent.<own session id>`.
  - Shows a bottom-right topmost window with Decline / Accept and an "Always accept this device" checkbox, a 30 s countdown, and the comparison groups when `pairing` is set.
  - Shows the top-center bar for the device being controlled, with the session time and a Disconnect button that sends `ConsentReply{id=0, accept=false}`.
  - Plain Win32 controls are acceptable; Plan 2 restyles them.

**Review criteria:**
- R7.1 Pipes are created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and an explicit DACL from the allowed SIDs only (no Everyone, no Authenticated Users).
- R7.2 The consent pipe's allowed SIDs are SYSTEM plus the console session's logged-on user SID (from `WTSQueryUserToken` in the helper's context).
- R7.3 The tray verifies the pipe server process is `rwn-desktop-agent.exe`, from the install directory and running as SYSTEM, before showing a prompt. Otherwise it ignores the pipe.
- R7.4 The prompt never takes focus or keyboard default from the current app: `WS_EX_NOACTIVATE`, and no default button, so a key press while typing cannot accept. Accept needs a click.
- R7.5 After a 30 s timeout the window closes and sends a reject.
- R7.6 The tray is single-instance per session (named mutex `Local\LanPilot.Tray`).
- R7.7 The Run key value is exactly `"<install>\LanPilot.exe" --tray` (Plan 2 points the launcher here) or the viewer path during development. Only HKCU is written, never HKLM.

- [ ] **Step 1: Write failing tests.**
  - `consent_wire_round_trips_and_bounds`: a name of 65 bytes, a frame over 512 bytes and an unknown kind all throw.
  - `secure_pipe_probe`: a pipe created with only the current user's SID accepts its own connection; `client_session_id()` equals `ProcessIdToSessionId` of self.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement** the codec, the pipes and the tray window.
- [ ] **Step 4: Run the tests.** Expected: PASS. Then launch `rwn-viewer.exe --tray` by hand and confirm the window appears from the probe's fake request (`secure_pipe_probe --fake-consent`).
- [ ] **Step 5: Commit** `feat(host): consent pipe and tray prompt`.

### Task 8: Host session helper (`--host-session`)

**Files:**
- Create: `desktop-agent/windows_host_session.hpp`
- Modify: `desktop-agent/main.cpp` (route `--host-session`), `desktop-agent/windows_lan_host.hpp` (reuse `serve_windows_lan_session`; host pairing moves here)
- Test: `tools/enrollment_setup_probe.cpp` (new `--host-session-loopback` case), registered as `lanpilot-host-session-loopback`

**Interfaces:**
- Consumes: Tasks 2–7.
- Produces: `int run_host_session(core::CancellationToken stop);`. The service (Task 9) launches it with the SYSTEM token in the console session; for development it can also run elevated from a console.
- Behaviour:
  1. Load `TrustRegistry` from `host_data_root()/"trusted-devices.json"`. On failure, log it and run with no devices.
  2. For each device, open `enrollment_journal_at(pairing_directory(tag), machine)` and renew credentials exactly as `stream_windows_lan_with_pairing`'s `renew()` does today, but with the machine stores. Build `std::vector<SchannelDesktopServerOptions>` with `certificate_in_machine_store=true`.
  3. Listen on 0.0.0.0:45443 with the selector. On accept, look up the device by `pairing_tag()` and ask the service, over `LanPilot.Helper`, `decide(device, tray_available)`. On `ask`, send a `ConsentRequest` to the tray. On accept with `always_accept`, upsert the registry through the service. Then serve with the device grants, `on_activity` and `expired` from the policy.
  4. On 45444, peek 4 bytes. `LPP1` means pairing: run `enroll_host` with machine stores, with `PairingGate` and the comparison shown via `ConsentRequest{pairing=true}`. On success, write the pairing directory and add a registry entry. Pairing carries no device name, so name it from `GetNameInfoW` on the source address (NetBIOS or DNS name), falling back to `Device <first 4 hex of the pairing id>`. The management pipe gains `rename <id> <name>`. Anything else is status: match the request against each pairing's `status_request` and serve that pairing.
  5. Re-run step 2 when the registry file's last-write time changes, or every hour.
- The old `--host-windows` remains for one release and prints that it is deprecated.

**Review criteria:**
- R8.1 No session data (visual, input or audio) flows before both the selector lookup and the policy decision are complete. The consent wait happens after TLS and before channel admission, with the 30 s cap.
- R8.2 A pairing on 45444 requires `PairingGate::try_begin` and an available tray. The comparison is shown only via the tray, and pairing never completes with no human approval at the host (asserted in the probe with an auto-reject tray).
- R8.3 Status requests are served only for a matching pairing. An unknown status request closes without revealing which pairings exist.
- R8.4 A registry load failure means no devices are served and an error is logged once (no crash loop). Credential renewal failure for one device does not stop the others.
- R8.5 The `LANPILOT_HOST_DATA_ROOT` override is compiled only into fixture builds (`#if defined(LANPILOT_TEST_FIXTURES)`), never into release.
- R8.6 Exactly one session is served at a time. The probe proves the second device gets `busy` and the first is unaffected.
- R8.7 Removing a device stops new connections from it within one registry reload (hot reload by last-write time).

- [ ] **Step 1: Write the failing probe** `--host-session-loopback`, using fixture directories via env `LANPILOT_HOST_DATA_ROOT`, honoured only in fixture builds.
  - Pair two controllers.
  - Both connect sequentially by 127.0.0.1 with their tags and receive a snapshot.
  - The second, while the first is active, receives `session_end busy`.
  - A removed device's reconnect is closed with no consent request.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the probe and full ctest.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(host): multi-device host session with consent and pairing on demand`.

### Task 9: LanPilotHost service, desktop following, SendSAS, event log, discovery advertise

**Files:**
- Create: `platform/windows/include/rwn/platform/windows/host_service.hpp`, `platform/windows/src/host_service.cpp`, `platform/windows/src/event_log.cpp`, `platform/windows/src/dns_sd_advertise.cpp`
- Modify: `platform/windows/src/desktop_runtime.cpp` (input-desktop following in capture and input), `desktop-agent/main.cpp` (`--service`, `--install-service`, `--uninstall-service`)
- Test: `tools/host_service_probe.cpp` (install into a temp service name, start, query, stop, uninstall; elevated only, skipped otherwise), plus a manual checklist file `doc/verification/unattended-host-checklist.md`

**Interfaces:**
- Produces:
  - `int run_host_service();` runs under SCM. It handles `SERVICE_CONTROL_SESSIONCHANGE` and `STOP`, owns `SessionPolicy` and `TrustRegistry` writes, and serves the `LanPilot.Host` and `LanPilot.Helper` pipes.
  - `void install_host_service(const std::filesystem::path& agent_exe);` does all of:
    - Creates `LanPilotHost` with `--service`, auto start, delayed, and the failure actions from Global Constraints.
    - Adds the firewall rules `LanPilot Host 45443/45444` (Private profile, plus a rule scoped to the interface whose description contains `Tailscale`, refreshed by the service at start).
    - Sets `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration=1`.
    - Registers the event source.
    - Creates the device id.
  - `void uninstall_host_service();` reverses all of this except the data directory.
  - `void report_host_event(HostEvent, std::wstring_view device, std::wstring_view detail);` with `enum class HostEvent : WORD { request=100, accepted=101, rejected=102, session_started=110, session_ended=111, trust_changed=120, paired=121 }`.
  - `class DnsSdAdvertiser { DnsSdAdvertiser(std::wstring instance, std::uint16_t port, std::vector<std::pair<std::wstring,std::wstring>> txt); ~DnsSdAdvertiser(); };`
- Helper launch:
  - `WTSGetActiveConsoleSessionId` → `DuplicateTokenEx` (own token) → `SetTokenInformation(TokenSessionId)` → `CreateProcessAsUserW(..., L"winsta0\\default")` with `--host-session`.
  - Restart on session change and on helper exit, with 1 s backoff doubling to 30 s.
- Management pipe commands:
  - `list`
  - `set <id> always_accept|allow_input|allow_audio 0|1`
  - `remove <id>`
  - `hosting 0|1`, persisted as `"hosting"` in `trusted-devices.json` beside `devices`; when 0, the helper is not launched.
  - The caller must be in the active console session (`GetNamedPipeClientSessionId`) and impersonate as an interactive user.
- Desktop following: before each capture and before each input batch, compare `OpenInputDesktop` with the current thread desktop by name (`GetUserObjectInformationW UOI_NAME`). On a change, `SetThreadDesktop` and recreate the DXGI duplication. Treat `DXGI_ERROR_ACCESS_LOST` the same way. If duplication fails on `Winlogon`, use a GDI `BitBlt` fallback.
- SendSAS: the viewer sends a new `ReverseControlType::secure_attention` (next free value, empty payload, interactive only); the helper forwards it to the service; the service calls `SendSAS(FALSE)` (link `sas.lib`; load `sas.dll` dynamically if MSYS2 lacks the import library).
- Discovery: the service advertises while hosting is on.
- CLI for testing:
  - `rwn-desktop-agent --host-admin list`
  - `rwn-desktop-agent --host-admin set <id> always_accept 1`

**Review criteria:**
- R9.1 The helper is launched only into the active console session. Its command line is fixed (`--host-session`, with no peer-controlled arguments). The token is a duplicate of the service's own; no user token is used for the helper.
- R9.2 Management pipe writes are accepted only from the active console session's interactive user. The probe shows that a caller from another session (or a service account) is refused.
- R9.3 `SendSAS` is reachable only through an active, interactive, admitted session's `secure_attention` message. There is no other entry point.
- R9.4 The firewall rules are scoped exactly as Global Constraints say (Private profile, plus the Tailscale interface; TCP 45443/45444 only). Uninstall removes them. The probe or checklist lists the rules with `netsh advfirewall firewall show rule name=all`.
- R9.5 Install and uninstall are idempotent. A failed install rolls back what it created (service, rules, event source).
- R9.6 DNS-SD TXT holds only `v`, `id` and `os`. Advertising stops when hosting is turned off or the service stops.
- R9.7 Desktop following recovers from `Default → Winlogon → Default` without restarting the session. This is shown in the manual checklist, with timestamps.
- R9.8 Every request, accept, reject, session start and end, and trust change writes exactly one event with the device name and no secrets.

- [ ] **Step 1: Write the failing probe** `host_service_probe`: install as `LanPilotHostTest`, it reaches `SERVICE_RUNNING` within 10 s, `--host-admin list` returns `[]`, stop, uninstall, and the service no longer exists.
- [ ] **Step 2: Run it elevated.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the probe and full ctest.** Expected: PASS. Fill in `doc/verification/unattended-host-checklist.md` by hand:
  - Lock screen visible and typeable.
  - UAC prompt visible.
  - Ctrl+Alt+Del works.
  - Logoff and logon reconnect without a prompt within 2 min.
  - Event log entries appear.
  - Discovery is seen from a second PC.
- [ ] **Step 5: Commit** `feat(host): LanPilotHost service with lock-screen control and LAN discovery`.

### Task 10: Controller per-host records, discovery browse and connect-by-device

**Files:**
- Create: `viewer/host_directory.hpp`, `viewer/host_directory.cpp`
- Modify: `platform/windows/include/rwn/platform/windows/dns_sd_discovery.hpp` and its `.cpp` (resolve to address and TXT; default type `_lanpilot._tcp.local`), `viewer/pairing_client.cpp`, `viewer/main.cpp`, `viewer/tls_preview.hpp` (selector, label and candidate addresses)
- Test: `tests/flow_unit_tests.cpp`, plus `tools/enrollment_setup_probe.cpp --host-session-loopback` extended with a connect-by-device step

**Interfaces:**
- Produces:
  - `struct PairedHost { std::string pairing_id; std::string name; std::string host_device_id; std::string label_ipv4; std::vector<std::string> addresses; std::chrono::sys_seconds paired_at; };`. `addresses` holds the most recent first, at most 8.
  - `class HostDirectory { static HostDirectory load(path); void save(path) const; void record_success(const std::string& pairing_id, std::string address); std::vector<std::string> candidates(const std::string& pairing_id, const std::vector<DiscoveredHost>&) const; };`
    - Stored at `%LOCALAPPDATA%\LanPilot\hosts\hosts.json`.
    - Each pairing's journal lives under `%LOCALAPPDATA%\LanPilot\hosts\<pairing-id>\` (user scope).
  - `struct DiscoveredHost { std::string instance; std::string device_id; std::array<std::byte,4> ipv4; std::uint16_t port; };` with `std::vector<DiscoveredHost> DnsSdDiscovery::hosts() const;`.
  - Viewer CLI:
    - `--pair-windows-host <address>` creates a new record. The existing single `windows_client` slot is imported once as the first record.
    - `--connect-host <pairing-id> [view-only|interactive]` tries candidates in order (discovered address for the device id, then the stored addresses with private LAN before 100.64/10). Each attempt has a 3 s connect timeout. It sets `pairing_tag` and `expected_server_name=label_ipv4`.
    - `--list-hosts` prints JSON for Plan 2's UI.
  - Viewer menu: add "Send Ctrl+Alt+Del", which sends `secure_attention`.

**Review criteria:**
- R10.1 Candidate addresses (discovered or stored) are only routes. Every attempt still pins that pairing's server certificate and root, with `expected_server_name=label_ipv4`. A discovered entry can never change the stored pins, label or name.
- R10.2 Discovered addresses must pass `admissible_source_ipv4`, and anything else is ignored. At most 8 attempts, each with a 3 s connect timeout.
- R10.3 The import of the old single `windows_client` slot is one-time and non-destructive: the original stays until the new record verifies on a connect.
- R10.4 `hosts.json` uses the same strict-reader and atomic-write rules as R4.1 and R4.2.
- R10.5 Send Ctrl+Alt+Del is shown only in interactive sessions to Windows hosts, and is hidden for Mac.

- [ ] **Step 1: Write failing tests.**
  - `host_directory_orders_candidates_discovered_then_lan_then_tailscale`: given stored `["100.96.8.10","192.168.0.15"]` and a discovered `192.168.0.20` for the matching device id, the result is `["192.168.0.20","192.168.0.15","100.96.8.10"]`.
  - `host_directory_caps_addresses_at_8_most_recent_first`.
  - The probe connects by device after the host's address label differs from the connect address (127.0.0.1 label, connect via `localhost`).
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run all tests.** Expected: PASS. Manually: pair over LAN, connect over Tailscale by `--connect-host`, with no re-pair.
- [ ] **Step 5: Commit** `feat(viewer): remember several Windows hosts and connect by discovery or Tailscale`.

### Task 11: Integrate, verify on two PCs, fast-forward main

**Review criteria (whole-branch review, run before Step 3):**
- R11.1 Every requirement in spec §5.2, §5.3 and §5.5 to §5.8 maps to code and a test or checklist line. The reviewer lists any gaps.
- R11.2 GitHub CI is green on Windows and macOS for the branch head.
- R11.3 The two-PC checklist is filled in with real timestamps and results, and no line is left blank.
- R11.4 No fixture-only switch (`LANPILOT_HOST_DATA_ROOT`, `LANPILOT_IDLE_MINUTES`) is reachable in a release build. The reviewer checks the release-build symbols or strings.
- R11.5 The rebase onto `origin/main` is a fast-forward push, with no force push.

- [ ] **Step 1:** Run full `ctest` on Windows. Expected: all pass. Push the branch so GitHub CI runs (`gh run watch`). Expected: Windows and macOS jobs green.
- [ ] **Step 2:** Two-PC run (this PC as controller, the second PC as host over Tailscale). Record the results in `doc/verification/unattended-host-checklist.md`:
  - Install the service on the host.
  - Pair from this PC.
  - Get the consent prompt, accept with always-accept.
  - Reboot the host and connect at the lock screen without a prompt.
  - Check idle expiry after 15 minutes (temporarily allow `LANPILOT_IDLE_MINUTES=1` in fixture builds only).
- [ ] **Step 3:** `git fetch origin && git rebase origin/main`, rerun ctest, then `git push origin HEAD:main`.
- [ ] **Step 4:** Update `doc/architecture.md`'s "Windows LAN host preview" section to describe the service, the selector, consent and discovery. Commit `docs(architecture): unattended Windows host`.
