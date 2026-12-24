#include "channel_session_tests.hpp"
#include "text_clipboard_tests.hpp"
#include "pcm_stream_tests.hpp"
#include "pairing_consent_tests.hpp"
#include "host_service_tests.hpp"
#include "coding_cost_tests.hpp"
#include "pixel_batch_tests.hpp"
#include "progressive_patcher_tests.hpp"
#include "hybrid_visual_tests.hpp"
#include "activity_mode_tests.hpp"
#include "video_epoch_gate_tests.hpp"
#include "visual_negotiation_tests.hpp"
#include "byte_packer_tests.hpp"
#include "lz4_block_tests.hpp"
#include "visual_flow_tests.hpp"
#include "move_finder_tests.hpp"
#include "whole_picture_tests.hpp"
#include "progressive_patcher_tests.hpp"
#include "rwn/core/audit.hpp"
#include "rwn/audio/audio.hpp"
#include "rwn/client/session_client.hpp"
#include "rwn/client/build_client.hpp"
#include "rwn/client/artifact_client.hpp"
#include "rwn/client/deployment_client.hpp"
#include "rwn/client/workspace_client.hpp"
#include "rwn/core/accept_gate.hpp"
#include "rwn/core/agent_runtime.hpp"
#include "rwn/core/artifact_store.hpp"
#include "rwn/core/audit_file.hpp"
#include "rwn/core/build.hpp"
#include "rwn/core/build_config.hpp"
#include "rwn/core/authorization.hpp"
#include "rwn/core/content_hash.hpp"
#include "rwn/core/deployment.hpp"
#include "rwn/core/file_transfer.hpp"
#include "rwn/core/ignore_rules.hpp"
#include "rwn/core/identity.hpp"
#include "rwn/core/pairing_store.hpp"
#include "rwn/core/policy_file.hpp"
#include "rwn/core/process_isolation.hpp"
#include "rwn/core/product_config.hpp"
#include "rwn/core/release_security.hpp"
#include "rwn/core/release_compatibility.hpp"
#include "rwn/core/release_diagnostics.hpp"
#include "rwn/core/release_update.hpp"
#include "rwn/core/session.hpp"
#include "rwn/core/session_service.hpp"
#include "rwn/core/terminal.hpp"
#include "rwn/core/workspace_sync.hpp"
#include "rwn/core/workspace_manifest.hpp"
#include "rwn/core/workspace_watcher.hpp"
#include "rwn/desktop/desktop.hpp"
#include "rwn/desktop/pointer_click_tracker.hpp"
#include "rwn/desktop/snapshot_upload.hpp"
#include "rwn/desktop/visual_evidence.hpp"
#include "rwn/desktop/visual_trace.hpp"
#include "rwn/host/consent_wire.hpp"
#include "rwn/host/session_policy.hpp"
#include "rwn/host/trust_registry.hpp"
#include "rwn/node/control_service.hpp"
#include "rwn/node/build_service.hpp"
#include "rwn/node/artifact_service.hpp"
#include "rwn/node/deployment_service.hpp"
#include "rwn/node/pairing_service.hpp"
#include "rwn/node/workspace_service.hpp"
#include "rwn/protocol/envelope.hpp"
#include "rwn/protocol/build_control.hpp"
#include "rwn/protocol/session_control.hpp"
#include "rwn/protocol/security_gate.hpp"
#include "rwn/protocol/workspace_control.hpp"
#include "rwn/transport/encrypted_fallback.hpp"
#include "rwn/transport/apple_network_contract.hpp"
#include "rwn/transport/pairing_selector.hpp"
#include "rwn/transport/resilient_transport.hpp"
#include "rwn/transport/verification.hpp"
#include "test_support.hpp"

#if defined(RWN_TEST_MSQUIC_PROVIDER)
#include "rwn/transport/msquic_client.hpp"
#include "rwn/transport/msquic_server.hpp"
#endif

#if defined(RWN_TEST_WINDOWS_PLATFORM)
#include "session_loop_tests.hpp"
#include "socket_io_retry_tests.hpp"
#include "rwn/platform/enrollment_tcp.hpp"
#include "rwn/platform/windows/command_executor.hpp"
#include "rwn/platform/windows/desktop_runtime.hpp"
#include "rwn/platform/windows/directory_watcher.hpp"
#include "rwn/platform/windows/durable_filesystem.hpp"
#include "rwn/platform/windows/enrollment_journal.hpp"
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/windows/host_install.hpp"
#include "rwn/platform/windows/host_paths.hpp"
#include "rwn/platform/windows/schannel_fallback.hpp"
#include "rwn/platform/windows/schannel_transport.hpp"
#include "rwn/platform/windows/update_signature.hpp"
#include "rwn/platform/windows/dns_sd_discovery.hpp"
#include "../viewer/host_directory.hpp"
#include "../viewer/device_list_model.hpp"
#include "../viewer/host_admin_client.hpp"
#include "../viewer/host_reachability.hpp"
#include "../viewer/local_addresses.hpp"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <ncrypt.h>
#include <sddl.h>
#include <winioctl.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <chrono>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iomanip>
#include <iterator>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

void build_and_artifact_control_wire_round_trips_evidence() {
    constexpr auto hash =
        "00112233445566778899aabbccddeeff"
        "00112233445566778899aabbccddeeff";
    const rwn::protocol::BuildSubmitCommand submit{
        .session_id = "session-42",
        .workspace_id = "workspace-42",
        .revision = 42,
        .build_id = "build-42",
        .profile = "macos-debug",
    };
    RWN_CHECK(rwn::protocol::decode_build_submit_command(
        rwn::protocol::encode_build_submit_command(submit)) == submit);

    const rwn::protocol::BuildStatusReply status{
        .accepted = true,
        .build_id = "build-42",
        .state = rwn::protocol::BuildWireState::succeeded,
        .exit_code = 0,
        .elapsed_ms = 1532,
        .timed_out = false,
        .cancelled = false,
        .stdout_truncated = false,
        .stderr_truncated = false,
        .stdout_log = "configured\nbuilt\n",
        .stderr_log = {},
        .evidence_sha256 = hash,
        .artifact_ids = {"artifact-42"},
        .reason_code = "build_succeeded",
    };
    RWN_CHECK(rwn::protocol::decode_build_status_reply(
        rwn::protocol::encode_build_status_reply(status)) == status);

    const rwn::protocol::ArtifactFetchCommand fetch{
        .session_id = "session-42",
        .workspace_id = "workspace-42",
        .revision = 42,
        .artifact_id = "artifact-42",
        .transfer_id = "artifact-transfer-42",
    };
    RWN_CHECK(rwn::protocol::decode_artifact_fetch_command(
        rwn::protocol::encode_artifact_fetch_command(fetch)) == fetch);

    const rwn::protocol::DeploySubmitCommand deploy{
        .session_id = "session-42", .workspace_id = "workspace-42",
        .revision = 42, .artifact_id = "artifact-42",
        .deployment_id = "deployment-42"};
    RWN_CHECK(rwn::protocol::decode_deploy_submit_command(
        rwn::protocol::encode_deploy_submit_command(deploy)) == deploy);
    const rwn::protocol::DeployStatusReply deployment{
        .accepted = true, .deployment_id = "deployment-42",
        .artifact_id = "artifact-42", .artifact_sha256 = hash,
        .build_id = "build-42", .source_revision = 42,
        .status = rwn::protocol::DeploymentWireStatus::active,
        .steps = {{.step = 0, .succeeded = true, .exit_code = 0,
                   .elapsed_ms = 7, .timed_out = false, .cancelled = false,
                   .reason_code = "step_succeeded"}},
        .evidence_sha256 = hash, .reason_code = "deployment_active"};
    RWN_CHECK(rwn::protocol::decode_deploy_status_reply(
        rwn::protocol::encode_deploy_status_reply(deployment)) == deployment);

    const rwn::protocol::ArtifactManifestReply manifest{
        .accepted = true,
        .artifact_id = "artifact-42",
        .transfer_id = "artifact-transfer-42",
        .build_id = "build-42",
        .source_revision = 42,
        .name = "product.zip",
        .sha256 = hash,
        .size = 5,
        .platform = "macos",
        .architecture = "arm64",
        .chunks = {{.index = 0, .offset = 0, .size = 5, .sha256 = hash}},
        .reason_code = "artifact_ready",
    };
    RWN_CHECK(rwn::protocol::decode_artifact_manifest_reply(
        rwn::protocol::encode_artifact_manifest_reply(manifest)) == manifest);

    const rwn::protocol::ArtifactChunkCommand chunk{
        .session_id = "session-42",
        .workspace_id = "workspace-42",
        .revision = 42,
        .artifact_id = "artifact-42",
        .transfer_id = "artifact-transfer-42",
        .index = 0,
        .bytes = {std::byte{'h'}, std::byte{'e'}, std::byte{'l'},
                  std::byte{'l'}, std::byte{'o'}},
    };
    RWN_CHECK(rwn::protocol::decode_artifact_chunk_command(
        rwn::protocol::encode_artifact_chunk_command(chunk)) == chunk);
}

void workspace_control_wire_round_trips_sync_transaction() {
    constexpr auto first_hash =
        "00112233445566778899aabbccddeeff"
        "00112233445566778899aabbccddeeff";
    constexpr auto second_hash =
        "abcdefabcdefabcdefabcdefabcdefab"
        "cdefabcdefabcdefabcdefabcdefabcd";
    const rwn::protocol::WorkspaceManifestCommand manifest{
        .session_id = "session-42",
        .workspace_id = "game",
        .revision = 42,
        .manifest_sha256 = first_hash,
        .entries = {
            {.path = "CMakeLists.txt",
             .kind = rwn::protocol::WorkspaceWireEntryKind::file,
             .size = 3,
             .sha256 = second_hash,
             .mode = 0644U,
             .symlink_target = {}},
            {.path = "src",
             .kind = rwn::protocol::WorkspaceWireEntryKind::directory,
             .size = 0,
             .sha256 = {},
             .mode = 0755U,
             .symlink_target = {}},
        },
    };
    RWN_CHECK(rwn::protocol::decode_workspace_manifest_command(
        rwn::protocol::encode_workspace_manifest_command(manifest)) == manifest);

    const rwn::protocol::WorkspaceDiffReply diff{
        .accepted = true,
        .current_revision = 41,
        .requested_file_paths = {"CMakeLists.txt"},
        .reason_code = "workspace_diff_ready",
    };
    RWN_CHECK(rwn::protocol::decode_workspace_diff_reply(
        rwn::protocol::encode_workspace_diff_reply(diff)) == diff);

    const rwn::protocol::WorkspaceFilePlanCommand plan{
        .session_id = "session-42",
        .workspace_id = "game",
        .revision = 42,
        .transfer_id = "file-42",
        .path = "CMakeLists.txt",
        .total_size = 3,
        .sha256 = second_hash,
        .chunks = {{.index = 0,
                    .offset = 0,
                    .size = 3,
                    .sha256 = second_hash}},
    };
    RWN_CHECK(rwn::protocol::decode_workspace_file_plan_command(
        rwn::protocol::encode_workspace_file_plan_command(plan)) == plan);
    const rwn::protocol::WorkspaceFilePlanReply plan_reply{
        .accepted = true,
        .missing_chunks = {0},
        .reason_code = "file_plan_ready",
    };
    RWN_CHECK(rwn::protocol::decode_workspace_file_plan_reply(
        rwn::protocol::encode_workspace_file_plan_reply(plan_reply)) ==
        plan_reply);

    const rwn::protocol::WorkspaceFileChunkCommand chunk{
        .session_id = "session-42",
        .workspace_id = "game",
        .revision = 42,
        .transfer_id = "file-42",
        .index = 0,
        .bytes = {std::byte{'a'}, std::byte{'b'}, std::byte{'c'}},
    };
    RWN_CHECK(rwn::protocol::decode_workspace_file_chunk_command(
        rwn::protocol::encode_workspace_file_chunk_command(chunk)) == chunk);

    const rwn::protocol::WorkspaceCommitCommand commit{
        .session_id = "session-42",
        .workspace_id = "game",
        .revision = 42,
        .manifest_sha256 = first_hash,
    };
    RWN_CHECK(rwn::protocol::decode_workspace_commit_command(
        rwn::protocol::encode_workspace_commit_command(commit)) == commit);
    const rwn::protocol::WorkspaceCommitReply committed{
        .accepted = true,
        .revision = 42,
        .manifest_sha256 = first_hash,
        .reason_code = "workspace_committed",
    };
    RWN_CHECK(rwn::protocol::decode_workspace_commit_reply(
        rwn::protocol::encode_workspace_commit_reply(committed)) == committed);
}

void workspace_mirror_transaction_applies_verified_revision() {
    const auto root = std::filesystem::temp_directory_path() /
        ("rwn-workspace-mirror-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(root);
    {
        std::ofstream extra(root / "obsolete.txt", std::ios::binary);
        extra << "remove me";
    }
    const std::vector bytes{
        std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    const auto file_hash = rwn::core::sha256_hex(bytes);
    const rwn::core::WorkspaceManifest core_manifest{
        .workspace_id = "game",
        .revision = 1,
        .entries = {
            {.path = "src",
             .kind = rwn::core::WorkspaceEntryKind::directory,
             .size = 0,
             .content_hash = {},
             .mode = 0755U,
             .symlink_target = {}},
            {.path = "src/main.cpp",
             .kind = rwn::core::WorkspaceEntryKind::file,
             .size = bytes.size(),
             .content_hash = file_hash,
             .mode = 0644U,
             .symlink_target = {}},
        },
    };
    const auto manifest_hash = rwn::core::manifest_content_hash(core_manifest);
    rwn::test::TestDurableFileSystem filesystem;
    rwn::node::WorkspaceMirrorService service(root, "game", 0, filesystem);
    const auto diff = service.begin({
        .session_id = "session-1",
        .workspace_id = "game",
        .revision = 1,
        .manifest_sha256 = manifest_hash,
        .entries = {
            {.path = "src",
             .kind = rwn::protocol::WorkspaceWireEntryKind::directory,
             .size = 0,
             .sha256 = {},
             .mode = 0755U,
             .symlink_target = {}},
            {.path = "src/main.cpp",
             .kind = rwn::protocol::WorkspaceWireEntryKind::file,
             .size = bytes.size(),
             .sha256 = file_hash,
             .mode = 0644U,
             .symlink_target = {}},
        },
    });
    RWN_CHECK(diff.accepted);
    RWN_CHECK(diff.current_revision == 0);
    RWN_CHECK(diff.requested_file_paths ==
              std::vector<std::string>{"src/main.cpp"});
    const auto plan = service.accept_plan({
        .session_id = "session-1",
        .workspace_id = "game",
        .revision = 1,
        .transfer_id = "main-1",
        .path = "src/main.cpp",
        .total_size = bytes.size(),
        .sha256 = file_hash,
        .chunks = {{.index = 0,
                    .offset = 0,
                    .size = static_cast<std::uint32_t>(bytes.size()),
                    .sha256 = file_hash}},
    });
    RWN_CHECK(plan.accepted);
    RWN_CHECK(plan.missing_chunks == std::vector<std::uint32_t>{0});
    service.accept_chunk({
        .session_id = "session-1",
        .workspace_id = "game",
        .revision = 1,
        .transfer_id = "main-1",
        .index = 0,
        .bytes = bytes,
    });
    const auto committed = service.commit({
        .session_id = "session-1",
        .workspace_id = "game",
        .revision = 1,
        .manifest_sha256 = manifest_hash,
    });
    RWN_CHECK(committed.accepted);
    RWN_CHECK(committed.revision == 1);
    RWN_CHECK(rwn::core::sha256_file(root / "src/main.cpp") == file_hash);
    RWN_CHECK(!std::filesystem::exists(root / "obsolete.txt"));
    const auto state_root = root.parent_path() /
        (root.filename().string() + "-state");
    rwn::node::WorkspaceMirrorStateFile state(
        state_root, "workspace/game.toml", "game", filesystem);
    RWN_CHECK(state.state().revision == 0);
    state.persist(1, manifest_hash);
    rwn::node::WorkspaceMirrorStateFile reloaded(
        state_root, "workspace/game.toml", "game", filesystem);
    RWN_CHECK(reloaded.state().revision == 1);
    RWN_CHECK(reloaded.state().manifest_sha256 == manifest_hash);
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::remove_all(state_root, ignored);
}

void product_runtime_configs_are_strict_and_complete() {
    const auto native_absolute_config = [](std::string config) {
#if !defined(_WIN32)
        std::size_t offset{};
        while ((offset = config.find("C:/", offset)) != std::string::npos) {
            config.replace(offset, 3, "/");
            ++offset;
        }
#endif
        return config;
    };
    const std::string node_config = native_absolute_config(
        "transport_provider = \"msquic\"\n"
        "runtime_library = \"C:/rwn/msquic.dll\"\n"
        "local_identity_hex = \"00112233445566778899aabbccddeeff00112233\"\n"
        "listen_port = 4433\n"
        "transport_settings_file = \"C:/rwn/transport.toml\"\n"
        "policy_file = \"C:/rwn/policy.toml\"\n"
        "audit_root = \"C:/rwn/state\"\n"
        "audit_journal = \"audit/events.jsonl\"\n"
        "pairing_root = \"C:/rwn/state/pairing\"\n"
        "pairing_state_file = \"device.state\"\n"
        "mirror_root = \"C:/rwn/mirror\"\n"
        "workspace_state_file = \"workspace/game.toml\"\n"
        "workspace_config_file = \"C:/rwn/remote-workspace.toml\"\n"
        "build_worker_socket = \"C:/rwn/run/build-worker.sock\"\n"
        "build_worker_uid = 501\n"
        "deployment_broker_socket = \"C:/rwn/run/deployment-broker.sock\"\n"
        "deployment_broker_uid = 0\n"
        "maximum_active_sessions = 1\n"
        "accept_timeout_seconds = 120\n"
        "paired_device_id = \"windows-client\"\n"
        "paired_device_name = \"Windows Client\"\n"
        "paired_device_certificate_sha256 = \"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"\n"
        "paired_device_certificate_serial = \"client-1\"\n"
        "paired_device_not_before_unix = 100\n"
        "paired_device_not_after_unix = 200\n"
        "paired_device_revoked = false\n");
    const auto node = rwn::core::parse_node_runtime_config(node_config);
    RWN_CHECK(node.transport_provider ==
              rwn::core::ProductTransportProvider::msquic);
    RWN_CHECK(node.listen_port == 4433);
    RWN_CHECK(node.maximum_active_sessions == 1);
    RWN_CHECK(node.deployment_broker_uid == 0);
    RWN_CHECK(node.paired_device.id == "windows-client");
    RWN_CHECK(node.pairing_root.is_absolute());
    RWN_CHECK(node.pairing_root.filename() == "pairing");
    RWN_CHECK(node.pairing_state_file == "device.state");
    auto store_only = node_config;
    for (const std::string_view key : {
             "paired_device_id", "paired_device_name",
             "paired_device_certificate_sha256",
             "paired_device_certificate_serial",
             "paired_device_not_before_unix",
             "paired_device_not_after_unix", "paired_device_revoked"}) {
        const auto begin = store_only.find(std::string(key) + " = ");
        RWN_CHECK(begin != std::string::npos);
        const auto end = store_only.find('\n', begin);
        store_only.erase(begin, end - begin + 1);
    }
    const auto unpaired = rwn::core::parse_node_runtime_config(store_only);
    RWN_CHECK(unpaired.paired_device.id.empty());
    RWN_CHECK(!unpaired.pairing_root.empty());

    const auto client = rwn::core::parse_client_runtime_config(
        native_absolute_config(
        "transport_provider = \"msquic\"\n"
        "runtime_library = \"C:/rwn/msquic.dll\"\n"
        "local_identity_sha1 = \"00112233445566778899aabbccddeeff00112233\"\n"
        "allowed_server_certificate_sha256 = \"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"\n"
        "host = \"mac-node.example\"\n"
        "port = 4433\n"
        "transport_settings_file = \"C:/rwn/transport.toml\"\n"
        "source_root = \"C:/source/game\"\n"
        "workspace_config_file = \"C:/source/game/remote-workspace.toml\"\n"
        "device_id = \"windows-client\"\n"
        "session_id = \"session-1\"\n"
        "workspace_id = \"game\"\n"
        "requested_capabilities = [\"workspace.sync\", \"build.submit\"]\n"
        "revision = 42\n"
        "lease_minutes = 15\n"));
    RWN_CHECK(client.host == "mac-node.example");
    RWN_CHECK(client.requested_capabilities.size() == 2);
    RWN_CHECK(client.revision == 42);

    const auto worker = rwn::core::parse_build_worker_runtime_config(
        native_absolute_config(
        "workspace_root = \"C:/rwn/mirror\"\n"
        "workspace_config_file = \"C:/rwn/config/remote-workspace.toml\"\n"
        "state_root = \"C:/rwn/state\"\n"
        "workspace_state_file = \"workspace/game.toml\"\n"
        "evidence_root = \"C:/rwn/evidence\"\n"
        "artifact_root = \"C:/rwn/artifacts\"\n"
        "socket_path = \"C:/rwn/run/build-worker.sock\"\n"
        "allowed_node_uid = 502\n"
        "accept_timeout_seconds = 120\n"));
    RWN_CHECK(worker.allowed_node_uid == 502);
    RWN_CHECK(worker.workspace_state_file == "workspace/game.toml");

    const auto broker = rwn::core::parse_broker_runtime_config(
        native_absolute_config(
        "artifact_root = \"C:/rwn/artifacts\"\n"
        "runtime_root = \"C:/rwn/runtime\"\n"
        "active_relative_path = \"bin/application.zip\"\n"
        "socket_path = \"C:/rwn/run/deployment-broker.sock\"\n"
        "allowed_node_uid = 501\n"
        "stop_command = [\"C:/Windows/System32/sc.exe\", \"stop\", \"app\"]\n"
        "start_command = [\"C:/Windows/System32/sc.exe\", \"start\", \"app\"]\n"
        "health_command = [\"C:/Windows/System32/curl.exe\", \"--fail\", \"http://127.0.0.1/health\"]\n"
        "command_timeout_seconds = 30\n"
        "accept_timeout_seconds = 120\n"));
    RWN_CHECK(broker.allowed_node_uid == 501);
    RWN_CHECK(broker.active_relative_path == "bin/application.zip");
}

class ControlTestStream final : public rwn::transport::ReliableStream {
public:
    void write(const std::span<const std::byte> data) override {
        writes.emplace_back(data.begin(), data.end());
    }

    [[nodiscard]] std::vector<std::byte> read() override {
        if (read_index >= reads.size()) {
            throw std::runtime_error("control test stream has no queued read");
        }
        return reads[read_index++];
    }

    std::vector<std::vector<std::byte>> reads;
    std::vector<std::vector<std::byte>> writes;
    std::size_t read_index{};
};

class CollectingAuditSink final : public rwn::core::AuditSink {
public:
    void append_line(const std::string_view line) override {
        lines.emplace_back(line);
    }

    std::vector<std::string> lines;
};

class RecordingBuildWorker final : public rwn::node::BuildWorkerBoundary {
public:
    [[nodiscard]] rwn::core::BuildExecutionResult execute(
        const rwn::core::BuildRequest& request,
        const rwn::core::BuildProfile& profile) override {
        observed_request = request;
        observed_profile = profile.name;
        ++executions;
        return {
            .evidence = {
                .exit_code = 0,
                .stdout_log = "real worker output\n",
                .stderr_log = {},
                .elapsed = std::chrono::milliseconds{27},
                .timed_out = false,
                .cancelled = false,
                .stdout_truncated = false,
                .stderr_truncated = false,
            },
            .artifact_ids = {},
        };
    }

    rwn::core::BuildRequest observed_request;
    std::string observed_profile;
    std::size_t executions{};
};

class RecordingArtifactSource final : public rwn::node::ArtifactSourceBoundary {
public:
    explicit RecordingArtifactSource(std::vector<std::byte> bytes)
        : bytes_(std::move(bytes)) {}

    [[nodiscard]] rwn::protocol::ArtifactManifestReply prepare(
        const rwn::protocol::ArtifactFetchCommand& command) override {
        observed_fetch = command;
        return {
            .accepted = true,
            .artifact_id = command.artifact_id,
            .transfer_id = command.transfer_id,
            .build_id = "build-artifact-42",
            .source_revision = command.revision,
            .name = "product.zip",
            .sha256 = rwn::core::sha256_hex(bytes_),
            .size = bytes_.size(),
            .platform = "macos",
            .architecture = "arm64",
            .chunks = {{
                .index = 0, .offset = 0,
                .size = static_cast<std::uint32_t>(bytes_.size()),
                .sha256 = rwn::core::sha256_hex(bytes_)}},
            .reason_code = "artifact_ready",
        };
    }

    void request_chunks(
        const rwn::protocol::ArtifactResumeCommand& command) override {
        observed_resume = command;
        requested = command.missing_chunks;
    }

    [[nodiscard]] rwn::protocol::ArtifactChunkCommand read_chunk() override {
        if (requested.empty())
            throw std::runtime_error("artifact source has no requested chunk");
        const auto index = requested.front();
        requested.erase(requested.begin());
        return {
            .session_id = observed_fetch.session_id,
            .workspace_id = observed_fetch.workspace_id,
            .revision = observed_fetch.revision,
            .artifact_id = observed_fetch.artifact_id,
            .transfer_id = observed_fetch.transfer_id,
            .index = index,
            .bytes = bytes_,
        };
    }

    rwn::protocol::ArtifactFetchCommand observed_fetch;
    rwn::protocol::ArtifactResumeCommand observed_resume;
    std::vector<std::uint32_t> requested;
private:
    std::vector<std::byte> bytes_;
};

class RecordingDeploymentWorker final
    : public rwn::node::DeploymentWorkerBoundary {
public:
    [[nodiscard]] rwn::protocol::DeployStatusReply execute(
        const rwn::protocol::DeploySubmitCommand& command) override {
        ++executions;
        observed = command;
        rwn::protocol::DeployStatusReply reply{
            .accepted = true, .deployment_id = command.deployment_id,
            .artifact_id = command.artifact_id,
            .artifact_sha256 = std::string(64, 'a'),
            .build_id = "build-deploy", .source_revision = command.revision,
            .status = rwn::protocol::DeploymentWireStatus::active,
            .steps = {{.step = 0, .succeeded = true, .exit_code = 0,
                       .elapsed_ms = 2, .timed_out = false,
                       .cancelled = false, .reason_code = "step_succeeded"}},
            .evidence_sha256 = {}, .reason_code = "deployment_active"};
        reply.evidence_sha256 = rwn::core::sha256_hex(
            rwn::protocol::encode_deploy_evidence_binding(reply));
        return reply;
    }
    rwn::protocol::DeploySubmitCommand observed;
    std::size_t executions{};
};

void deployment_stream_binds_capability_revision_and_evidence() {
    using namespace std::chrono_literals;
    constexpr auto fingerprint =
        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const auto now = rwn::core::WallClock::time_point{} + 980h;
    const auto certificate = rwn::core::PeerCertificate{
        .device_id = "windows-client", .fingerprint = fingerprint,
        .serial = "serial-deploy", .not_before = now - 1h,
        .not_after = now + 24h};
    rwn::node::NodeControlService control({
        .principal_id = "windows-client", .workspaces = {"game"},
        .allowed = {rwn::core::Capability::deploy_execute}});
    control.pair_device({
        .id = "windows-client", .display_name = "Windows client",
        .fingerprint = fingerprint, .certificate = certificate,
        .revoked = false});
    RWN_CHECK(control.open_session({
        .device_id = "windows-client", .session_id = "session-deploy",
        .workspace_id = "game",
        .requested_capabilities = {"deploy.execute"}, .lease_minutes = 15},
        {.tls_1_3_negotiated = true, .client_certificate_present = true,
         .certificate_chain_valid = true, .revocation_checked = true,
         .certificate = certificate}, now).accepted);
    const rwn::protocol::DeploySubmitCommand command{
        .session_id = "session-deploy", .workspace_id = "game",
        .revision = 42, .artifact_id = "artifact-deploy",
        .deployment_id = "deployment-42"};
    ControlTestStream node_stream;
    node_stream.reads = {rwn::protocol::encode({
        .version = 1, .type = rwn::protocol::MessageType::deploy_submit,
        .correlation_id = "deploy-deployment-42",
        .payload = rwn::protocol::encode_deploy_submit_command(command),
        .unknown_fields = {}})};
    RecordingDeploymentWorker worker;
    const auto served = rwn::node::serve_deployment(
        node_stream, control, 42, worker, now);
    RWN_CHECK(served.status == rwn::protocol::DeploymentWireStatus::active);
    RWN_CHECK(worker.executions == 1);
    RWN_CHECK(control.audit().events().back().action ==
              rwn::core::AuditAction::deployment_active);
    RWN_CHECK(control.audit().events().back().evidence_id ==
              served.evidence_sha256);
    ControlTestStream client_stream;
    client_stream.reads = node_stream.writes;
    const auto received = rwn::client::submit_deployment(client_stream, command);
    RWN_CHECK(received == served);
    RWN_CHECK(client_stream.writes.size() == 1);
}

void artifact_stream_resumes_and_verifies_immutable_download() {
    using namespace std::chrono_literals;
    using enum rwn::core::Capability;
    constexpr auto fingerprint =
        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const auto now = rwn::core::WallClock::time_point{} + 900h;
    const auto certificate = rwn::core::PeerCertificate{
        .device_id = "windows-client", .fingerprint = fingerprint,
        .serial = "serial-artifact", .not_before = now - 1h,
        .not_after = now + 24h};
    rwn::node::NodeControlService control({
        .principal_id = "windows-client", .workspaces = {"game"},
        .allowed = {artifact_download}});
    control.pair_device({
        .id = "windows-client", .display_name = "Windows client",
        .fingerprint = fingerprint, .certificate = certificate,
        .revoked = false});
    RWN_CHECK(control.open_session({
        .device_id = "windows-client", .session_id = "session-artifact",
        .workspace_id = "game",
        .requested_capabilities = {"artifact.download"},
        .lease_minutes = 15},
        {.tls_1_3_negotiated = true, .client_certificate_present = true,
         .certificate_chain_valid = true, .revocation_checked = true,
         .certificate = certificate}, now).accepted);

    const std::vector<std::byte> bytes{
        std::byte{'R'}, std::byte{'W'}, std::byte{'N'}, std::byte{'!'}};
    const rwn::protocol::ArtifactFetchCommand fetch{
        .session_id = "session-artifact", .workspace_id = "game",
        .revision = 42, .artifact_id = "artifact-42",
        .transfer_id = "transfer-42"};
    const rwn::protocol::ArtifactResumeCommand resume{
        .session_id = fetch.session_id, .workspace_id = fetch.workspace_id,
        .revision = fetch.revision, .artifact_id = fetch.artifact_id,
        .transfer_id = fetch.transfer_id, .missing_chunks = {0}};
    ControlTestStream node_stream;
    node_stream.reads = {
        rwn::protocol::encode({
            .version = 1, .type = rwn::protocol::MessageType::artifact_manifest,
            .correlation_id = "artifact-transfer-42",
            .payload = rwn::protocol::encode_artifact_fetch_command(fetch),
            .unknown_fields = {}}),
        rwn::protocol::encode({
            .version = 1, .type = rwn::protocol::MessageType::artifact_resume,
            .correlation_id = "resume-transfer-42",
            .payload = rwn::protocol::encode_artifact_resume_command(resume),
            .unknown_fields = {}}),
    };
    RecordingArtifactSource source(bytes);
    const auto served = rwn::node::serve_artifact_download(
        node_stream, control, 42, source, now);
    RWN_CHECK(served.accepted);
    RWN_CHECK(node_stream.writes.size() == 2);
    RWN_CHECK(source.observed_resume.missing_chunks ==
              std::vector<std::uint32_t>{0});

    const auto root = std::filesystem::temp_directory_path() /
        ("rwn-artifact-product-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(root);
    try {
        ControlTestStream client_stream;
        client_stream.reads = node_stream.writes;
        rwn::test::TestDurableFileSystem filesystem;
        const auto downloaded = rwn::client::download_artifact(
            client_stream, fetch, root, "downloads/product.zip", filesystem);
        RWN_CHECK(downloaded.manifest.sha256 == rwn::core::sha256_hex(bytes));
        RWN_CHECK(rwn::core::sha256_file(downloaded.destination) ==
                  downloaded.manifest.sha256);
        RWN_CHECK(client_stream.writes.size() == 2);
    } catch (...) {
        std::filesystem::remove_all(root);
        throw;
    }
    std::filesystem::remove_all(root);
}

void build_stream_binds_session_revision_and_runtime_evidence() {
    using namespace std::chrono_literals;
    using enum rwn::core::Capability;
    constexpr auto fingerprint =
        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const auto now = rwn::core::WallClock::time_point{} + 800h;
    const auto certificate = rwn::core::PeerCertificate{
        .device_id = "windows-client", .fingerprint = fingerprint,
        .serial = "serial-build", .not_before = now - 1h,
        .not_after = now + 24h};
    rwn::node::NodeControlService control({
        .principal_id = "windows-client",
        .workspaces = {"game"},
        .allowed = {build_submit},
    });
    control.pair_device({
        .id = "windows-client", .display_name = "Windows client",
        .fingerprint = fingerprint, .certificate = certificate,
        .revoked = false});
    const auto opened = control.open_session({
        .device_id = "windows-client", .session_id = "session-build",
        .workspace_id = "game", .requested_capabilities = {"build.submit"},
        .lease_minutes = 15},
        {.tls_1_3_negotiated = true, .client_certificate_present = true,
         .certificate_chain_valid = true, .revocation_checked = true,
         .certificate = certificate}, now);
    RWN_CHECK(opened.accepted);

    const auto config = rwn::core::parse_remote_workspace_config(
        "[workspace]\n"
        "id = \"game\"\nname = \"Game\"\nsource = \"windows\"\nmirror = \"macos\"\n"
        "[sync]\ndirection = \"one-way\"\nexclude = [\"build\"]\n"
        "[target.debug]\nnode = \"mac-mini\"\nworking_dir = \".\"\n"
        "command = [\"/usr/bin/cmake\", \"--build\", \"build\"]\n"
        "timeout_seconds = 60\nenvironment_allowlist = [\"SDKROOT\"]\n"
        "[target.debug.artifacts]\npaths = [\"dist/product.zip\"]\n"
        "platform = \"macos\"\narchitecture = \"arm64\"\n"
        "archive_app_bundles = true\n");
    RecordingBuildWorker worker;
    rwn::node::NodeBuildService service(config, 42, worker);
    const rwn::protocol::BuildSubmitCommand command{
        .session_id = "session-build", .workspace_id = "game",
        .revision = 42, .build_id = "build-42", .profile = "debug"};
    ControlTestStream node_stream;
    node_stream.reads.push_back(rwn::protocol::encode({
        .version = 1, .type = rwn::protocol::MessageType::build_submit,
        .correlation_id = "build-build-42",
        .payload = rwn::protocol::encode_build_submit_command(command),
        .unknown_fields = {}}));
    const auto served = service.serve(node_stream, control, now);
    RWN_CHECK(served.reply.accepted);
    RWN_CHECK(served.reply.state == rwn::protocol::BuildWireState::succeeded);
    RWN_CHECK(worker.executions == 1);
    RWN_CHECK(worker.observed_request.pinned_revision == 42);
    RWN_CHECK(served.reply.evidence_sha256 == rwn::core::build_evidence_sha256(
        worker.observed_request,
        {.exit_code = 0, .stdout_log = "real worker output\n",
         .stderr_log = {}, .elapsed = std::chrono::milliseconds{27},
         .timed_out = false, .cancelled = false,
         .stdout_truncated = false, .stderr_truncated = false}));
    RWN_CHECK(control.audit().events().size() == 4);
    RWN_CHECK(control.audit().events()[2].action ==
              rwn::core::AuditAction::build_submitted);
    RWN_CHECK(control.audit().events()[3].evidence_id ==
              served.reply.evidence_sha256);

    ControlTestStream client_stream;
    client_stream.reads = node_stream.writes;
    const auto client_reply = rwn::client::submit_build(client_stream, command);
    RWN_CHECK(client_reply == served.reply);
    RWN_CHECK(rwn::client::verify_build_evidence(
        worker.observed_request, client_reply).exit_code == 0);
    RWN_CHECK(rwn::protocol::decode(client_stream.writes.front()).type ==
              rwn::protocol::MessageType::build_submit);
}

void workspace_stream_services_bind_session_and_commit() {
    const auto root = std::filesystem::temp_directory_path() /
        ("rwn-workspace-stream-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(root);
    const rwn::core::WorkspaceManifest manifest{
        .workspace_id = "game",
        .revision = 1,
        .entries = {},
    };
    const auto manifest_hash = rwn::core::manifest_content_hash(manifest);

    ControlTestStream client_stream;
    client_stream.reads.push_back(rwn::protocol::encode({
        .version = 1,
        .type = rwn::protocol::MessageType::workspace_diff,
        .correlation_id = "manifest-session-1",
        .payload = rwn::protocol::encode_workspace_diff_reply({
            .accepted = true,
            .current_revision = 0,
            .requested_file_paths = {},
            .reason_code = "workspace_diff_ready",
        }),
        .unknown_fields = {},
    }));
    client_stream.reads.push_back(rwn::protocol::encode({
        .version = 1,
        .type = rwn::protocol::MessageType::workspace_commit,
        .correlation_id = "commit-session-1",
        .payload = rwn::protocol::encode_workspace_commit_reply({
            .accepted = true,
            .revision = 1,
            .manifest_sha256 = manifest_hash,
            .reason_code = "workspace_committed",
        }),
        .unknown_fields = {},
    }));
    const auto client_result = rwn::client::sync_workspace(
        client_stream, root, manifest, "session-1");
    RWN_CHECK(client_result.diff.accepted);
    RWN_CHECK(client_result.commit.has_value());
    RWN_CHECK(client_result.commit->accepted);
    RWN_CHECK(client_stream.writes.size() == 2);
    RWN_CHECK(rwn::protocol::decode(client_stream.writes[0]).type ==
              rwn::protocol::MessageType::workspace_manifest);
    RWN_CHECK(rwn::protocol::decode(client_stream.writes[1]).type ==
              rwn::protocol::MessageType::workspace_commit);

    ControlTestStream node_stream;
    node_stream.reads.push_back(client_stream.writes[0]);
    node_stream.reads.push_back(client_stream.writes[1]);
    rwn::test::TestDurableFileSystem filesystem;
    rwn::node::WorkspaceMirrorService service(root, "game", 0, filesystem);
    rwn::node::serve_workspace_sync(service, node_stream);
    RWN_CHECK(node_stream.writes.size() == 2);
    RWN_CHECK(rwn::protocol::decode(node_stream.writes[0]).type ==
              rwn::protocol::MessageType::workspace_diff);
    const auto committed = rwn::protocol::decode_workspace_commit_reply(
        rwn::protocol::decode(node_stream.writes[1]).payload);
    RWN_CHECK(committed.accepted);
    RWN_CHECK(service.current_revision() == 1);
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
}

void node_control_stream_opens_policy_scoped_session() {
    using namespace std::chrono_literals;
    using enum rwn::core::Capability;
    constexpr auto fingerprint =
        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const auto now = rwn::core::WallClock::time_point{} + 600h;
    const auto certificate = rwn::core::PeerCertificate{
        .device_id = "windows-client",
        .fingerprint = fingerprint,
        .serial = "serial-1",
        .not_before = now - 1h,
        .not_after = now + 24h,
    };
    CollectingAuditSink audit_sink;
    rwn::node::NodeControlService service(
        {
            .principal_id = "windows-client",
            .workspaces = {"game"},
            .allowed = {workspace_read, workspace_sync},
        },
        64, &audit_sink);
    service.pair_device({
        .id = "windows-client",
        .display_name = "Windows client",
        .fingerprint = fingerprint,
        .certificate = certificate,
        .revoked = false,
    });
    const auto command = rwn::protocol::SessionOpenCommand{
        .device_id = "windows-client",
        .session_id = "session-600",
        .workspace_id = "game",
        .requested_capabilities = {
            "workspace.read", "workspace.sync", "command.exec"},
        .lease_minutes = 15,
    };
    RWN_CHECK(rwn::protocol::decode_session_open_command(
        rwn::protocol::encode_session_open_command(command)) == command);

    ControlTestStream server_stream;
    server_stream.reads.push_back(rwn::protocol::encode({
        .version = 1,
        .type = rwn::protocol::MessageType::authenticate,
        .correlation_id = "open-600",
        .payload = rwn::protocol::encode_session_open_command(command),
        .unknown_fields = {},
    }));
    const auto opened = service.serve_session_open(
        server_stream,
        {.certificate_sha256 =
             rwn::transport::parse_apple_network_sha256_fingerprint(
                 fingerprint),
         .tls_1_3_negotiated = true,
         .certificate_chain_valid = true,
         .revocation_checked = true},
        now);
    RWN_CHECK(opened.command == command);
    RWN_CHECK(opened.reply.accepted);
    RWN_CHECK(server_stream.writes.size() == 1);
    const auto response = rwn::protocol::decode(server_stream.writes.front());
    RWN_CHECK(response.type == rwn::protocol::MessageType::session_open);
    RWN_CHECK(response.correlation_id == "open-600");
    const auto reply =
        rwn::protocol::decode_session_open_reply(response.payload);
    RWN_CHECK(reply.accepted);
    RWN_CHECK(reply.granted_capabilities ==
              std::vector<std::string>({"workspace.read", "workspace.sync"}));
    RWN_CHECK(reply.denied_capabilities ==
              std::vector<std::string>({"command.exec"}));
    const auto health = service.health("session-600", now + 1min);
    RWN_CHECK(health.ready);
    RWN_CHECK(health.active_sessions == 1);
    RWN_CHECK(health.audit_events == 2);
    RWN_CHECK(service.permits_session(
        "session-600", rwn::core::Capability::workspace_sync,
        "game", now + 1min));
    service.record_workspace_sync(
        "session-600", "game", 1,
        rwn::core::AuditAction::workspace_sync_started,
        rwn::core::AuditResult::allowed,
        "workspace_sync_started", now + 1min);
    service.record_workspace_sync(
        "session-600", "game", 1,
        rwn::core::AuditAction::workspace_sync_committed,
        rwn::core::AuditResult::allowed,
        "workspace_committed", now + 1min);
    service.close_session("session-600", now + 2min);
    RWN_CHECK(service.audit().events().size() == 5);
    RWN_CHECK(audit_sink.lines.size() == 5);

    ControlTestStream client_stream;
    client_stream.reads.push_back(response.payload.empty()
        ? std::vector<std::byte>{}
        : rwn::protocol::encode({
            .version = 1,
            .type = rwn::protocol::MessageType::session_open,
            .correlation_id = "session-" + command.session_id,
            .payload = rwn::protocol::encode_session_open_reply(reply),
            .unknown_fields = {},
        }));
    RWN_CHECK(rwn::client::open_remote_session(client_stream, command) == reply);
    RWN_CHECK(client_stream.writes.size() == 1);
    RWN_CHECK(rwn::protocol::decode(client_stream.writes.front()).type ==
              rwn::protocol::MessageType::authenticate);
}

void apple_network_contract_accepts_explicit_paired_identities() {
    const auto peer =
        rwn::transport::parse_apple_network_sha256_fingerprint(
            "00112233445566778899aabbccddeeff"
            "102030405060708090a0b0c0d0e0f001");
    const std::vector persistent_reference{
        std::byte{0x01}, std::byte{0x23}, std::byte{0x45}};
    const auto client = rwn::transport::AppleNetworkClientOptions{
        .identity = {
            .keychain_persistent_reference = persistent_reference,
            .allowed_peer_certificate_sha256 = {peer},
        },
    };
    rwn::transport::validate_apple_network_client_options(client);
    RWN_CHECK(rwn::transport::apple_network_peer_allowed(
        client.identity.allowed_peer_certificate_sha256, peer));

    const auto server = rwn::transport::AppleNetworkServerOptions{
        .identity = client.identity,
        .listen_port = 4433,
    };
    rwn::transport::validate_apple_network_server_options(server);
    const auto evidence = rwn::transport::single_allowed_peer_evidence(
        server.identity.allowed_peer_certificate_sha256);
    rwn::transport::validate_authenticated_peer_evidence(evidence);
    RWN_CHECK(rwn::transport::certificate_sha256_hex(peer) ==
              "00112233445566778899aabbccddeeff"
              "102030405060708090a0b0c0d0e0f001");
}

void pairing_selector_round_trips_and_rejects_bad_magic() {
    using rwn::transport::PairingTag;
    PairingTag tag{};
    for (std::size_t i = 0; i < tag.size(); ++i) tag[i] = static_cast<std::byte>(i);
    RWN_CHECK(rwn::transport::pairing_id(tag) == "000102030405060708090a0b");

    const auto selector = rwn::transport::encode_pairing_selector(tag);
    static_assert(selector.size() == rwn::transport::pairing_selector_bytes);
    RWN_CHECK(selector[0] == std::byte{'L'} && selector[1] == std::byte{'P'} &&
              selector[2] == std::byte{'H'} && selector[3] == std::byte{'1'});
    RWN_CHECK(std::equal(tag.begin(), tag.end(), selector.begin() + 4));
    const auto decoded = rwn::transport::decode_pairing_selector(selector);
    RWN_CHECK(decoded.has_value() && *decoded == tag);

    // Every magic byte is checked, not only the first.
    for (std::size_t i = 0; i < 4; ++i) {
        auto flipped = selector;
        flipped[i] ^= std::byte{0x01};
        RWN_CHECK(!rwn::transport::decode_pairing_selector(flipped).has_value());
    }

    // The tag is the first 12 bytes of SHA-256 over the root DER.
    const std::vector root{std::byte{0x30}, std::byte{0x03}, std::byte{0x02},
                           std::byte{0x01}, std::byte{0x05}};
    const auto digest = rwn::core::sha256(root);
    const auto root_tag = rwn::transport::pairing_tag(root);
    RWN_CHECK(std::equal(root_tag.begin(), root_tag.end(), digest.begin()));
    RWN_CHECK(rwn::transport::pairing_id(root_tag) ==
              rwn::core::sha256_hex(root).substr(0, 24));
    bool empty_rejected = false;
    try { static_cast<void>(rwn::transport::pairing_tag({})); }
    catch (const std::invalid_argument&) { empty_rejected = true; }
    RWN_CHECK(empty_rejected);
}

class TrustRegistryDirectory {
public:
    explicit TrustRegistryDirectory(const std::string_view name)
        : root_(std::filesystem::temp_directory_path() /
                ("rwn-trust-registry-" + std::string(name) + "-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directories(root_);
    }
    ~TrustRegistryDirectory() {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }
    TrustRegistryDirectory(const TrustRegistryDirectory&) = delete;
    TrustRegistryDirectory& operator=(const TrustRegistryDirectory&) = delete;

    [[nodiscard]] const std::filesystem::path& root() const { return root_; }
    [[nodiscard]] std::filesystem::path file() const { return root_ / "trusted-devices.json"; }
    [[nodiscard]] std::size_t entry_count() const {
        return static_cast<std::size_t>(std::distance(
            std::filesystem::directory_iterator(root_), std::filesystem::directory_iterator()));
    }

private:
    std::filesystem::path root_;
};

[[nodiscard]] rwn::transport::PairingTag trust_tag(const unsigned seed) {
    rwn::transport::PairingTag tag{};
    for (std::size_t i = 0; i < tag.size(); ++i)
        tag[i] = static_cast<std::byte>((seed * 31U + static_cast<unsigned>(i) * 7U + 1U) & 0xffU);
    return tag;
}

void write_trust_file(const std::filesystem::path& path, const std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.close();
    RWN_CHECK(!out.fail());
}

[[nodiscard]] std::string read_trust_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    RWN_CHECK(in.is_open());
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// An invalid file must surface as std::runtime_error from load, never as an
// empty or partial registry.
[[nodiscard]] bool trust_load_rejects(const std::filesystem::path& path) {
    try {
        static_cast<void>(rwn::host::TrustRegistry::load(path));
    } catch (const std::runtime_error&) {
        return true;
    }
    return false;
}

[[nodiscard]] rwn::host::TrustedDevice trusted_device(const unsigned seed, std::string name) {
    rwn::host::TrustedDevice device;
    device.tag = trust_tag(seed);
    device.name = std::move(name);
    device.paired_at = std::chrono::sys_seconds{std::chrono::seconds{1766140800 + seed}};
    return device;
}

[[nodiscard]] std::string trust_document(const std::string_view devices) {
    return std::string(R"({"version":1,"devices":[)") + std::string(devices) + "]}";
}

[[nodiscard]] std::string trust_device_json(const std::string_view id, const std::string_view name,
                                            const std::string_view extra = {}) {
    return std::string(R"({"id":")") + std::string(id) + R"(","name":")" + std::string(name) +
           R"(","always_accept":false,"allow_input":true,"allow_audio":false,"paired_at":1766140800)" +
           std::string(extra) + "}";
}

void trust_registry_round_trips_devices() {
    const TrustRegistryDirectory directory("round-trip");
    rwn::host::TrustRegistry registry;
    auto office = trusted_device(1, "Office PC \"main\" \\ desk");
    office.always_accept = true;
    office.allow_audio = true;
    auto laptop = trusted_device(2, "Caf\xC3\xA9 \xE7\xAD\x86\xE9\x9B\xBB \xF0\x9F\x98\x80");
    laptop.allow_input = false;
    laptop.allow_clipboard = false;
    registry.upsert(office);
    registry.upsert(laptop);
    registry.save(directory.file());
    // No trailing whitespace: removing any byte of the end makes it invalid.
    const auto saved = read_trust_file(directory.file());
    RWN_CHECK(!saved.empty() && saved.back() == '}');

    const auto loaded = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(loaded.devices() == registry.devices());
    RWN_CHECK(loaded.devices().size() == 2U);
    RWN_CHECK(loaded.devices()[0] == office && loaded.devices()[1] == laptop);
    const auto* found = loaded.find_by_tag(trust_tag(2));
    RWN_CHECK(found != nullptr && *found == laptop);
    RWN_CHECK(loaded.find_by_tag(trust_tag(3)) == nullptr);

    // Saving again replaces the file and leaves no temporary behind.
    auto replaced = loaded;
    auto renamed = office;
    renamed.name = "Renamed";
    replaced.upsert(renamed);
    replaced.save(directory.file());
    RWN_CHECK(directory.entry_count() == 1U);
    const auto reloaded = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(reloaded.devices() == replaced.devices());
    RWN_CHECK(reloaded.devices()[0].name == "Renamed");

    // The documented on-disk format loads unchanged and saves byte-identically.
    const auto documented = trust_document(
        R"({"id":"000102030405060708090a0b","name":"Office PC","always_accept":false,)"
        R"("allow_input":true,"allow_audio":false,"paired_at":1766140800})");
    write_trust_file(directory.file(), documented);
    const auto parsed = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(parsed.devices().size() == 1U);
    RWN_CHECK(rwn::transport::pairing_id(parsed.devices()[0].tag) == "000102030405060708090a0b");
    RWN_CHECK(parsed.devices()[0].paired_at.time_since_epoch().count() == 1766140800);
    parsed.save(directory.file());
    RWN_CHECK(read_trust_file(directory.file()) == documented);

    // Save failures throw and remove their temporary file: the destination is
    // a directory, or the parent directory is missing.
    const auto blocked = directory.root() / "blocked.json";
    std::filesystem::create_directory(blocked);
    const auto before = directory.entry_count();
    bool blocked_failed = false;
    try { registry.save(blocked); } catch (const std::runtime_error&) { blocked_failed = true; }
    RWN_CHECK(blocked_failed);
    RWN_CHECK(directory.entry_count() == before);
    RWN_CHECK(std::filesystem::is_directory(blocked));
    bool missing_parent_failed = false;
    try { registry.save(directory.root() / "missing" / "trusted-devices.json"); }
    catch (const std::runtime_error&) { missing_parent_failed = true; }
    RWN_CHECK(missing_parent_failed);
}

void trust_registry_rejects_truncated_file() {
    const TrustRegistryDirectory directory("truncated");
    rwn::host::TrustRegistry registry;
    registry.upsert(trusted_device(1, "Office PC"));
    registry.upsert(trusted_device(2, "Laptop"));
    registry.save(directory.file());
    const auto complete = read_trust_file(directory.file());
    RWN_CHECK(complete.size() > 1U);

    // Power loss: the last byte is missing.
    std::filesystem::resize_file(directory.file(), complete.size() - 1U);
    RWN_CHECK(trust_load_rejects(directory.file()));

    // Every shorter prefix, including an empty file, fails closed as well.
    for (std::size_t length = 0; length < complete.size(); ++length) {
        write_trust_file(directory.file(), std::string_view(complete).substr(0, length));
        if (!trust_load_rejects(directory.file()))
            throw std::runtime_error("truncated trusted-devices.json of " +
                                     std::to_string(length) + " bytes was accepted");
    }
    write_trust_file(directory.file(), complete);
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices() == registry.devices());
}

void trust_registry_remove_hides_device() {
    rwn::host::TrustRegistry registry;
    registry.upsert(trusted_device(1, "Office PC"));
    registry.upsert(trusted_device(2, "Laptop"));
    RWN_CHECK(registry.find_by_tag(trust_tag(1)) != nullptr);
    RWN_CHECK(registry.remove(trust_tag(1)));
    RWN_CHECK(registry.find_by_tag(trust_tag(1)) == nullptr);
    RWN_CHECK(!registry.remove(trust_tag(1)));
    RWN_CHECK(registry.devices().size() == 1U && registry.devices()[0].tag == trust_tag(2));

    // The removal survives a save and load: a revoked tag stays unknown.
    const TrustRegistryDirectory directory("remove");
    registry.save(directory.file());
    const auto loaded = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(loaded.find_by_tag(trust_tag(1)) == nullptr);
    RWN_CHECK(loaded.find_by_tag(trust_tag(2)) != nullptr);
}

void trust_registry_missing_file_is_empty() {
    const TrustRegistryDirectory directory("missing");
    const auto registry = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(registry.devices().empty());
    RWN_CHECK(registry.find_by_tag(trust_tag(1)) == nullptr);
    // A missing parent directory is also "no file yet".
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.root() / "absent" / "trusted-devices.json")
                  .devices().empty());
    // Something that exists but is not a regular file is not "missing".
    std::filesystem::create_directory(directory.file());
    RWN_CHECK(trust_load_rejects(directory.file()));
}

void trust_registry_defaults_and_name_bounds() {
    // R4.3 defaults for a new device.
    const rwn::host::TrustedDevice fresh;
    RWN_CHECK(!fresh.always_accept);
    RWN_CHECK(fresh.allow_input);
    RWN_CHECK(!fresh.allow_audio);
    RWN_CHECK(fresh.allow_clipboard);

    // R4.4 names on upsert: 1..64 bytes, well-formed UTF-8, no control chars.
    rwn::host::TrustRegistry registry;
    registry.upsert(trusted_device(1, std::string(64, 'n')));
    registry.upsert(trusted_device(2, "\xE7\xAD\x86\xE9\x9B\xBB"));
    // 63 ASCII bytes plus a 2-byte character is 65 bytes.
    for (const std::string_view bad : {
             std::string_view{}, std::string_view{"\x01", 1}, std::string_view{"a\nb"},
             std::string_view{"tab\there"}, std::string_view{"nul\0x", 5}, std::string_view{"del\x7f"},
             std::string_view{"c1\xC2\x85"}, std::string_view{"overlong\xC0\xAF"},
             std::string_view{"surrogate\xED\xA0\x80"}, std::string_view{"cut\xE7\xAD"},
             std::string_view{"rlo\xE2\x80\xAE"}, std::string_view{"line\xE2\x80\xA8"}}) {
        bool rejected = false;
        try { registry.upsert(trusted_device(3, std::string(bad))); }
        catch (const std::invalid_argument&) { rejected = true; }
        RWN_CHECK(rejected);
        RWN_CHECK(!rwn::host::valid_device_name(bad));
    }
    for (const auto& too_long : {std::string(65, 'n'), std::string(63, 'n') + "\xC3\xA9"}) {
        bool rejected = false;
        try { registry.upsert(trusted_device(3, too_long)); }
        catch (const std::invalid_argument&) { rejected = true; }
        RWN_CHECK(rejected);
    }
    RWN_CHECK(rwn::host::valid_device_name(std::string(62, 'n') + "\xC3\xA9"));
    RWN_CHECK(registry.devices().size() == 2U && registry.find_by_tag(trust_tag(3)) == nullptr);

    // paired_at outside [0, 9999-12-31T23:59:59Z] is rejected on upsert.
    for (const std::int64_t seconds : {std::int64_t{-1}, rwn::host::maximum_paired_at_seconds + 1}) {
        auto device = trusted_device(3, "Clock");
        device.paired_at = std::chrono::sys_seconds{std::chrono::seconds{seconds}};
        bool rejected = false;
        try { registry.upsert(device); } catch (const std::invalid_argument&) { rejected = true; }
        RWN_CHECK(rejected);
    }

    // Upsert of a known tag replaces in place and keeps the order.
    auto changed = trusted_device(1, "Changed");
    changed.always_accept = true;
    registry.upsert(changed);
    RWN_CHECK(registry.devices().size() == 2U && registry.devices()[0] == changed);

    // At most 64 devices; a 65th new tag is refused, replacing still works.
    for (unsigned seed = 3; registry.devices().size() < rwn::host::maximum_trusted_devices; ++seed)
        registry.upsert(trusted_device(seed, "Device"));
    bool full = false;
    try { registry.upsert(trusted_device(1000, "One too many")); }
    catch (const std::length_error&) { full = true; }
    RWN_CHECK(full);
    RWN_CHECK(registry.devices().size() == rwn::host::maximum_trusted_devices);
    registry.upsert(trusted_device(2, "Still replaceable"));
    RWN_CHECK(registry.find_by_tag(trust_tag(2))->name == "Still replaceable");

    // A full registry saves within the file cap and loads back.
    const TrustRegistryDirectory directory("full");
    registry.save(directory.file());
    RWN_CHECK(std::filesystem::file_size(directory.file()) <= rwn::host::maximum_trusted_devices_file_bytes);
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices() == registry.devices());
}

void trust_registry_load_is_strict() {
    const TrustRegistryDirectory directory("strict");
    constexpr std::string_view id = "000102030405060708090a0b";
    const auto valid_device = trust_device_json(id, "Office PC");
    const auto other_device = trust_device_json("0c0d0e0f1011121314151617", "Laptop");
    const auto many_devices = [&](const std::size_t count) {
        std::string devices;
        for (std::size_t i = 0; i < count; ++i) {
            if (i != 0) devices += ',';
            std::string device_id = "00000000000000000000";
            constexpr char digits[] = "0123456789abcdef";
            for (const auto shift : {12U, 8U, 4U, 0U}) device_id += digits[(i >> shift) & 0x0fU];
            devices += trust_device_json(device_id, "Device");
        }
        return trust_document(devices);
    };
    const auto padded = [&](const std::size_t total) {
        auto text = trust_document(valid_device);
        text.insert(1, total - text.size(), ' ');
        return text;
    };
    const auto with_name = [&](const std::string_view name) {
        return trust_document(trust_device_json(id, name));
    };
    const auto with_paired_at = [&](const std::string_view value) {
        return trust_document(std::string(R"({"id":")") + std::string(id) +
                              R"(","name":"Office PC","always_accept":false,"allow_input":true,)"
                              R"("allow_audio":false,"paired_at":)" + std::string(value) + "}");
    };
    const auto with_flag = [&](const std::string_view value) {
        return trust_document(std::string(R"({"id":")") + std::string(id) +
                              R"(","name":"Office PC","always_accept":)" + std::string(value) +
                              R"(,"allow_input":true,"allow_audio":false,"paired_at":1766140800})");
    };

    const std::vector<std::pair<std::string_view, std::string>> rejected{
        // Trailing data, duplicate keys, unknown keys.
        {"trailing data", trust_document(valid_device) + "x"},
        {"second root value", trust_document(valid_device) + "{}"},
        {"trailing NUL", trust_document(valid_device) + std::string(1, '\0')},
        {"duplicate top-level key", R"({"version":1,"version":1,"devices":[]})"},
        {"duplicate devices key", R"({"version":1,"devices":[],"devices":[]})"},
        {"duplicate device key", trust_document(trust_device_json(id, "Office PC", R"(,"allow_input":true)"))},
        {"duplicate key spelled with escape", trust_document(trust_device_json(id, "Office PC", R"(,"n\u0061me":"x")"))},
        {"unknown top-level key", R"({"version":1,"devices":[],"extra":0})"},
        {"unknown device key", trust_document(trust_device_json(id, "Office PC", R"(,"admin":true)"))},
        // Non-boolean flags.
        {"numeric flag", with_flag("1")},
        {"string flag", with_flag(R"("true")")},
        {"null flag", with_flag("null")},
        {"capitalised flag", with_flag("True")},
        // Numbers out of range or not plain non-negative integers.
        {"paired_at beyond year 9999", with_paired_at("253402300800")},
        {"paired_at overflow", with_paired_at("99999999999999999999999999")},
        {"paired_at negative", with_paired_at("-1")},
        {"paired_at negative zero", with_paired_at("-0")},
        {"paired_at fraction", with_paired_at("1766140800.0")},
        {"paired_at exponent", with_paired_at("1766140800e0")},
        {"paired_at leading zero", with_paired_at("01766140800")},
        {"paired_at string", with_paired_at(R"("1766140800")")},
        {"paired_at missing value", with_paired_at("")},
        {"unknown version", R"({"version":2,"devices":[]})"},
        {"version zero", R"({"version":0,"devices":[]})"},
        {"version fraction", R"({"version":1.0,"devices":[]})"},
        {"version leading zero", R"({"version":01,"devices":[]})"},
        {"version string", R"({"version":"1","devices":[]})"},
        // Missing members.
        {"missing version", R"({"devices":[]})"},
        {"missing devices", R"({"version":1})"},
        {"missing device member", trust_document(
            std::string(R"({"id":")") + std::string(id) +
            R"(","name":"Office PC","always_accept":false,"allow_input":true,"allow_audio":false})")},
        // Nesting beyond the schema and wrong value types.
        {"name is an object", trust_document(std::string(R"({"id":")") + std::string(id) +
            R"(","name":{"a":"b"},"always_accept":false,"allow_input":true,"allow_audio":false,"paired_at":1})")},
        {"device is an array", trust_document("[" + valid_device + "]")},
        {"devices nested arrays", R"({"version":1,"devices":[[[]]]})"},
        {"deep nesting", std::string(R"({"version":1,"devices":)") + std::string(4096, '[') +
                             std::string(4096, ']') + "}"},
        {"devices is an object", R"({"version":1,"devices":{}})"},
        {"root is an array", "[]"},
        {"root is null", "null"},
        // Not JSON at all, or JSON with extensions.
        {"empty file", ""},
        {"whitespace only", " \n\t "},
        {"byte order mark", "\xEF\xBB\xBF" + trust_document(valid_device)},
        {"comment", "/**/" + trust_document(valid_device)},
        {"trailing comma in array", trust_document(valid_device + ",")},
        {"trailing comma in object", R"({"version":1,"devices":[],})"},
        {"single quotes", R"({'version':1,'devices':[]})"},
        {"form feed whitespace", "{\f\"version\":1,\"devices\":[]}"},
        // Invalid UTF-8, raw or after unescaping.
        {"overlong encoding", with_name("a\xC0\xAF")},
        {"overlong three-byte", with_name("a\xE0\x80\xAF")},
        {"encoded surrogate", with_name("a\xED\xA0\x80")},
        {"beyond U+10FFFF", with_name("a\xF4\x90\x80\x80")},
        {"lone continuation byte", with_name("a\x80")},
        {"truncated sequence", with_name("a\xE7\xAD")},
        {"invalid byte FF", with_name("a\xFF")},
        {"lone high surrogate escape", with_name(R"(a\ud800)")},
        {"lone low surrogate escape", with_name(R"(a\udc00)")},
        {"high surrogate then letter", with_name(R"(a\ud800\u0041)")},
        {"reversed surrogate pair", with_name(R"(a\ude00\ud83d)")},
        {"unknown escape", with_name(R"(a\x41)")},
        {"short unicode escape", with_name(R"(a\u41)")},
        {"non-hex unicode escape", with_name(R"(a\u00g1)")},
        // Names: control characters (raw or escaped), empty, too long.
        {"raw control character", with_name("a\tb")},
        {"escaped control character", with_name(R"(a\u0007b)")},
        {"escaped newline", with_name(R"(a\nb)")},
        {"escaped NUL", with_name(R"(a\u0000b)")},
        {"escaped DEL", with_name(R"(a\u007fb)")},
        {"escaped C1 control", with_name(R"(a\u0085b)")},
        {"escaped bidi override", with_name(R"(a\u202eb)")},
        {"empty name", with_name("")},
        {"65-byte name", with_name(std::string(65, 'n'))},
        {"65 bytes after unescaping", with_name(std::string(63, 'n') + R"(\u00e9)")},
        // Ids.
        {"uppercase id", trust_document(trust_device_json("000102030405060708090A0B", "Office PC"))},
        {"short id", trust_document(trust_device_json("000102030405060708090a0", "Office PC"))},
        {"long id", trust_document(trust_device_json("000102030405060708090a0b0", "Office PC"))},
        {"non-hex id", trust_document(trust_device_json("000102030405060708090a0g", "Office PC"))},
        {"empty id", trust_document(trust_device_json("", "Office PC"))},
        {"duplicate ids", trust_document(valid_device + "," + trust_device_json(id, "Laptop"))},
        // Counts and sizes.
        {"65 devices", many_devices(rwn::host::maximum_trusted_devices + 1U)},
        {"file over 64 KiB", padded(rwn::host::maximum_trusted_devices_file_bytes + 1U)},
    };
    for (const auto& [label, text] : rejected) {
        write_trust_file(directory.file(), text);
        if (!trust_load_rejects(directory.file()))
            throw std::runtime_error("accepted malformed trusted-devices.json: " + std::string(label));
    }

    // Strict is not brittle: JSON whitespace, any member order, escapes and
    // surrogate pairs, and the exact caps are all accepted.
    write_trust_file(directory.file(),
        "{\r\n \"devices\" : [\n  " + other_device + " ,\t" +
        R"({"paired_at":0,"allow_audio":true,"allow_input":false,"always_accept":true,)"
        R"("name":"Caf\u00E9 \ud83d\ude00 \"q\" \\ \/ \u7B46","id":"\u003000102030405060708090a0b"})" +
        "\n ],\n \"version\" : 1\n}");
    const auto loaded = rwn::host::TrustRegistry::load(directory.file());
    RWN_CHECK(loaded.devices().size() == 2U);
    const auto& escaped = loaded.devices()[1];
    RWN_CHECK(rwn::transport::pairing_id(escaped.tag) == id);
    RWN_CHECK(escaped.name == "Caf\xC3\xA9 \xF0\x9F\x98\x80 \"q\" \\ / \xE7\xAD\x86");
    RWN_CHECK(escaped.always_accept && !escaped.allow_input && escaped.allow_audio);
    RWN_CHECK(escaped.paired_at.time_since_epoch().count() == 0);
    RWN_CHECK(loaded.devices()[0].name == "Laptop");

    write_trust_file(directory.file(), with_paired_at("253402300799"));
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices()[0].paired_at.time_since_epoch().count() ==
              rwn::host::maximum_paired_at_seconds);
    write_trust_file(directory.file(), with_name(std::string(64, 'n')));
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices()[0].name == std::string(64, 'n'));
    write_trust_file(directory.file(), many_devices(rwn::host::maximum_trusted_devices));
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices().size() ==
              rwn::host::maximum_trusted_devices);
    write_trust_file(directory.file(), padded(rwn::host::maximum_trusted_devices_file_bytes));
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices().size() == 1U);
    write_trust_file(directory.file(), R"({"version":1,"devices":[]})");
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices().empty());
}

// Session policy tests use an arbitrary steady_clock origin with room on
// both sides, so "time went backwards" can be injected too.
[[nodiscard]] rwn::host::SessionPolicy::time_point policy_t0() {
    return rwn::host::SessionPolicy::time_point{} + std::chrono::hours{1};
}

[[nodiscard]] rwn::host::TrustedDevice policy_device(const unsigned seed,
                                                     const bool always_accept = false) {
    auto device = trusted_device(seed, "Device " + std::to_string(seed));
    device.always_accept = always_accept;
    return device;
}

// Distinct tags for any n below 65536 (trust_tag repeats after 256 seeds).
[[nodiscard]] rwn::transport::PairingTag policy_tag(const unsigned n) {
    rwn::transport::PairingTag tag{};
    tag[0] = static_cast<std::byte>(n & 0xffU);
    tag[1] = static_cast<std::byte>((n >> 8U) & 0xffU);
    tag[11] = std::byte{0xa5};
    return tag;
}

void policy_rejects_second_session_as_busy() {
    using rwn::host::Admission;
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    rwn::host::SessionPolicy policy;
    const auto a = policy_device(1, true);
    const auto b = policy_device(2, true);
    const auto c = policy_device(3);
    RWN_CHECK(!policy.active());
    RWN_CHECK(policy.decide(a, true, t0) == Admission::admit);
    policy.on_session_start(a.tag, t0);
    RWN_CHECK(policy.active());

    // Step 1 comes before everything: another always-accept device, the same
    // device, a device in cooldown and a device with no tray are all busy.
    RWN_CHECK(policy.decide(b, true, t0 + 1s) == Admission::reject_busy);
    RWN_CHECK(policy.decide(a, true, t0 + 1s) == Admission::reject_busy);
    RWN_CHECK(policy.decide(c, false, t0 + 1s) == Admission::reject_busy);
    policy.on_consent(c.tag, false, t0 + 1s);
    RWN_CHECK(policy.decide(c, true, t0 + 2s) == Admission::reject_busy);

    // A second start is refused and leaves the first session in place.
    bool second_refused = false;
    try { policy.on_session_start(b.tag, t0 + 2s); } catch (const std::logic_error&) { second_refused = true; }
    RWN_CHECK(second_refused);
    RWN_CHECK(policy.active());
    RWN_CHECK(!policy.expired(t0 + 2s));

    policy.on_session_end(rwn::host::EndReason::viewer_closed, t0 + 3s);
    RWN_CHECK(!policy.active());
    RWN_CHECK(policy.decide(b, true, t0 + 3s) == Admission::admit);
    // A device whose consent was rejected cannot start a session during its
    // cooldown even if the caller tries.
    bool cooled_refused = false;
    try { policy.on_session_start(c.tag, t0 + 3s); } catch (const std::logic_error&) { cooled_refused = true; }
    RWN_CHECK(cooled_refused);
    RWN_CHECK(!policy.active());
}

void policy_rejected_device_cools_down_10s() {
    using rwn::host::Admission;
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    rwn::host::SessionPolicy policy;
    const auto a = policy_device(1);
    const auto b = policy_device(2);
    RWN_CHECK(policy.decide(a, true, t0) == Admission::ask);
    policy.on_consent(a.tag, false, t0);
    RWN_CHECK(policy.decide(a, true, t0) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(a, true, t0 + 9s) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(a, true, t0 + 10s) == Admission::ask);
    RWN_CHECK(policy.decide(a, true, t0 + 11s) == Admission::ask);
    // Step 2 comes before steps 3 and 4.
    auto a_always = a;
    a_always.always_accept = true;
    RWN_CHECK(policy.decide(a_always, true, t0 + 9s) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(a_always, true, t0 + 10s) == Admission::admit);
    RWN_CHECK(policy.decide(a, false, t0 + 9s) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(a, false, t0 + 10s) == Admission::reject_no_tray);
    // The cooldown is per device.
    RWN_CHECK(policy.decide(b, true, t0 + 1s) == Admission::ask);
    // An injected time before the rejection is still inside the cooldown.
    RWN_CHECK(policy.decide(a, true, t0 - 1s) == Admission::reject_cooldown);

    // An accepted consent clears the cooldown.
    policy.on_consent(b.tag, false, t0 + 20s);
    RWN_CHECK(policy.decide(b, true, t0 + 21s) == Admission::reject_cooldown);
    policy.on_consent(b.tag, true, t0 + 22s);
    RWN_CHECK(policy.decide(b, true, t0 + 23s) == Admission::ask);

    // A rejection cancels a grace the device still had.
    policy.on_session_start(a.tag, t0 + 30s);
    policy.on_session_lost(t0 + 40s);
    RWN_CHECK(policy.decide(a, false, t0 + 41s) == Admission::admit);
    policy.on_consent(a.tag, false, t0 + 42s);
    RWN_CHECK(policy.decide(a, false, t0 + 51s) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(a, false, t0 + 52s) == Admission::reject_no_tray);
    RWN_CHECK(policy.decide(a, true, t0 + 52s) == Admission::ask);
}

void policy_grace_admits_reconnect_within_2min_without_tray() {
    using rwn::host::Admission;
    using rwn::host::EndReason;
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    rwn::host::SessionPolicy policy;
    const auto a = policy_device(1);
    const auto b = policy_device(2);
    RWN_CHECK(policy.decide(a, true, t0) == Admission::ask);
    // An accepted consent alone is not a grace; only a dropped session is.
    policy.on_consent(a.tag, true, t0);
    RWN_CHECK(policy.decide(a, false, t0 + 1s) == Admission::reject_no_tray);
    policy.on_session_start(a.tag, t0 + 1s);
    // The helper restarts (logon/logoff): the session is lost, not ended.
    const auto drop = t0 + 60s;
    policy.on_session_lost(drop);
    RWN_CHECK(!policy.active());
    RWN_CHECK(policy.decide(a, false, drop) == Admission::admit);
    RWN_CHECK(policy.decide(a, false, drop + 119s) == Admission::admit);
    RWN_CHECK(policy.decide(a, false, drop + 120s) == Admission::reject_no_tray);
    RWN_CHECK(policy.decide(a, false, drop + 121s) == Admission::reject_no_tray);
    RWN_CHECK(policy.decide(a, true, drop + 121s) == Admission::ask);
    // An injected time before the drop is not inside the grace.
    RWN_CHECK(policy.decide(a, false, drop - 1s) == Admission::reject_no_tray);
    // Device A's grace never admits device B.
    RWN_CHECK(policy.decide(b, false, drop + 1s) == Admission::reject_no_tray);
    RWN_CHECK(policy.decide(b, true, drop + 1s) == Admission::ask);

    // The reconnect consumes the grace; a deliberate end leaves none.
    policy.on_session_start(a.tag, drop + 10s);
    policy.on_session_end(EndReason::viewer_closed, drop + 20s);
    RWN_CHECK(policy.decide(a, false, drop + 21s) == Admission::reject_no_tray);

    // A session admitted through a grace drops again: grace again.
    policy.on_consent(b.tag, true, drop + 29s);
    policy.on_session_start(b.tag, drop + 30s);
    policy.on_session_lost(drop + 40s);
    policy.on_session_start(b.tag, drop + 50s);
    policy.on_session_lost(drop + 60s);
    RWN_CHECK(policy.decide(b, false, drop + 179s) == Admission::admit);
    RWN_CHECK(policy.decide(b, false, drop + 180s) == Admission::reject_no_tray);

    // An always-accept session creates a grace that still holds after the
    // device stops being always-accept.
    rwn::host::SessionPolicy always;
    auto c = policy_device(3, true);
    RWN_CHECK(always.decide(c, false, t0) == Admission::admit);
    always.on_session_start(c.tag, t0);
    always.on_session_lost(t0 + 5s);
    c.always_accept = false;
    RWN_CHECK(always.decide(c, false, t0 + 124s) == Admission::admit);
    RWN_CHECK(always.decide(c, false, t0 + 125s) == Admission::reject_no_tray);

    // busy and rejected are "other" end reasons and keep the grace.
    for (const auto reason : {EndReason::busy, EndReason::rejected}) {
        rwn::host::SessionPolicy kept;
        kept.on_session_start(a.tag, t0);
        kept.on_session_end(reason, t0 + 1s);
        RWN_CHECK(kept.decide(a, false, t0 + 120s) == Admission::admit);
        RWN_CHECK(kept.decide(a, false, t0 + 121s) == Admission::reject_no_tray);
    }
    // Ending or losing a session that is not active creates nothing.
    rwn::host::SessionPolicy idle_policy;
    idle_policy.on_session_lost(t0);
    idle_policy.on_session_end(EndReason::busy, t0);
    RWN_CHECK(idle_policy.decide(a, false, t0 + 1s) == Admission::reject_no_tray);
}

void policy_idle_expiry_cancels_grace() {
    using rwn::host::Admission;
    using rwn::host::EndReason;
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    const auto a = policy_device(1);
    {
        rwn::host::SessionPolicy policy;
        policy.on_consent(a.tag, true, t0);
        policy.on_session_start(a.tag, t0);
        RWN_CHECK(policy.expired(t0 + 15min));
        policy.on_session_end(EndReason::idle, t0 + 15min);
        RWN_CHECK(policy.decide(a, true, t0 + 15min + 1s) == Admission::ask);
        RWN_CHECK(policy.decide(a, false, t0 + 15min + 1s) == Admission::reject_no_tray);
    }
    // An earlier unexpected drop's grace is cancelled too: drop, reconnect
    // through the grace, then end by idle.
    {
        rwn::host::SessionPolicy policy;
        policy.on_session_start(a.tag, t0);
        policy.on_session_lost(t0 + 1s);
        policy.on_session_start(a.tag, t0 + 2s);
        policy.on_session_end(EndReason::idle, t0 + 3s);
        RWN_CHECK(policy.decide(a, false, t0 + 4s) == Admission::reject_no_tray);
        RWN_CHECK(policy.decide(a, true, t0 + 4s) == Admission::ask);
    }
    // host_disconnect, viewer_closed and revoked cancel as well, and so does
    // any value that is not an enumerator. (host_disconnect also cools the
    // device down for 10 s: policy_host_disconnect_cools_down_10s.)
    for (const auto reason : {EndReason::host_disconnect, EndReason::viewer_closed, EndReason::revoked,
                              static_cast<EndReason>(0), static_cast<EndReason>(7),
                              static_cast<EndReason>(255)}) {
        rwn::host::SessionPolicy policy;
        policy.on_session_start(a.tag, t0);
        policy.on_session_end(reason, t0 + 1s);
        RWN_CHECK(!policy.active());
        const auto after = reason == EndReason::host_disconnect ? t0 + 11s : t0 + 2s;
        RWN_CHECK(policy.decide(a, false, after) == Admission::reject_no_tray);
        RWN_CHECK(policy.decide(a, true, after) == Admission::ask);
    }
}

// Final review C1: the person at the host pressed Disconnect (or turned
// hosting off). The device is refused for 10 s, before always-accept and
// before any grace, so a Viewer that reconnects at once is not admitted
// again; then it is asked (or admitted by always-accept) as usual. Other end
// reasons start no cooldown.
void policy_host_disconnect_cools_down_10s() {
    using rwn::host::Admission;
    using rwn::host::EndReason;
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    const auto always = policy_device(1, true);
    const auto asked = policy_device(2);
    {
        rwn::host::SessionPolicy policy;
        RWN_CHECK(policy.decide(always, false, t0) == Admission::admit);
        policy.on_session_start(always.tag, t0);
        policy.on_session_end(EndReason::host_disconnect, t0 + 5s);
        RWN_CHECK(policy.decide(always, true, t0 + 5s) == Admission::reject_cooldown);
        RWN_CHECK(policy.decide(always, false, t0 + 14s) == Admission::reject_cooldown);
        bool refused = false;
        try { policy.on_session_start(always.tag, t0 + 14s); } catch (const std::logic_error&) { refused = true; }
        RWN_CHECK(refused && !policy.active());
        RWN_CHECK(policy.decide(always, false, t0 + 15s) == Admission::admit);
    }
    {
        // A session admitted through a grace: the Disconnect ends the grace
        // as well, and the cooldown comes first.
        rwn::host::SessionPolicy policy;
        policy.on_consent(asked.tag, true, t0);
        policy.on_session_start(asked.tag, t0);
        policy.on_session_lost(t0 + 1s);
        RWN_CHECK(policy.decide(asked, false, t0 + 2s) == Admission::admit);
        policy.on_session_start(asked.tag, t0 + 2s);
        policy.on_session_end(EndReason::host_disconnect, t0 + 3s);
        RWN_CHECK(policy.decide(asked, true, t0 + 12s) == Admission::reject_cooldown);
        RWN_CHECK(policy.decide(asked, true, t0 + 13s) == Admission::ask);
        RWN_CHECK(policy.decide(asked, false, t0 + 13s) == Admission::reject_no_tray);
        // An accepted prompt clears it, as for any cooldown.
        policy.on_session_start(asked.tag, t0 + 20s);
        policy.on_session_end(EndReason::host_disconnect, t0 + 21s);
        policy.on_consent(asked.tag, true, t0 + 22s);
        RWN_CHECK(policy.decide(asked, true, t0 + 22s) == Admission::ask);
    }
    for (const auto reason : {EndReason::idle, EndReason::revoked, EndReason::busy, EndReason::rejected,
                              EndReason::viewer_closed}) {
        rwn::host::SessionPolicy policy;
        policy.on_session_start(always.tag, t0);
        policy.on_session_end(reason, t0 + 1s);
        RWN_CHECK(policy.decide(always, true, t0 + 2s) == Admission::admit);
    }
    // Ending a session that is not active cools nothing down.
    rwn::host::SessionPolicy idle_policy;
    idle_policy.on_session_end(EndReason::host_disconnect, t0);
    RWN_CHECK(idle_policy.decide(always, true, t0 + 1s) == Admission::admit);
}

void policy_activity_extends_15min() {
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    rwn::host::SessionPolicy policy;
    // No session: nothing is alive, so the answer fails closed.
    RWN_CHECK(policy.expired(t0));
    policy.on_activity(t0);
    RWN_CHECK(!policy.active());

    // Without activity the deadline is start + 15 min.
    policy.on_session_start(policy_tag(1), t0);
    RWN_CHECK(!policy.expired(t0));
    RWN_CHECK(!policy.expired(t0 + 14min + 59s));
    RWN_CHECK(policy.expired(t0 + 15min));
    RWN_CHECK(policy.expired(t0 + 15min + 1s));

    // Activity at 10 min moves the deadline to 25 min.
    policy.on_activity(t0 + 10min);
    RWN_CHECK(!policy.expired(t0 + 15min));
    RWN_CHECK(!policy.expired(t0 + 24min + 59s));
    RWN_CHECK(policy.expired(t0 + 25min));
    RWN_CHECK(policy.expired(t0 + 25min + 1s));
    // A stale, reordered activity timestamp does not move the deadline back.
    policy.on_activity(t0 + 5min);
    RWN_CHECK(!policy.expired(t0 + 24min + 59s));
    RWN_CHECK(policy.expired(t0 + 25min));
    // Later activity extends it again.
    policy.on_activity(t0 + 20min);
    RWN_CHECK(!policy.expired(t0 + 34min + 59s));
    RWN_CHECK(policy.expired(t0 + 35min));

    policy.on_session_end(rwn::host::EndReason::idle, t0 + 35min);
    RWN_CHECK(policy.expired(t0 + 35min));
    // Activity reported with no session does not carry into the next one.
    policy.on_activity(t0 + 40min);
    policy.on_session_start(policy_tag(1), t0 + 36min);
    RWN_CHECK(!policy.expired(t0 + 50min + 59s));
    RWN_CHECK(policy.expired(t0 + 51min));
}

void keyboard_state_and_acks_are_not_activity() {
    using rwn::desktop::ReverseControlType;
    using rwn::host::counts_as_activity;
    RWN_CHECK(counts_as_activity(ReverseControlType::input_event));
    RWN_CHECK(counts_as_activity(ReverseControlType::release_all_input));
    RWN_CHECK(counts_as_activity(ReverseControlType::text_clipboard));
    RWN_CHECK(!counts_as_activity(ReverseControlType::keyboard_state));
    RWN_CHECK(!counts_as_activity(ReverseControlType::frame_commit_ack));
    RWN_CHECK(!counts_as_activity(ReverseControlType::request_full_snapshot));
    RWN_CHECK(!counts_as_activity(ReverseControlType::ping));
    // Every other byte value, including future types, is not activity.
    for (unsigned value = 0; value <= 0xffU; ++value) {
        const bool listed = value == 1U || value == 2U || value == 6U;
        RWN_CHECK(counts_as_activity(static_cast<ReverseControlType>(value)) == listed);
    }
}

void reverse_control_session_close_round_trips() {
    using namespace rwn::desktop;
    // The Viewer's deliberate close: type 8, an empty payload, any session.
    RWN_CHECK(static_cast<std::uint8_t>(ReverseControlType::session_close) == 8U);
    const ReverseControlHeader close{
        .type = ReverseControlType::session_close,
        .flags = 0,
        .payload_size = 0,
        .input_epoch = 1,
        .sequence = 3,
        .occurred_at_us = 1,
    };
    const auto wire = encode_reverse_control_header(close);
    const auto decoded = decode_reverse_control_header(wire);
    RWN_CHECK(decoded.type == ReverseControlType::session_close && decoded.sequence == 3U &&
              decoded.payload_size == 0U);
    validate_reverse_control_payload(decoded, {});
    const std::array payload{std::byte{0}};
    auto with_payload = close;
    with_payload.payload_size = 1;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { validate_reverse_control_payload(with_payload, payload); },
        "session_close with a payload");
    // It is not activity: it never extends a session.
    RWN_CHECK(!rwn::host::counts_as_activity(ReverseControlType::session_close));
    // The type byte follows the 4-byte magic and the 2-byte version. Type 9
    // is now secure_attention (Task 9) and type 10 visual_capabilities; the
    // next unknown value, 11, is checked in host_service_tests.
    RWN_CHECK(wire.at(6) == std::byte{8});
    auto forged = wire;
    forged.at(6) = std::byte{0};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_reverse_control_header(forged)); },
        "reverse control type 0");
}

void visual_session_end_round_trips_and_rejects_unknown_reason() {
    using namespace rwn::desktop;
    const VisualMessageHeader valid{
        .type = VisualMessageType::session_end,
        .flags = 0,
        .payload_size = 1,
        .session_generation = 1,
        .representation_epoch = 1,
        .visual_sequence = 1,
        .frame_id = 0,
        .captured_at_us = 1,
    };
    const auto wire = encode_visual_message_header(valid);
    RWN_CHECK(decode_visual_message_header(wire) == valid);
    for (unsigned value = 1; value <= 6U; ++value) {
        const auto reason = static_cast<std::uint8_t>(value);
        const auto payload = encode_visual_session_end(reason);
        RWN_CHECK(payload.size() == visual_session_end_payload_size);
        RWN_CHECK(payload.size() == 1U && payload[0] == std::byte{reason});
        RWN_CHECK(decode_visual_session_end(payload) == reason);
        validate_visual_message_payload(valid, payload);
    }
    for (const unsigned value : {0U, 7U, 0xffU}) {
        const auto reason = static_cast<std::uint8_t>(value);
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(encode_visual_session_end(reason)); },
            "session end encodes an unknown reason");
        const std::array payload{std::byte{reason}};
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(decode_visual_session_end(payload)); },
            "session end decodes an unknown reason");
        rwn::test::require_throws<std::invalid_argument>(
            [&] { validate_visual_message_payload(valid, payload); },
            "session end message carries an unknown reason");
    }
    // The payload is exactly one byte, in the codec and in the header.
    rwn::test::require_throws<std::invalid_argument>(
        [] { static_cast<void>(decode_visual_session_end(std::span<const std::byte>{})); },
        "empty session end payload");
    const std::array two{std::byte{1}, std::byte{1}};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_session_end(two)); },
        "two-byte session end payload");
    for (const std::uint32_t size : {0U, 2U, 0xffffffffU}) {
        auto oversized = valid;
        oversized.payload_size = size;
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(encode_visual_message_header(oversized)); },
            "session end header with a payload other than one byte");
        auto forged = wire;
        forged.at(12) = std::byte{static_cast<std::uint8_t>(size >> 24U)};
        forged.at(13) = std::byte{static_cast<std::uint8_t>(size >> 16U)};
        forged.at(14) = std::byte{static_cast<std::uint8_t>(size >> 8U)};
        forged.at(15) = std::byte{static_cast<std::uint8_t>(size)};
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(decode_visual_message_header(forged)); },
            "forged session end payload size");
    }
    auto flagged = valid;
    flagged.flags = visual_flag_frame_final;
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(encode_visual_message_header(flagged)); },
        "session end header with flags");
    rwn::test::require_throws<std::invalid_argument>(
        [&] { validate_visual_message_payload(valid, two); },
        "session end payload size mismatch");
    // The next type value is still unknown.
    auto unknown = wire;
    unknown.at(6) = std::byte{static_cast<std::uint8_t>(VisualMessageType::session_end) + 1U};
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(decode_visual_message_header(unknown)); },
        "visual message type after session end");
    for (const auto mode : {VisualRuntimeMode::h264, VisualRuntimeMode::hybrid,
                            VisualRuntimeMode::exact_only})
        RWN_CHECK(visual_message_allowed(mode, VisualMessageType::session_end));
    // The wire byte is the host's EndReason value.
    using rwn::host::EndReason;
    RWN_CHECK(visual_session_end_idle == static_cast<std::uint8_t>(EndReason::idle));
    RWN_CHECK(visual_session_end_revoked == static_cast<std::uint8_t>(EndReason::revoked));
    RWN_CHECK(visual_session_end_busy == static_cast<std::uint8_t>(EndReason::busy));
    RWN_CHECK(visual_session_end_rejected == static_cast<std::uint8_t>(EndReason::rejected));
    RWN_CHECK(visual_session_end_host_disconnect ==
              static_cast<std::uint8_t>(EndReason::host_disconnect));
    RWN_CHECK(visual_session_end_viewer_closed ==
              static_cast<std::uint8_t>(EndReason::viewer_closed));
}

void viewer_reconnects_only_after_ordinary_session_ends() {
    using rwn::desktop::visual_session_end_allows_reconnect;
    using rwn::host::EndReason;
    const auto allows = [](const EndReason reason) {
        return visual_session_end_allows_reconnect(static_cast<std::uint8_t>(reason));
    };
    // The host ended the session on purpose: reconnecting would only repeat it.
    RWN_CHECK(!allows(EndReason::idle));
    RWN_CHECK(!allows(EndReason::busy));
    RWN_CHECK(!allows(EndReason::rejected));
    RWN_CHECK(!allows(EndReason::revoked));
    // Final review C1: the person at the host pressed Disconnect. A helper
    // that stops (logon, logoff, service stop) sends nothing and is an
    // ordinary drop, which keeps today's reconnect.
    RWN_CHECK(!allows(EndReason::host_disconnect));
    // The same as an ordinary drop.
    RWN_CHECK(allows(EndReason::viewer_closed));
    // Anything else is not a reason to reconnect.
    for (const unsigned value : {0U, 7U, 0xffU})
        RWN_CHECK(!visual_session_end_allows_reconnect(static_cast<std::uint8_t>(value)));
}

void pairing_gate_single_flight_and_60s_cooldown() {
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    const auto source = [](const unsigned last) {
        return rwn::host::PairingGate::Source{std::byte{192}, std::byte{168}, std::byte{1},
                                              static_cast<std::byte>(last)};
    };
    const auto a = source(10);
    const auto b = source(11);
    const auto c = source(12);
    rwn::host::PairingGate gate;

    // One pairing at a time, globally.
    RWN_CHECK(gate.try_begin(a, t0));
    RWN_CHECK(!gate.try_begin(b, t0));
    RWN_CHECK(!gate.try_begin(a, t0));
    // end() for a source that is not in flight changes nothing.
    gate.end(b, false, t0);
    RWN_CHECK(!gate.try_begin(c, t0));
    RWN_CHECK(gate.try_begin(b, t0 + 61s) == false);

    // Rejected (or timed out): A cools down for 60 s; others may pair.
    gate.end(a, false, t0);
    RWN_CHECK(!gate.try_begin(a, t0));
    RWN_CHECK(!gate.try_begin(a, t0 + 59s));
    RWN_CHECK(!gate.try_begin(a, t0 - 1s));
    RWN_CHECK(gate.try_begin(b, t0 + 1s));
    // A second end() for the same pairing is ignored.
    gate.end(b, true, t0 + 2s);
    gate.end(b, false, t0 + 2s);
    // Approval applies no cooldown.
    RWN_CHECK(gate.try_begin(b, t0 + 3s));
    gate.end(b, true, t0 + 3s);
    RWN_CHECK(gate.try_begin(c, t0 + 4s));
    gate.end(c, true, t0 + 4s);

    // The cooldown is over at exactly 60 s.
    RWN_CHECK(!gate.try_begin(a, t0 + 59s));
    RWN_CHECK(gate.try_begin(a, t0 + 60s));
    gate.end(a, false, t0 + 60s);
    RWN_CHECK(!gate.try_begin(a, t0 + 119s));
    RWN_CHECK(gate.try_begin(a, t0 + 121s));
    gate.end(a, true, t0 + 121s);
    RWN_CHECK(gate.try_begin(a, t0 + 122s));
    gate.end(a, false, t0 + 122s);
}

void pairing_gate_cooldowns_are_bounded() {
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    const auto source = [](const unsigned n) {
        return rwn::host::PairingGate::Source{std::byte{10}, std::byte{0},
                                              static_cast<std::byte>(n >> 8U),
                                              static_cast<std::byte>(n & 0xffU)};
    };
    rwn::host::PairingGate gate;
    for (unsigned n = 0; n < rwn::host::maximum_pairing_cooldowns - 1U; ++n) {
        RWN_CHECK(gate.try_begin(source(n), t0 + std::chrono::milliseconds{n}));
        gate.end(source(n), false, t0 + std::chrono::milliseconds{n});
    }
    // 255 live entries: one more source may still pair, and its rejection
    // fills the table.
    const auto last = source(rwn::host::maximum_pairing_cooldowns - 1U);
    RWN_CHECK(gate.try_begin(last, t0 + 30s));
    gate.end(last, false, t0 + 30s);
    // Full of live entries: every new source is refused rather than an
    // entry being dropped early.
    const auto fresh = source(1000);
    RWN_CHECK(!gate.try_begin(fresh, t0 + 31s));
    RWN_CHECK(!gate.try_begin(fresh, t0 + 59s));
    // Once the older 255 entries pass 60 s they are pruned and new sources
    // pair again, while the newest entry still cools down.
    RWN_CHECK(gate.try_begin(fresh, t0 + 61s));
    gate.end(fresh, true, t0 + 61s);
    RWN_CHECK(!gate.try_begin(last, t0 + 89s));
    RWN_CHECK(gate.try_begin(last, t0 + 90s));
    gate.end(last, true, t0 + 90s);
    // A pruned source pairs again.
    RWN_CHECK(gate.try_begin(source(0), t0 + 91s));
    gate.end(source(0), true, t0 + 91s);
}

void policy_record_table_overflow_fails_closed() {
    using rwn::host::Admission;
    using namespace std::chrono_literals;
    const auto t0 = policy_t0();
    rwn::host::SessionPolicy policy;
    for (unsigned n = 0; n < rwn::host::maximum_session_policy_records; ++n)
        policy.on_consent(policy_tag(n), false, t0);
    auto other = policy_device(1);
    other.tag = policy_tag(5000);
    RWN_CHECK(policy.decide(other, true, t0 + 1s) == Admission::ask);
    // No room for one more rejection: every device is refused for the
    // cooldown instead of the rejection being forgotten.
    auto overflow = policy_device(2);
    overflow.tag = policy_tag(rwn::host::maximum_session_policy_records);
    policy.on_consent(overflow.tag, false, t0 + 1s);
    RWN_CHECK(policy.decide(overflow, true, t0 + 2s) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(other, true, t0 + 2s) == Admission::reject_cooldown);
    // The older entries expire at t0 + 10 s; the overflow cooldown at t0 + 11 s.
    RWN_CHECK(policy.decide(other, true, t0 + 10s) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(other, true, t0 + 11s) == Admission::ask);
    RWN_CHECK(policy.decide(overflow, true, t0 + 11s) == Admission::ask);
    // Expired records are pruned, so new rejections fit again.
    policy.on_consent(overflow.tag, false, t0 + 20s);
    RWN_CHECK(policy.decide(overflow, true, t0 + 29s) == Admission::reject_cooldown);
    RWN_CHECK(policy.decide(other, true, t0 + 21s) == Admission::ask);
}

[[nodiscard]] std::vector<std::byte> consent_frame(const std::uint8_t kind,
                                                   const std::vector<std::byte>& payload,
                                                   const std::size_t length_field) {
    std::vector<std::byte> frame{std::byte{'L'}, std::byte{'P'}, std::byte{'C'}, std::byte{'1'},
                                 std::byte{kind},
                                 static_cast<std::byte>((length_field >> 8U) & 0xffU),
                                 static_cast<std::byte>(length_field & 0xffU)};
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

[[nodiscard]] std::vector<std::byte> consent_bytes(const std::string_view text) {
    std::vector<std::byte> bytes;
    for (const auto character : text) bytes.push_back(static_cast<std::byte>(character));
    return bytes;
}

template <typename Decode>
[[nodiscard]] bool consent_decode_rejects(const std::vector<std::byte>& frame, Decode&& decode) {
    try {
        static_cast<void>(decode(std::span<const std::byte>(frame)));
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}

void consent_wire_round_trips_and_bounds() {
    using namespace rwn::host;
    const auto decode_any = [](const std::span<const std::byte> frame) {
        return decode_consent_message(frame);
    };
    PairingBinding binding{};
    for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(i);
    const auto comparison = format_pairing_comparison(binding);
    // 16 groups of 2 binding bytes, 4 lower-case hex digits each, single
    // spaces: all 256 bits, exactly as the controller pairing window shows them.
    RWN_CHECK(comparison ==
              "0001 0203 0405 0607 0809 0a0b 0c0d 0e0f 1011 1213 1415 1617 1819 1a1b 1c1d 1e1f");
    RWN_CHECK(comparison.size() == 79U && comparison.size() == pairing_comparison_text_bytes);
    RWN_CHECK(valid_pairing_comparison(comparison));
    PairingBinding high{};
    high.fill(0xab);
    high[31] = 0xff;
    RWN_CHECK(format_pairing_comparison(high) ==
              "abab abab abab abab abab abab abab abab abab abab abab abab abab abab abab abff");
    for (const std::string_view bad : {
             std::string_view{},
             std::string_view{"0001 0203 0405 0607 0809 0A0B 0c0d 0e0f 1011 1213 1415 1617 1819 1a1b 1c1d 1e1f"},
             std::string_view{"0001-0203 0405 0607 0809 0a0b 0c0d 0e0f 1011 1213 1415 1617 1819 1a1b 1c1d 1e1f"},
             std::string_view{"000 10203 0405 0607 0809 0a0b 0c0d 0e0f 1011 1213 1415 1617 1819 1a1b 1c1d 1e1f"},
             std::string_view{"0001 0203 0405 0607 0809 0a0b 0c0d 0e0f 1011 1213 1415 1617 1819 1a1b 1c1d 1e1"},
             std::string_view{"0001 0203 0405 0607 0809 0a0b 0c0d 0e0f 1011 1213 1415 1617 1819 1a1b 1c1d 1e1f "},
             std::string_view{"00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f"},
             std::string_view{"00010203 04050607 08090A0B 0C0D0E0F 10111213 14151617 18191A1B 1C1D1E1F"},
             std::string_view{"0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000"}})
        RWN_CHECK(!valid_pairing_comparison(bad));

    // Round trips of every message, including the longest valid name.
    const ConsentRequest control{.id = 7, .device_name = "Office \xE7\xAD\x86\xE9\x9B\xBB",
                                 .wants_input = true, .pairing = false, .comparison = {}};
    const ConsentRequest pairing{.id = 0xfedcba9876543210ULL, .device_name = std::string(64, 'n'),
                                 .wants_input = false, .pairing = true, .comparison = comparison};
    for (const auto& request : {control, pairing}) {
        const auto frame = encode_consent_message(request);
        RWN_CHECK(frame.size() <= maximum_consent_frame_bytes);
        RWN_CHECK(decode_consent_request(frame) == request);
        RWN_CHECK(std::get<ConsentRequest>(decode_consent_message(frame)) == request);
    }
    for (const ConsentReply reply : {ConsentReply{.id = 7, .accept = true, .always_accept = true},
                                     ConsentReply{.id = 7, .accept = true, .always_accept = false},
                                     ConsentReply{.id = 9, .accept = false, .always_accept = false},
                                     ConsentReply{.id = 0, .accept = false, .always_accept = false}}) {
        const auto frame = encode_consent_message(reply);
        RWN_CHECK(decode_consent_reply(frame) == reply);
        RWN_CHECK(std::get<ConsentReply>(decode_consent_message(frame)) == reply);
    }
    for (const auto& notice : {SessionNotice{.device_name = "Laptop", .started = true},
                               SessionNotice{.device_name = "Laptop", .started = false}}) {
        const auto frame = encode_consent_message(notice);
        RWN_CHECK(decode_session_notice(frame) == notice);
        RWN_CHECK(std::get<SessionNotice>(decode_consent_message(frame)) == notice);
    }

    // Exact layout: LPC1 | u8 kind | u16 big-endian payload length | payload.
    const auto reply_frame = encode_consent_message(ConsentReply{.id = 0x0102, .accept = true});
    RWN_CHECK(reply_frame == consent_frame(2, {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
                                               std::byte{0}, std::byte{0}, std::byte{1}, std::byte{2},
                                               std::byte{1}},
                                           9));
    const auto notice_frame = encode_consent_message(SessionNotice{.device_name = "A", .started = true});
    RWN_CHECK(notice_frame == consent_frame(3, {std::byte{1}, std::byte{1}, std::byte{'A'}}, 3));

    // A 65-byte name, a bidi override and a control character are refused
    // when encoding and when decoding.
    for (const std::string& bad_name : {std::string(65, 'n'), std::string("rlo\xE2\x80\xAE"),
                                        std::string("a\nb"), std::string{}}) {
        rwn::test::require_throws<std::invalid_argument>(
            [&] {
                static_cast<void>(encode_consent_message(
                    ConsentRequest{.id = 1, .device_name = bad_name, .wants_input = true, .comparison = {}}));
            },
            "request with a bad device name");
        rwn::test::require_throws<std::invalid_argument>(
            [&] {
                static_cast<void>(encode_consent_message(
                    SessionNotice{.device_name = bad_name, .started = true}));
            },
            "notice with a bad device name");
        auto payload = std::vector<std::byte>{std::byte{1}, static_cast<std::byte>(bad_name.size())};
        const auto name = consent_bytes(bad_name);
        payload.insert(payload.end(), name.begin(), name.end());
        RWN_CHECK(consent_decode_rejects(consent_frame(3, payload, payload.size()), decode_any));
    }

    // Field rules: request id 0 is reserved for the disconnect reply, a
    // comparison is present exactly when pairing, always_accept implies
    // accept, and id 0 replies can only refuse.
    for (const auto& bad : {ConsentRequest{.id = 0, .device_name = "A", .comparison = {}},
                            ConsentRequest{.id = 1, .device_name = "A", .comparison = comparison},
                            ConsentRequest{.id = 1, .device_name = "A", .pairing = true, .comparison = {}},
                            ConsentRequest{.id = 1, .device_name = "A", .pairing = true,
                                           .comparison = comparison.substr(1)}})
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(encode_consent_message(bad)); }, "invalid consent request");
    for (const auto& bad : {ConsentReply{.id = 1, .accept = false, .always_accept = true},
                            ConsentReply{.id = 0, .accept = true, .always_accept = false}})
        rwn::test::require_throws<std::invalid_argument>(
            [&] { static_cast<void>(encode_consent_message(bad)); }, "invalid consent reply");

    // Every truncation of a valid frame is refused, as is trailing data.
    for (const auto& valid : {encode_consent_message(pairing), reply_frame, notice_frame}) {
        for (std::size_t size = 0; size < valid.size(); ++size) {
            const std::vector<std::byte> truncated(valid.begin(),
                                                   valid.begin() + static_cast<std::ptrdiff_t>(size));
            RWN_CHECK(consent_decode_rejects(truncated, decode_any));
        }
        auto longer = valid;
        longer.push_back(std::byte{0});
        RWN_CHECK(consent_decode_rejects(longer, decode_any));
    }
    // Length fields that disagree with the frame: too large (claims bytes
    // that are not there), too small (trailing bytes) and the u16 maximum.
    const std::vector<std::byte> reply_payload(reply_frame.begin() + 7, reply_frame.end());
    for (const std::size_t length : {std::size_t{0}, std::size_t{8}, std::size_t{10},
                                     std::size_t{505}, std::size_t{0xffff}})
        RWN_CHECK(consent_decode_rejects(consent_frame(2, reply_payload, length), decode_any));
    // The payload length field is consistent, but the frame is over 512 bytes.
    const std::vector<std::byte> oversized_payload(maximum_consent_frame_bytes - 7 + 1, std::byte{0});
    const auto oversized = consent_frame(2, oversized_payload, oversized_payload.size());
    RWN_CHECK(oversized.size() == maximum_consent_frame_bytes + 1U);
    RWN_CHECK(consent_decode_rejects(oversized, decode_any));
    // A frame of exactly 512 bytes passes the size cap and still fails on
    // its payload, which proves the cap is "more than 512".
    const std::vector<std::byte> full_payload(maximum_consent_frame_bytes - 7, std::byte{0});
    RWN_CHECK(consent_decode_rejects(consent_frame(2, full_payload, full_payload.size()), decode_any));

    // Unknown kinds, a wrong magic, and a kind that disagrees with the decoder.
    for (const unsigned kind : {0U, 4U, 0x7fU, 0xffU})
        RWN_CHECK(consent_decode_rejects(
            consent_frame(static_cast<std::uint8_t>(kind), reply_payload, reply_payload.size()),
            decode_any));
    auto wrong_magic = reply_frame;
    wrong_magic[3] = std::byte{'2'};
    RWN_CHECK(consent_decode_rejects(wrong_magic, decode_any));
    RWN_CHECK(consent_decode_rejects(reply_frame, [](const std::span<const std::byte> frame) {
        return decode_consent_request(frame);
    }));
    RWN_CHECK(consent_decode_rejects(notice_frame, [](const std::span<const std::byte> frame) {
        return decode_consent_reply(frame);
    }));

    // Flags: only the defined bits, so a bool cannot be smuggled as 2..255.
    auto reply_flags = reply_frame;
    reply_flags.back() = std::byte{0x04};
    RWN_CHECK(consent_decode_rejects(reply_flags, decode_any));
    auto notice_flags = notice_frame;
    notice_flags[7] = std::byte{0x02};
    RWN_CHECK(consent_decode_rejects(notice_flags, decode_any));
    // An id 0 request and an always-accept-without-accept reply on the wire.
    auto zero_request = encode_consent_message(control);
    for (std::size_t i = 7; i < 15; ++i) zero_request[i] = std::byte{0};
    RWN_CHECK(consent_decode_rejects(zero_request, decode_any));
    auto always_only = reply_frame;
    always_only.back() = std::byte{0x02};
    RWN_CHECK(consent_decode_rejects(always_only, decode_any));
    // A comparison on a non-pairing request, and a corrupt one on a pairing
    // request, are refused on the wire too.
    auto pairing_frame = encode_consent_message(pairing);
    pairing_frame[pairing_frame.size() - 1] = std::byte{'g'};
    RWN_CHECK(consent_decode_rejects(pairing_frame, decode_any));
    auto unpaired = encode_consent_message(pairing);
    unpaired[15] = std::byte{0x00};  // clear the pairing flag, keep the comparison
    RWN_CHECK(consent_decode_rejects(unpaired, decode_any));
}

#if defined(RWN_TEST_WINDOWS_PLATFORM)
[[nodiscard]] std::array<std::byte, 4> ipv4(const unsigned a, const unsigned b,
                                             const unsigned c, const unsigned d) {
    return {static_cast<std::byte>(a), static_cast<std::byte>(b),
            static_cast<std::byte>(c), static_cast<std::byte>(d)};
}

// Review: with the firewall open on every profile, a silent peer must not
// stall the host's public listeners (45444 request head, 45443 selector).
// AcceptGate admits at most 8 such connections at once (by default), 4 of
// them from one source, and 10 per 10 s from one source. When it is full, a
// newcomer evicts the oldest connection still in it (its owner then closes
// it), so a few sources holding silent connections cannot refuse everyone.
void accept_gate_caps_in_flight_and_rate_limits_sources() {
    using rwn::core::AcceptGate;
    const auto at = AcceptGate::Clock::time_point{} + std::chrono::hours{1};
    AcceptGate gate;
    RWN_CHECK(gate.limits().in_flight == 8 && gate.limits().per_source_in_flight == 4 &&
              gate.limits().per_source == 10 && gate.limits().window == std::chrono::seconds{10});
    // Two sources fill the gate with silent peers; a fifth from one of them
    // is refused (its own share is full).
    std::vector<AcceptGate::Ticket> held;
    for (int i = 0; i < 8; ++i) {
        auto ticket = gate.admit(ipv4(203, 0, 113, i < 4 ? 9 : 10), at + std::chrono::milliseconds{i});
        RWN_CHECK(ticket.has_value());
        if (ticket) held.push_back(std::move(*ticket));
    }
    RWN_CHECK(gate.in_flight() == 8);
    RWN_CHECK(!gate.admit(ipv4(203, 0, 113, 9), at + std::chrono::seconds{1}));
    RWN_CHECK(std::ranges::none_of(held, [](const AcceptGate::Ticket& ticket) { return ticket.evicted(); }));
    // A legitimate newcomer gets in: the oldest silent peer is evicted.
    {
        auto newcomer = gate.admit(ipv4(192, 168, 0, 15), at + std::chrono::seconds{1});
        RWN_CHECK(newcomer.has_value());
        RWN_CHECK(held.size() == 8 && held[0].evicted() && !held[1].evicted());
        RWN_CHECK(gate.in_flight() == 8);
        // Releasing an evicted ticket changes nothing more.
        held.erase(held.begin());
        RWN_CHECK(gate.in_flight() == 8);
        // The evicted source has room again for one.
        auto again = gate.admit(ipv4(203, 0, 113, 9), at + std::chrono::seconds{2});
        RWN_CHECK(again.has_value() && held[0].evicted());
    }
    // The newcomer and `again` are gone: two free slots.
    RWN_CHECK(gate.in_flight() == 6);
    held.clear();
    RWN_CHECK(gate.in_flight() == 0);

    // A flood from one source: 10 per 10 s get in (each finishing at once),
    // the rest are dropped until the window moves on; others are unaffected.
    AcceptGate flood;
    unsigned admitted = 0;
    for (int i = 0; i < 50; ++i)
        if (flood.admit(ipv4(26, 1, 2, 3), at + std::chrono::milliseconds{i * 10})) ++admitted;
    RWN_CHECK(admitted == 10);
    RWN_CHECK(flood.admit(ipv4(26, 1, 2, 4), at + std::chrono::seconds{1}).has_value());
    RWN_CHECK(!flood.admit(ipv4(26, 1, 2, 3), at + std::chrono::seconds{9}));
    RWN_CHECK(flood.admit(ipv4(26, 1, 2, 3), at + std::chrono::seconds{11}).has_value());
    // A flooding source cannot evict others beyond its own share: with the
    // gate full of other sources' peers, it holds at most 4 and then waits.
    AcceptGate shared;
    std::vector<AcceptGate::Ticket> others;
    for (unsigned char host = 1; host <= 8; ++host)
        if (auto ticket = shared.admit(ipv4(10, 0, 0, host), at)) others.push_back(std::move(*ticket));
    std::vector<AcceptGate::Ticket> flooder;
    for (int i = 0; i < 10; ++i)
        if (auto ticket = shared.admit(ipv4(26, 9, 9, 9), at + std::chrono::milliseconds{i}))
            flooder.push_back(std::move(*ticket));
    RWN_CHECK(flooder.size() == 4);
    RWN_CHECK(std::ranges::count_if(others, [](const AcceptGate::Ticket& ticket) { return ticket.evicted(); }) == 4);
    // The reachability probe (one connect per 15 s) is never throttled.
    AcceptGate probe;
    for (int i = 0; i < 40; ++i)
        RWN_CHECK(probe.admit(ipv4(26, 1, 2, 5), at + std::chrono::seconds{15 * i}).has_value());
    // The idle-source table stays bounded across many sources.
    AcceptGate many;
    for (unsigned i = 0; i < 5000; ++i)
        RWN_CHECK(many.admit(ipv4(10, static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i), 1),
                             at + std::chrono::seconds{20} * i / 100)
                      .has_value());
    RWN_CHECK(many.tracked_sources() < 1024);
    // A ticket may outlive its gate.
    std::optional<AcceptGate::Ticket> orphan;
    {
        AcceptGate shortlived;
        orphan = shortlived.admit(ipv4(10, 0, 0, 1), at);
        RWN_CHECK(orphan.has_value());
    }
    orphan.reset();
    // Custom limits (the desktop port's: 32 in flight, three channels per session).
    AcceptGate desktop({.in_flight = 32, .per_source_in_flight = 4, .per_source = 30, .window = std::chrono::seconds{10}});
    unsigned desktop_admitted = 0;
    for (int i = 0; i < 40; ++i)
        if (desktop.admit(ipv4(26, 1, 2, 6), at)) ++desktop_admitted;
    RWN_CHECK(desktop_admitted == 30);
}

// Review: the Mac host binds only what its service profile accepts
// (product_configuration.hpp: 10/8, 172.16/12, 192.168/16, 127/8). Its
// pairing UI uses parse_mac_host_ipv4, so the Mac never commits a pairing
// to an address its profile then refuses. Windows stays any unicast.
void mac_host_ipv4_is_the_mac_profile_range() {
    using rwn::core::enrollment::is_mac_host_ipv4;
    namespace tcp = rwn::platform::enrollment;
    for (const auto& address : {ipv4(10, 0, 0, 1), ipv4(10, 255, 255, 254), ipv4(172, 16, 0, 1),
                                ipv4(172, 31, 255, 254), ipv4(192, 168, 0, 15), ipv4(127, 0, 0, 1)})
        RWN_CHECK(is_mac_host_ipv4(address));
    for (const auto& address : {ipv4(26, 12, 34, 56), ipv4(25, 1, 2, 3), ipv4(100, 96, 8, 10),
                                ipv4(172, 15, 0, 1), ipv4(172, 32, 0, 1), ipv4(192, 169, 0, 1),
                                ipv4(169, 254, 9, 9), ipv4(8, 8, 8, 8), ipv4(0, 0, 0, 0),
                                ipv4(224, 0, 0, 251), ipv4(255, 255, 255, 255)})
        RWN_CHECK(!is_mac_host_ipv4(address));
    RWN_CHECK(tcp::parse_mac_host_ipv4("192.168.0.15") == ipv4(192, 168, 0, 15));
    for (const auto* text : {"26.12.34.56", "100.96.8.10", "8.8.8.8", "192.168.00.1", "10.1.1", ""}) {
        bool threw = false;
        try {
            (void)tcp::parse_mac_host_ipv4(text);
        } catch (const std::exception&) {
            threw = true;
        }
        RWN_CHECK(threw);
    }
}

// Two-PC test, bug 3: any typed IPv4 must work (Radmin VPN 26.x, Hamachi
// 25.x, ZeroTier, a public address). Every layer shares one predicate:
// any unicast IPv4 and loopback; never 0.0.0.0/8, 224.0.0.0/4 or 240.0.0.0/4.
void admissible_source_accepts_any_unicast_ipv4() {
    using rwn::platform::enrollment::admissible_source_ipv4;
    using rwn::core::enrollment::is_enrollment_ipv4;
    for (const auto& address : {
             ipv4(10, 1, 2, 3), ipv4(172, 31, 0, 1), ipv4(192, 168, 0, 15),
             ipv4(169, 254, 9, 9), ipv4(100, 96, 8, 10), ipv4(127, 0, 0, 1),
             // VPN and public ranges.
             ipv4(26, 12, 34, 56), ipv4(25, 1, 2, 3), ipv4(8, 8, 8, 8), ipv4(172, 32, 0, 1),
             ipv4(100, 128, 0, 1), ipv4(198, 18, 0, 1),
             // The edges of what is refused.
             ipv4(1, 0, 0, 0), ipv4(127, 255, 255, 255), ipv4(223, 255, 255, 255)}) {
        RWN_CHECK(admissible_source_ipv4(address));
        RWN_CHECK(is_enrollment_ipv4(address));
    }
    for (const auto& address : {
             ipv4(0, 0, 0, 0), ipv4(0, 1, 2, 3), ipv4(0, 255, 255, 255),
             ipv4(224, 0, 0, 0), ipv4(224, 0, 0, 251), ipv4(239, 255, 255, 255),
             ipv4(240, 0, 0, 0), ipv4(250, 1, 2, 3), ipv4(255, 255, 255, 255)}) {
        RWN_CHECK(!admissible_source_ipv4(address));
        RWN_CHECK(!is_enrollment_ipv4(address));
    }
    // The strict parser of every route takes the same addresses.
    namespace tcp = rwn::platform::enrollment;
    RWN_CHECK(tcp::parse_route_ipv4("26.12.34.56") == ipv4(26, 12, 34, 56));
    RWN_CHECK(tcp::parse_route_ipv4("25.1.2.3") == ipv4(25, 1, 2, 3));
    RWN_CHECK(tcp::parse_route_ipv4("8.8.8.8") == ipv4(8, 8, 8, 8));
    RWN_CHECK(tcp::parse_route_ipv4("169.254.1.2") == ipv4(169, 254, 1, 2));
    RWN_CHECK(tcp::parse_route_ipv4("223.255.255.255") == ipv4(223, 255, 255, 255));
    for (const auto* bad : {"0.1.2.3", "224.0.0.1", "255.255.255.255", "240.0.0.1", "8.8.8", "08.8.8.8"}) {
        bool refused = false;
        try {
            static_cast<void>(tcp::parse_route_ipv4(bad));
        } catch (const std::exception&) {
            refused = true;
        }
        RWN_CHECK(refused);
    }
}

// ---- Task 10: the controller's paired hosts and discovery ----

constexpr std::string_view paired_host_id = "0123456789abcdef01234567";
constexpr std::string_view paired_host_device = "00112233445566778899aabbccddeeff";

[[nodiscard]] rwn::viewer::PairedHost paired_host(std::vector<std::string> addresses,
                                                  std::string device_id = std::string(paired_host_device),
                                                  std::string id = std::string(paired_host_id)) {
    rwn::viewer::PairedHost host;
    host.pairing_id = std::move(id);
    host.name = "Office-PC";
    host.host_device_id = std::move(device_id);
    host.label_ipv4 = "192.168.0.15";
    host.addresses = std::move(addresses);
    host.paired_at = std::chrono::sys_seconds{std::chrono::seconds{1766140800}};
    return host;
}

[[nodiscard]] rwn::viewer::DiscoveredHost discovered(const std::string_view device_id,
                                                     const std::array<std::byte, 4> address) {
    return {.instance = "Office-PC", .device_id = std::string(device_id), .ipv4 = address, .port = 45443};
}

void host_directory_orders_candidates_discovered_then_lan_then_tailscale() {
    rwn::viewer::HostDirectory directory;
    directory.add(paired_host({"100.96.8.10", "192.168.0.15"}));
    const std::string id(paired_host_id);
    // Discovered for the matching device id first, then the stored LAN
    // address, then Tailscale.
    RWN_CHECK((directory.candidates(id, {discovered(paired_host_device, ipv4(192, 168, 0, 20))}) ==
               std::vector<std::string>{"192.168.0.20", "192.168.0.15", "100.96.8.10"}));
    // Without discovery: stored LAN before Tailscale, each most recent first.
    RWN_CHECK((directory.candidates(id, {}) == std::vector<std::string>{"192.168.0.15", "100.96.8.10"}));
    // Another device id, and an address that is not admissible, are ignored
    // (R10.2); a discovered address already stored is tried once.
    RWN_CHECK((directory.candidates(id, {discovered("ffeeddccbbaa99887766554433221100", ipv4(192, 168, 0, 99)),
                                         discovered(paired_host_device, ipv4(224, 0, 0, 251)),
                                         discovered(paired_host_device, ipv4(100, 96, 8, 10))}) ==
               std::vector<std::string>{"100.96.8.10", "192.168.0.15"}));
    // A host whose device id is unknown matches discovery by stored address.
    rwn::viewer::HostDirectory unknown;
    unknown.add(paired_host({"192.168.0.15", "192.168.0.16"}, ""));
    RWN_CHECK((unknown.candidates(id, {discovered(paired_host_device, ipv4(192, 168, 0, 16)),
                                       discovered(paired_host_device, ipv4(192, 168, 0, 30))}) ==
               std::vector<std::string>{"192.168.0.16", "192.168.0.15"}));
    // Discovery never changes the record (R10.1).
    RWN_CHECK(*directory.find(id) == paired_host({"100.96.8.10", "192.168.0.15"}));
    bool unknown_rejected = false;
    try {
        static_cast<void>(directory.candidates("ffffffffffffffffffffffff", {}));
    } catch (const std::invalid_argument&) {
        unknown_rejected = true;
    }
    RWN_CHECK(unknown_rejected);
}

void host_directory_caps_addresses_at_8_most_recent_first() {
    rwn::viewer::HostDirectory directory;
    directory.add(paired_host({"192.168.0.15"}));
    const std::string id(paired_host_id);
    for (unsigned last = 1; last <= 10; ++last) directory.record_success(id, "10.0.0." + std::to_string(last));
    const std::vector<std::string> expected{"10.0.0.10", "10.0.0.9", "10.0.0.8", "10.0.0.7",
                                            "10.0.0.6",  "10.0.0.5", "10.0.0.4", "10.0.0.3"};
    RWN_CHECK(directory.find(id)->addresses == expected);
    // A repeated address moves to the front instead of being kept twice.
    directory.record_success(id, "10.0.0.5");
    RWN_CHECK((directory.find(id)->addresses ==
               std::vector<std::string>{"10.0.0.5", "10.0.0.10", "10.0.0.9", "10.0.0.8", "10.0.0.7", "10.0.0.6",
                                        "10.0.0.4", "10.0.0.3"}));
    // Only the address list changes.
    auto unchanged = paired_host(directory.find(id)->addresses);
    RWN_CHECK(*directory.find(id) == unchanged);
    // At most 8 candidates, however much discovery reports: here the 8
    // stored routes (fix r1 I1).
    std::vector<rwn::viewer::DiscoveredHost> many;
    for (unsigned last = 1; last <= 20; ++last)
        many.push_back(discovered(paired_host_device, ipv4(192, 168, 1, last)));
    RWN_CHECK(directory.candidates(id, many) == directory.find(id)->addresses);
    for (const auto* bad : {"0.0.0.0", "224.0.0.1", "255.255.255.255", "192.168.01.1", "localhost", "",
                            "192.168.0.256", " 10.0.0.1"}) {
        bool rejected = false;
        try {
            directory.record_success(id, bad);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        RWN_CHECK(rejected);
    }
    bool too_many = false;
    try {
        rwn::viewer::HostDirectory nine;
        nine.add(paired_host({"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7",
                              "10.0.0.8", "10.0.0.9"}));
    } catch (const std::invalid_argument&) {
        too_many = true;
    }
    RWN_CHECK(too_many);
}

[[nodiscard]] bool hosts_load_rejects(const std::filesystem::path& path) {
    try {
        static_cast<void>(rwn::viewer::HostDirectory::load(path));
    } catch (const std::runtime_error&) {
        return true;
    }
    return false;
}

[[nodiscard]] std::string hosts_document(const std::string_view hosts, const std::string_view extra = {}) {
    return std::string(R"({"version":1,"legacy_imported":true)") + std::string(extra) + R"(,"hosts":[)" +
           std::string(hosts) + "]}";
}

[[nodiscard]] std::string host_json(const std::string_view addresses = R"(["192.168.0.15"])",
                                    const std::string_view extra = {}) {
    return std::string(R"({"pairing_id":")") + std::string(paired_host_id) +
           R"(","name":"Office-PC","host_device_id":"","label_ipv4":"192.168.0.15","addresses":)" +
           std::string(addresses) + R"(,"paired_at":1766140800,"selector":true)" + std::string(extra) + "}";
}

// R10.4: the reader and writer of trusted-devices.json.
void host_directory_file_is_strict_and_round_trips() {
    const TrustRegistryDirectory directory("hosts-json");
    const auto path = directory.root() / "hosts.json";
    RWN_CHECK(rwn::viewer::HostDirectory::load(path).hosts().empty());
    RWN_CHECK(!rwn::viewer::HostDirectory::load(path).legacy_imported());
    rwn::viewer::HostDirectory hosts;
    hosts.add(paired_host({"100.96.8.10", "192.168.0.15"}));
    auto legacy = paired_host({"10.0.0.2"}, "", "abcdefabcdefabcdefabcdef");
    legacy.name = "Desk \"2\" \xe2\x9c\x93";
    legacy.selector = false;
    hosts.add(legacy);
    hosts.set_legacy_imported();
    hosts.set_legacy_pending(legacy.pairing_id);
    hosts.save(path);
    const auto loaded = rwn::viewer::HostDirectory::load(path);
    RWN_CHECK(loaded.hosts() == hosts.hosts());
    RWN_CHECK(loaded.legacy_imported() && loaded.legacy_pending() == legacy.pairing_id);
    RWN_CHECK(directory.entry_count() == 1);  // no temporary file left behind
    // Truncation anywhere leaves a file that does not load.
    const auto saved = read_trust_file(path);
    for (std::size_t size = 0; size < saved.size(); ++size) {
        write_trust_file(path, saved.substr(0, size));
        RWN_CHECK(hosts_load_rejects(path));
    }
    write_trust_file(path, hosts_document(host_json()));
    RWN_CHECK(rwn::viewer::HostDirectory::load(path).hosts().size() == 1);
    for (const auto& bad : {
             hosts_document(host_json()) + "x",                                     // trailing data
             hosts_document(host_json(R"(["192.168.0.15"])", R"(,"name":"x")")),   // duplicate key
             hosts_document(host_json(R"(["192.168.0.15"])", R"(,"pin":"x")")),    // unknown key
             hosts_document(host_json(R"(["224.0.0.1"])")),                        // not admissible
             hosts_document(host_json(R"(["192.168.0.15","192.168.0.15"])")),      // duplicate address
             hosts_document(host_json(R"(["10.0.0.1","10.0.0.2","10.0.0.3","10.0.0.4","10.0.0.5",)"
                                      R"("10.0.0.6","10.0.0.7","10.0.0.8","10.0.0.9"])")),  // > 8
             hosts_document(host_json(R"([])")),                                   // no address
             hosts_document(host_json() + "," + host_json()),                      // duplicate id
             hosts_document(host_json(), R"(,"legacy_pending":"ffffffffffffffffffffffff")"),  // unknown
             hosts_document(host_json(), std::string(R"(,"legacy_pending":")") + std::string(paired_host_id) +
                                             "\""),  // a selector host
             std::string(R"({"version":2,"legacy_imported":true,"hosts":[]})"),
             std::string(R"({"version":1,"legacy_imported":1,"hosts":[]})"),
             std::string("{\"version\":1,\"legacy_imported\":true,\"hosts\":[") +
                 "{\"pairing_id\":\"" + std::string(paired_host_id) + "\",\"name\":\"\xff\"}]}",  // bad UTF-8
         }) {
        write_trust_file(path, bad);
        RWN_CHECK(hosts_load_rejects(path));
    }
    write_trust_file(path, std::string(rwn::viewer::maximum_hosts_file_bytes + 1U, ' '));
    RWN_CHECK(hosts_load_rejects(path));
    std::filesystem::remove(path);
    std::filesystem::create_directory(path);
    RWN_CHECK(hosts_load_rejects(path));  // not a regular file
}

// Fix r1 I1: forged DNS-SD answers carrying the host's (public) device id
// can add at most one route; every stored route keeps its slot.
void host_directory_forged_discovery_keeps_every_stored_route() {
    const std::string id(paired_host_id);
    std::vector<rwn::viewer::DiscoveredHost> forged;
    for (unsigned last = 1; last <= 20; ++last)
        forged.push_back(discovered(paired_host_device, ipv4(192, 168, 1, last)));
    rwn::viewer::HostDirectory some;
    some.add(paired_host({"100.96.8.10", "192.168.0.15", "10.0.0.7"}));
    RWN_CHECK((some.candidates(id, forged) ==
               std::vector<std::string>{"192.168.1.1", "192.168.0.15", "10.0.0.7", "100.96.8.10"}));
    // A full record: all 8 stored routes, the new discovered one left out.
    const std::vector<std::string> eight{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4",
                                         "10.0.0.5", "10.0.0.6", "10.0.0.7", "100.96.8.10"};
    rwn::viewer::HostDirectory full;
    full.add(paired_host(eight));
    RWN_CHECK(full.candidates(id, forged) == eight);
    // A discovered address already stored still goes first.
    forged.insert(forged.begin(), discovered(paired_host_device, ipv4(10, 0, 0, 5)));
    RWN_CHECK((full.candidates(id, forged) ==
               std::vector<std::string>{"10.0.0.5", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.6",
                                        "10.0.0.7", "100.96.8.10"}));
}

// Fix r1 M1, two-PC test bug 3: a route is an address the status and
// desktop connects accept (parse_route_ipv4): any unicast IPv4, VPN ranges
// included (Radmin VPN 26.x, Hamachi 25.x), and loopback; never 0.x,
// multicast or 240.x and above (with the broadcast address).
void host_directory_routes_are_any_unicast_ipv4() {
    for (const auto* route : {"10.0.0.1", "172.16.0.1", "192.168.0.15", "100.96.8.10", "127.0.0.1", "26.12.34.56",
                              "25.1.2.3", "8.8.8.8", "169.254.1.2"})
        RWN_CHECK(rwn::viewer::valid_route_ipv4(route));
    for (const auto* refused : {"0.0.0.0", "0.1.2.3", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255"})
        RWN_CHECK(!rwn::viewer::valid_route_ipv4(refused));
    const std::string id(paired_host_id);
    rwn::viewer::HostDirectory directory;
    directory.add(paired_host({"192.168.0.15"}));
    RWN_CHECK((directory.candidates(id, {discovered(paired_host_device, ipv4(224, 0, 0, 251)),
                                         discovered(paired_host_device, ipv4(26, 12, 34, 56))}) ==
               std::vector<std::string>{"26.12.34.56", "192.168.0.15"}));
    directory.record_success(id, "26.12.34.56");
    RWN_CHECK((directory.find(id)->addresses == std::vector<std::string>{"26.12.34.56", "192.168.0.15"}));
    bool rejected = false;
    try {
        directory.record_success(id, "224.0.0.1");
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    RWN_CHECK(rejected);
    const TrustRegistryDirectory files("hosts-any-unicast");
    const auto path = files.root() / "hosts.json";
    write_trust_file(path, hosts_document(host_json(R"(["26.12.34.56","8.8.8.8"])")));
    RWN_CHECK(!hosts_load_rejects(path));
    write_trust_file(path, hosts_document(host_json(R"(["255.255.255.255"])")));
    RWN_CHECK(hosts_load_rejects(path));
}

// ---- Plan 2 Task 3: the connect tab's model (devices, nearby, add by address) ----

[[nodiscard]] rwn::viewer::DiscoveredHost seen(const std::string_view instance, const std::string_view device_id,
                                               const std::array<std::byte, 4> address) {
    return {.instance = std::string(instance), .device_id = std::string(device_id), .ipv4 = address, .port = 45443};
}

void merge_device_lists_deduplicates_by_device_id() {
    using rwn::app::DeviceEntry;
    constexpr std::string_view other_device = "ffeeddccbbaa99887766554433221100";
    constexpr std::string_view third_device = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";
    // Paired at 192.168.0.15; discovery sees the same device id at another
    // address (and twice), under another name, next to a new device.
    const std::vector<rwn::viewer::PairedHost> paired{paired_host({"192.168.0.15"})};
    const std::vector<rwn::viewer::DiscoveredHost> found{
        seen("Renamed-PC", paired_host_device, ipv4(192, 168, 0, 40)),
        seen("Zeta", other_device, ipv4(10, 0, 0, 9)),
        seen("Renamed-PC", paired_host_device, ipv4(100, 96, 8, 10)),
        seen("Zeta", other_device, ipv4(10, 0, 0, 10)),
        seen("Alpha", third_device, ipv4(192, 168, 0, 77)),
    };
    const auto merged = rwn::app::merge_device_lists(paired, false, found);
    RWN_CHECK(merged.size() == 3);
    if (merged.size() != 3) return;
    // Once, under My devices, online, with its paired name and the discovered address.
    RWN_CHECK((merged[0] == DeviceEntry{DeviceEntry::Kind::windows, std::string(paired_host_id), L"Office-PC", true,
                                        true, std::string("192.168.0.40"),
                                        std::string(paired_host_device)}));
    RWN_CHECK(std::ranges::count_if(merged, [](const DeviceEntry& entry) {
                  return entry.key == paired_host_device || entry.name == L"Renamed-PC";
              }) == 0);
    // Nearby devices: one entry per device id, sorted by name, never paired.
    RWN_CHECK((merged[1] == DeviceEntry{DeviceEntry::Kind::windows, std::string(third_device), L"Alpha", false, true,
                                        std::string("192.168.0.77"), std::string(third_device)}));
    RWN_CHECK((merged[2] == DeviceEntry{DeviceEntry::Kind::windows, std::string(other_device), L"Zeta", false, true,
                                        std::string("10.0.0.9"), std::string(other_device)}));
    // Not seen: offline at its most recent stored address.
    const auto offline = rwn::app::merge_device_lists(paired, false, {seen("Zeta", other_device, ipv4(10, 0, 0, 9))});
    RWN_CHECK(offline.size() == 2 && offline[0].paired && !offline[0].online &&
              offline[0].address == std::optional<std::string>("192.168.0.15") && !offline[1].paired);
    // A record without a device id matches by a stored address.
    const std::vector<rwn::viewer::PairedHost> unknown{paired_host({"192.168.0.15", "192.168.0.16"}, "")};
    const auto by_address =
        rwn::app::merge_device_lists(unknown, false, {seen("Office-PC", other_device, ipv4(192, 168, 0, 16)),
                                                      seen("Office-PC", other_device, ipv4(10, 0, 0, 3))});
    RWN_CHECK(by_address.size() == 1 && by_address[0].paired && by_address[0].online &&
              by_address[0].address == std::optional<std::string>("192.168.0.16"));
    // Follow-up (re-pair): each entry carries the device id it is known by;
    // a record whose id is unknown carries none (an address match adds none).
    RWN_CHECK(by_address.size() == 1 && by_address[0].device_id.empty());
    // Discovery never changes what the record says (R10.1, G4).
    RWN_CHECK(paired.front() == paired_host({"192.168.0.15"}));
}

void merge_device_lists_includes_mac_when_profile_present() {
    using rwn::app::DeviceEntry;
    const std::vector<rwn::viewer::PairedHost> paired{paired_host({"192.168.0.15"})};
    const auto with_mac = rwn::app::merge_device_lists(paired, true, {});
    RWN_CHECK(with_mac.size() == 2);
    if (with_mac.size() != 2) return;
    RWN_CHECK(with_mac[0].kind == DeviceEntry::Kind::windows && with_mac[0].paired);
    RWN_CHECK((with_mac[1] == DeviceEntry{DeviceEntry::Kind::mac, std::string(rwn::app::mac_device_key), L"", true,
                                          false, std::nullopt}));
    RWN_CHECK(rwn::app::merge_device_lists({}, false, {}).empty());
    const auto only_mac = rwn::app::merge_device_lists({}, true, {});
    RWN_CHECK(only_mac.size() == 1 && only_mac[0].kind == DeviceEntry::Kind::mac);
}


// ---- Two-PC test, bug 1: a paired host reachable only over Tailscale ----
// mDNS never crosses Tailscale, so a paired Windows host that discovery did
// not see is online when its stored route address answers a TCP connect.

void merge_device_lists_uses_reachability_for_undiscovered_hosts() {
    constexpr std::string_view slab_id = "aaaaaaaaaaaaaaaaaaaaaaaa";
    constexpr std::string_view slab_device = "abababababababababababababababab";
    auto slab = paired_host({"100.104.76.3"}, std::string(slab_device), std::string(slab_id));
    slab.label_ipv4 = "100.104.76.3";
    const std::vector<rwn::viewer::PairedHost> paired{paired_host({"192.168.0.15"}), slab};
    // Neither discovered: both are probe targets, at their stored routes.
    RWN_CHECK((rwn::app::reachability_targets(paired, {}) ==
               std::vector<std::string>{"192.168.0.15", "100.104.76.3"}));
    // Undiscovered + reachable -> online at its stored address.
    const auto reachable = rwn::app::merge_device_lists(paired, false, {}, {"100.104.76.3"});
    RWN_CHECK(reachable.size() == 2);
    if (reachable.size() != 2) return;
    RWN_CHECK(reachable[1].key == slab_id && reachable[1].paired && reachable[1].online &&
              reachable[1].address == std::optional<std::string>("100.104.76.3"));
    // Undiscovered + unreachable -> offline.
    RWN_CHECK(reachable[0].key == paired_host_id && !reachable[0].online &&
              reachable[0].address == std::optional<std::string>("192.168.0.15"));
    RWN_CHECK(std::ranges::none_of(rwn::app::merge_device_lists(paired, false, {}, {}),
                                   [](const rwn::app::DeviceEntry& entry) { return entry.online; }));
    // Discovered -> online without a probe: never a target, online with no
    // reachability at all.
    const std::vector<rwn::viewer::DiscoveredHost> found{seen("Office-PC", paired_host_device, ipv4(192, 168, 0, 40))};
    RWN_CHECK((rwn::app::reachability_targets(paired, found) == std::vector<std::string>{"100.104.76.3"}));
    const auto discovered = rwn::app::merge_device_lists(paired, false, found, {});
    RWN_CHECK(discovered.size() == 2 && discovered[0].online &&
              discovered[0].address == std::optional<std::string>("192.168.0.40") && !discovered[1].online);
    // Reachability says nothing about a nearby (unpaired) device or the Mac,
    // and an address no record shows marks nothing online.
    const auto with_mac = rwn::app::merge_device_lists(paired, true, {}, {"10.9.9.9"});
    RWN_CHECK(with_mac.size() == 3 && std::ranges::none_of(with_mac, [](const rwn::app::DeviceEntry& entry) {
                  return entry.online;
              }));
    // A record that shares one address is probed once; a record with no
    // valid route is never probed.
    auto twin = paired_host({"192.168.0.15"}, "", "bbbbbbbbbbbbbbbbbbbbbbbb");
    auto broken = paired_host({}, "", "cccccccccccccccccccccccc");
    broken.label_ipv4 = "0.1.2.3";  // never a route
    RWN_CHECK((rwn::app::reachability_targets({paired[0], twin, broken}, {}) ==
               std::vector<std::string>{"192.168.0.15"}));
    // Review: every stored route of a record is probed (its LAN address and
    // its VPN one), not only the most recent; any answer marks it online and
    // shows the route that answered. This computer's addresses never are.
    auto roaming = paired_host({"192.168.0.15", "26.12.34.56", "192.168.0.30"}, "", "dddddddddddddddddddddddd");
    roaming.label_ipv4 = "10.0.0.7";
    const rwn::app::LocalIdentity here{.ipv4 = {"192.168.0.30"}, .device_code = {}};
    RWN_CHECK((rwn::app::reachability_targets({roaming}, {}, here) ==
               std::vector<std::string>{"192.168.0.15", "26.12.34.56", "10.0.0.7"}));
    const auto by_vpn = rwn::app::merge_device_lists({roaming}, false, {}, {"26.12.34.56"}, here);
    RWN_CHECK(by_vpn.size() == 1 && by_vpn[0].online &&
              by_vpn[0].address == std::optional<std::string>("26.12.34.56"));
    const auto by_label = rwn::app::merge_device_lists({roaming}, false, {}, {"10.0.0.7"}, here);
    RWN_CHECK(by_label.size() == 1 && by_label[0].online &&
              by_label[0].address == std::optional<std::string>("10.0.0.7"));
    const auto by_self = rwn::app::merge_device_lists({roaming}, false, {}, {"192.168.0.30"}, here);
    RWN_CHECK(by_self.size() == 1 && !by_self[0].online &&
              by_self[0].address == std::optional<std::string>("192.168.0.15"));
}

// ---- Two-PC test, bug 2: a PC listed its own host service under 附近的電腦 ----
// A discovered entry at one of this computer's interface addresses (VPN
// adapters included), on loopback, or with this computer's own host device
// id is this computer: never listed, never a target, never probed.

void merge_device_lists_excludes_this_computer() {
    using rwn::app::DeviceEntry;
    using rwn::app::LocalIdentity;
    constexpr std::string_view own_device = "7f3a91c2d4e5f60718293a4b5c6d7e8f";
    constexpr std::string_view other_device = "ffeeddccbbaa99887766554433221100";
    const LocalIdentity self{.ipv4 = {"192.168.0.30", "100.101.102.103", "26.12.34.56"},
                             .device_code = rwn::app::device_code_prefix("7F3A-91C2")};
    RWN_CHECK(self.device_code == "7f3a91c2");
    RWN_CHECK(rwn::app::device_code_prefix("").empty() && rwn::app::device_code_prefix("7F3A91C2").empty() &&
              rwn::app::device_code_prefix("7F3A-91G2").empty() && rwn::app::device_code_prefix("7F3A-91C").empty());
    const std::vector<rwn::viewer::DiscoveredHost> found{
        seen("This-PC", own_device, ipv4(192, 168, 0, 30)),             // by address and id
        seen("This-PC (VPN)", "0123456789abcdef0123456789abcdef", ipv4(100, 101, 102, 103)),  // by address
        seen("This-PC (loopback)", "1111111111111111111111111111111a", ipv4(127, 0, 0, 1)),  // loopback
        seen("This-PC (id)", own_device, ipv4(192, 168, 0, 31)),        // by id only
        seen("Other-PC", other_device, ipv4(192, 168, 0, 40)),
    };
    const auto merged = rwn::app::merge_device_lists({}, false, found, {}, self);
    RWN_CHECK(merged.size() == 1);
    if (merged.size() == 1)
        RWN_CHECK((merged[0] == DeviceEntry{DeviceEntry::Kind::windows, std::string(other_device), L"Other-PC", false,
                                            true, std::string("192.168.0.40"), std::string(other_device)}));
    // Without an identity every discovered device id is listed but loopback.
    RWN_CHECK(rwn::app::merge_device_lists({}, false, found).size() == 3);
    // A paired record that is this computer (its device id) is never offered.
    const auto own_record = paired_host({"192.168.0.30"}, std::string(own_device), "aaaaaaaaaaaaaaaaaaaaaaaa");
    const std::vector<rwn::viewer::PairedHost> paired{paired_host({"192.168.0.15"}), own_record};
    const auto mine = rwn::app::merge_device_lists(paired, false, {}, {"192.168.0.30"}, self);
    RWN_CHECK(mine.size() == 1 && mine[0].key == paired_host_id);
    RWN_CHECK((rwn::app::reachability_targets(paired, {}, self) == std::vector<std::string>{"192.168.0.15"}));
    // A record whose device id is unknown stays listed, but an address of this
    // computer (or loopback) is never probed nor shown online by discovery.
    auto unknown = paired_host({"26.12.34.56"}, "", "bbbbbbbbbbbbbbbbbbbbbbbb");
    unknown.label_ipv4 = "26.12.34.56";
    auto local = paired_host({"127.0.0.1"}, "", "cccccccccccccccccccccccc");
    local.label_ipv4 = "127.0.0.1";
    RWN_CHECK(rwn::app::reachability_targets({unknown, local}, {}, self).empty());
    const auto listed = rwn::app::merge_device_lists({unknown}, false, {seen("This-PC", own_device, ipv4(26, 12, 34, 56))},
                                                     {"26.12.34.56"}, self);
    RWN_CHECK(listed.size() == 1 && listed[0].paired && !listed[0].online);
}

// The monitor probes off the caller's thread, at most once per ~15 s per
// address, reports only addresses still wanted, and stops at once.
void reachability_monitor_rate_limits_and_stops_promptly() {
    using rwn::app::ReachabilityMonitor;
    using namespace std::chrono_literals;
    std::mutex mutex;
    std::map<std::string, int> calls;
    std::atomic<std::int64_t> now_ms{1'000'000};
    const auto now = [&] { return ReachabilityMonitor::Clock::time_point{std::chrono::milliseconds{now_ms.load()}}; };
    const auto count = [&](const std::string& address) {
        const std::lock_guard lock(mutex);
        return calls[address];
    };
    const auto wait_completed = [](const ReachabilityMonitor& monitor, const std::size_t target) {
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (monitor.completed() < target && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(1ms);
        return monitor.completed() >= target;
    };
    {
        const auto caller = std::this_thread::get_id();
        std::atomic_bool off_thread{true};
        ReachabilityMonitor monitor(
            [&](const std::string& address, std::stop_token) {
                if (std::this_thread::get_id() == caller) off_thread = false;
                const std::lock_guard lock(mutex);
                ++calls[address];
                return address == "100.104.76.3";
            },
            now);
        RWN_CHECK(monitor.reachable().empty());
        monitor.want({"100.104.76.3", "192.168.0.15"});
        RWN_CHECK(wait_completed(monitor, 2));
        RWN_CHECK(off_thread.load());
        RWN_CHECK((monitor.reachable() == std::set<std::string>{"100.104.76.3"}));
        // Asked again and again within 15 s: no new probe.
        for (int i = 0; i < 20; ++i) {
            now_ms += 500;
            monitor.want({"100.104.76.3", "192.168.0.15"});
        }
        std::this_thread::sleep_for(50ms);
        RWN_CHECK(count("100.104.76.3") == 1 && count("192.168.0.15") == 1 && monitor.completed() == 2);
        // 15 s after the last probe: probed once more.
        now_ms += 5'000;
        monitor.want({"100.104.76.3", "192.168.0.15"});
        RWN_CHECK(wait_completed(monitor, 4));
        RWN_CHECK(count("100.104.76.3") == 2 && count("192.168.0.15") == 2);
        // An address no longer wanted is not reported.
        monitor.want({"192.168.0.15"});
        RWN_CHECK(monitor.reachable().empty());
        // A result too old (the window was hidden) is not trusted.
        monitor.want({"100.104.76.3"});
        RWN_CHECK(!monitor.reachable().empty());
        now_ms += 60'000;
        RWN_CHECK(monitor.reachable().empty());
    }
    // A probe that would hang is told to stop, and the monitor goes at once.
    std::atomic_bool started{false};
    const auto begin = std::chrono::steady_clock::now();
    {
        ReachabilityMonitor monitor([&](const std::string&, const std::stop_token stop) {
            started = true;
            while (!stop.stop_requested()) std::this_thread::sleep_for(1ms);
            return true;
        });
        monitor.want({"100.104.76.3"});
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (!started && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(1ms);
        RWN_CHECK(started.load());
        RWN_CHECK(monitor.reachable().empty());  // still running: not known yet
    }
    RWN_CHECK(std::chrono::steady_clock::now() - begin < 3s);
}

// ---- Review: this computer's addresses are cached, not read every 2 s ----
// Only Preferred addresses count (a tentative or duplicate address is not
// this computer's yet). The connect tab reads them through a cache that
// asks the adapter table again after 30 s or once an address changed.

void local_address_cache_refreshes_on_age_and_change() {
    using rwn::app::LocalAddressCache;
    using rwn::app::UnicastEntry;
    const std::vector<UnicastEntry> table{{{192, 168, 0, 30}, true},
                                          {{26, 12, 34, 56}, true},
                                          {{169, 254, 9, 9}, false},  // tentative or duplicate
                                          {{192, 168, 0, 30}, true}};
    RWN_CHECK((rwn::app::preferred_ipv4_text(table) == std::set<std::string>{"192.168.0.30", "26.12.34.56"}));

    unsigned reads = 0;
    bool failing = false;
    LocalAddressCache cache([&] {
        ++reads;
        if (failing) throw std::runtime_error("table unavailable");
        return std::set<std::string>{"10.0.0." + std::to_string(reads)};
    });
    const auto start = LocalAddressCache::Clock::time_point{} + std::chrono::hours{1};
    RWN_CHECK((cache.get(start) == std::set<std::string>{"10.0.0.1"}) && reads == 1);
    // Every 2 s refresh within 30 s reuses the answer.
    for (int second = 2; second < 30; second += 2)
        RWN_CHECK((cache.get(start + std::chrono::seconds{second}) == std::set<std::string>{"10.0.0.1"}));
    RWN_CHECK(reads == 1);
    // At 30 s it is read again.
    RWN_CHECK((cache.get(start + LocalAddressCache::refresh) == std::set<std::string>{"10.0.0.2"}) && reads == 2);
    // An address change (NotifyUnicastIpAddressChange) reads it at once.
    cache.invalidate();
    RWN_CHECK((cache.get(start + std::chrono::seconds{31}) == std::set<std::string>{"10.0.0.3"}) && reads == 3);
    RWN_CHECK((cache.get(start + std::chrono::seconds{32}) == std::set<std::string>{"10.0.0.3"}) && reads == 3);
    // A failed read throws and is retried on the next call, not cached.
    cache.invalidate();
    failing = true;
    bool threw = false;
    try {
        (void)cache.get(start + std::chrono::seconds{33});
    } catch (const std::runtime_error&) {
        threw = true;
    }
    RWN_CHECK(threw && reads == 4);
    failing = false;
    RWN_CHECK((cache.get(start + std::chrono::seconds{34}) == std::set<std::string>{"10.0.0.5"}) && reads == 5);
    // The process-wide cache answers what the table says (loopback is always
    // a Preferred address of this computer).
    RWN_CHECK(rwn::app::this_computer_ipv4().contains("127.0.0.1"));
    RWN_CHECK(rwn::app::cached_this_computer_ipv4() == rwn::app::this_computer_ipv4());
}

// The real probe: a plain TCP connect on loopback, closed at once.
void tcp_reachability_probe_connects_and_closes() {
    using namespace std::chrono_literals;
    namespace tcp = rwn::platform::enrollment;
    std::stop_source never;
    std::uint16_t port{};
    {
        const auto listener = tcp::listen(tcp::parse_route_ipv4("127.0.0.1"), 0);
        port = listener->port();
        RWN_CHECK(rwn::app::tcp_connects("127.0.0.1", port, 2000ms, never.get_token()));
        // The peer is accepted and sees end of stream: not one byte was sent.
        const auto accepted = listener->accept(2000ms);
        RWN_CHECK(accepted != nullptr);
        if (accepted) {
            std::array<std::byte, 1> byte{};
            rwn::core::enrollment::EnrollmentChannel::Read read{};
            const auto deadline = std::chrono::steady_clock::now() + 2s;
            while (!read.eof && read.bytes == 0 && std::chrono::steady_clock::now() < deadline)
                read = accepted->read(byte, 100ms);
            RWN_CHECK(read.eof && read.bytes == 0);
        }
    }
    // Nothing listens any more: not reachable, within the timeout.
    const auto begin = std::chrono::steady_clock::now();
    RWN_CHECK(!rwn::app::tcp_connects("127.0.0.1", port, 1500ms, never.get_token()));
    RWN_CHECK(std::chrono::steady_clock::now() - begin < 3s);
    // Not a strict dotted IPv4: never connects.
    for (const auto* bad : {"slab", "127.0.0.01", "127.0.0", "127.0.0.1 ", ""})
        RWN_CHECK(!rwn::app::tcp_connects(bad, port, 1500ms, never.get_token()));
    // A stop request ends a pending connect early.
    std::stop_source stop;
    stop.request_stop();
    const auto stopped_at = std::chrono::steady_clock::now();
    RWN_CHECK(!rwn::app::tcp_connects("127.0.0.1", port, 10'000ms, stop.get_token()));
    RWN_CHECK(std::chrono::steady_clock::now() - stopped_at < 1s);
}

// ---- Plan 2 Task 4: the 這台電腦 tab's management client ---------------------------

// The client against the real management commands (an in-process
// HostServiceCore over a temporary registry), its strict parsing and the
// 64 KiB reply cap.
void host_admin_client_parses_list_and_rejects_oversize() {
    using rwn::app::HostAdminClient;
    using rwn::app::HostAdminTransport;
    using rwn::app::ServiceStatus;
    const host_service_tests::Directory directory("admin-client");
    host_service_tests::save(directory.file(),
                             {host_service_tests::device(1, "Office \"PC\""),
                              host_service_tests::device(2, "\xE6\xA1\x8C\xE6\xA9\x9F", true, false, true)});
    rwn::host::HostServiceCore core(directory.file(),
                                    {.events = {}, .send_secure_attention = {}, .forget_pairing = {},
                                     .device_id = [] { return std::string("7f3a91c2d4e5f60718293a4b5c6d7e8f"); }});
    ServiceStatus status = ServiceStatus::running;
    bool reachable = true;
    std::vector<std::string> sent;
    std::function<std::optional<std::string>(std::string_view)> override_reply;
    const HostAdminTransport transport{
        .status = [&] { return status; },
        .send =
            [&](const std::string_view command) -> std::string {
                sent.emplace_back(command);
                if (!reachable) throw std::runtime_error("the LanPilot host service is not running");
                if (override_reply)
                    if (auto reply = override_reply(command)) return *reply;
                return core.manage(command);
            },
    };
    HostAdminClient client(transport);
    const auto first = rwn::transport::pairing_id(host_service_tests::tag(1));
    const auto second = rwn::transport::pairing_id(host_service_tests::tag(2));

    auto state = client.list();
    RWN_CHECK(state.has_value());
    RWN_CHECK(state->service_installed && state->service_running && state->hosting && state->audio);
    RWN_CHECK(state->device_code == "7F3A-91C2");
    RWN_CHECK(state->devices.size() == 2U);
    RWN_CHECK(state->devices[0].name == "Office \"PC\"" && state->devices[0].tag == host_service_tests::tag(1));
    RWN_CHECK(state->devices[1].always_accept && !state->devices[1].allow_input && state->devices[1].allow_audio);

    // Changes go out as the Plan 1 commands; the reply decides.
    RWN_CHECK(client.set(first, "always_accept", true));
    RWN_CHECK(client.set(first, "allow_audio", true));
    RWN_CHECK(client.rename(first, "Front desk"));
    RWN_CHECK(client.hosting(false));
    RWN_CHECK(client.audio(false));
    state = client.list();
    RWN_CHECK(state && !state->hosting && !state->audio && state->devices[0].always_accept &&
              state->devices[0].allow_audio && state->devices[0].name == "Front desk");
    RWN_CHECK(client.remove(second));
    RWN_CHECK(!client.remove(second));  // "error: no such device"
    RWN_CHECK(client.list()->devices.size() == 1U);
    RWN_CHECK(std::ranges::count(sent, "set " + first + " always_accept 1") == 1);
    RWN_CHECK(std::ranges::count(sent, std::string("audio 0")) == 1 &&
              std::ranges::count(sent, std::string("hosting 0")) == 1);

    // Refused before anything is sent.
    sent.clear();
    RWN_CHECK(!client.set(first.substr(1), "always_accept", true));
    RWN_CHECK(!client.set(std::string(24, 'G'), "always_accept", true));
    RWN_CHECK(!client.set(first, "admin", true));
    RWN_CHECK(!client.set(first + " ", "always_accept", true));
    RWN_CHECK(!client.rename(first, ""));
    RWN_CHECK(!client.rename(first, std::string(65, 'n')));
    RWN_CHECK(!client.rename(first, "bad\nname"));
    RWN_CHECK(!client.rename(first, "\xE2\x80\xAE" "evil"));
    RWN_CHECK(!client.remove("list"));
    RWN_CHECK(sent.empty());

    // A reply over 64 KiB is rejected whole, as is anything not exact.
    const auto oversize = "[" + std::string(rwn::app::maximum_host_admin_reply_bytes, ' ') + "]";
    RWN_CHECK(oversize.size() > rwn::app::maximum_host_admin_reply_bytes);
    RWN_CHECK(!rwn::app::parse_host_device_list(oversize));
    override_reply = [&](const std::string_view command) -> std::optional<std::string> {
        if (command == "list") return oversize;
        return std::nullopt;
    };
    RWN_CHECK(!client.list().has_value());
    // The pipe's own cap: the transport throws std::length_error.
    override_reply = [&](const std::string_view command) -> std::optional<std::string> {
        if (command == "list") throw std::length_error("message over the cap");
        return std::nullopt;
    };
    RWN_CHECK(!client.list().has_value());
    const auto device_json = [&](const std::string_view name, const std::string_view extra) {
        return std::string(R"({"id":")") + first + R"(","name":")" + std::string(name) +
               R"(","always_accept":false,"allow_input":true,"allow_audio":false)" + std::string(extra) + "}";
    };
    for (const auto& bad : std::vector<std::string>{
             "", "error: the trusted devices could not be read or written", "[", "[]x", "{}", "null",
             "[" + device_json("A", "") + "]",
             "[" + device_json("A", R"(,"paired_at":1,"key":"x")") + "]",
             "[" + device_json(R"(\u202eA)", R"(,"paired_at":1)") + "]",
             "[" + device_json("A", R"(,"paired_at":1)") + "," + device_json("B", R"(,"paired_at":1)") + "]"}) {
        RWN_CHECK(!rwn::app::parse_host_device_list(bad));
        override_reply = [&](const std::string_view command) -> std::optional<std::string> {
            if (command == "list") return bad;
            return std::nullopt;
        };
        RWN_CHECK(!client.list().has_value());
    }
    // Final fix wave M6: an older service that does not know `audio` or
    // `code` ("error: unknown command") is still readable: that one control
    // is marked unsupported (the tab asks to update the service), nothing
    // else changes. Any other error for them is still unreadable.
    for (const std::string missing : {"audio", "code"}) {
        override_reply = [&](const std::string_view command) -> std::optional<std::string> {
            if (command == missing) return std::string("error: unknown command");
            return std::nullopt;
        };
        state = client.list();
        RWN_CHECK(state && state->service_running && state->devices.size() == 1U);
        RWN_CHECK(state && state->audio_supported == (missing != "audio") && state->code_supported == (missing != "code"));
        RWN_CHECK(state && (missing != "audio" || !state->audio) && (missing != "code" || state->device_code.empty()));
    }
    override_reply = [&](const std::string_view command) -> std::optional<std::string> {
        if (command == "audio") return std::string("error: unknown");
        return std::nullopt;
    };
    RWN_CHECK(!client.list().has_value());
    override_reply = {};
    state = client.list();
    RWN_CHECK(state && state->audio_supported && state->code_supported);
    RWN_CHECK(rwn::app::parse_host_device_list("[]") && rwn::app::parse_host_device_list("[]")->empty());
    for (const auto* bad : {"", "2", "1 ", " 1", "true", "ok", "error: x"})
        RWN_CHECK(!rwn::app::parse_host_flag(bad));
    RWN_CHECK(rwn::app::parse_host_flag("1") == true && rwn::app::parse_host_flag("0") == false);
    for (const auto* bad : {"", "7f3a91c", "7f3a91c2d", "7F3A91C2", "7f3a91cg", "7f3a91c2\n", "error: x"})
        RWN_CHECK(!rwn::app::parse_device_code(bad));
    RWN_CHECK(rwn::app::parse_device_code("0a1b2c3d") == std::string("0A1B-2C3D"));
    // A code the service cannot give leaves the code empty, nothing else.
    override_reply = [&](const std::string_view command) -> std::optional<std::string> {
        if (command == "code") return std::string("error: unknown command");
        return std::nullopt;
    };
    state = client.list();
    RWN_CHECK(state && state->service_running && state->device_code.empty() && state->devices.size() == 1U);
    // A change the service refuses is false.
    override_reply = [&](const std::string_view command) -> std::optional<std::string> {
        if (command.starts_with("set ")) return std::string("error: the trusted devices could not be read or written");
        return std::nullopt;
    };
    RWN_CHECK(!client.set(first, "allow_input", false));
    override_reply = {};

    // Fix round 1 (M2): a caller who is not the console's signed-in user is
    // told so, not shown an unreadable state; nothing else is believed.
    override_reply = [&](const std::string_view) -> std::optional<std::string> {
        return std::string(rwn::host::management_console_refusal);
    };
    state = client.list();
    RWN_CHECK(state && state->service_installed && !state->service_running && state->refused &&
              state->devices.empty() && state->device_code.empty());
    RWN_CHECK(!client.hosting(true));
    override_reply = [&](const std::string_view command) -> std::optional<std::string> {
        if (command == "list") return std::string(rwn::host::management_console_refusal);
        return std::nullopt;
    };
    state = client.list();
    RWN_CHECK(state && state->refused && !state->service_running && state->devices.empty());
    override_reply = {};
    RWN_CHECK(client.list() && !client.list()->refused);

    // Not running, not installed: the state says so, no device is invented.
    reachable = false;
    state = client.list();
    RWN_CHECK(state && state->service_installed && !state->service_running && state->devices.empty());
    RWN_CHECK(!client.hosting(true));
    status = ServiceStatus::stopped;
    sent.clear();
    state = client.list();
    RWN_CHECK(state && state->service_installed && !state->service_running && sent.empty());
    status = ServiceStatus::missing;
    state = client.list();
    RWN_CHECK(state && !state->service_installed && !state->service_running && state->devices.empty() && sent.empty());
}

// M3: a pairing being promoted holds hosts.json; anything else in the
// process (the app's refresh) waits or skips its turn, never writes over it.
void promote_paired_host_waits_for_the_hosts_file_lock() {
    const auto staging = std::filesystem::temp_directory_path() /
                         ("lanpilot-promote-lock-" + std::to_string(GetCurrentProcessId()));
    std::error_code ignored;
    std::filesystem::create_directories(staging, ignored);
    std::atomic_bool finished{false};
    bool waited = false;
    std::thread promoter;
    {
        const std::unique_lock held(rwn::viewer::hosts_file_mutex());
        promoter = std::thread([&] {
            try {
                static_cast<void>(rwn::viewer::promote_paired_host(staging, {}));
            } catch (const std::exception&) {
            }
            finished = true;
        });
        std::this_thread::sleep_for(std::chrono::milliseconds{300});
        waited = !finished;  // checked after the join: a check throws
    }
    promoter.join();
    RWN_CHECK(waited);
    RWN_CHECK(finished);
    // A thread that must not wait sees the file busy while it is held.
    {
        const std::unique_lock held(rwn::viewer::hosts_file_mutex());
        std::atomic_bool busy{false};
        std::thread([&] {
            const std::unique_lock attempt(rwn::viewer::hosts_file_mutex(), std::try_to_lock);
            busy = !attempt.owns_lock();
        }).join();
        RWN_CHECK(busy);
    }
    std::filesystem::remove_all(staging, ignored);
}

// R3.3, two-PC test bug 3: any unicast IPv4 may be paired with (Radmin VPN
// 26.x, Hamachi 25.x, a public address); a literal is
// never resolved, and a name is refused unless it resolves to such an address.
void pairing_address_refuses_outside_admissible_ranges() {
    using Outcome = rwn::app::PairAddress::Outcome;
    int resolver_calls = 0;
    std::vector<std::array<std::byte, 4>> answer;
    const rwn::app::NameResolver resolve = [&](std::wstring_view) {
        ++resolver_calls;
        return answer;
    };
    for (const auto* literal : {L"192.168.0.15", L" 10.0.0.7 ", L"172.16.4.4", L"100.96.8.10", L"127.0.0.1",
                                L"26.12.34.56", L"25.1.2.3", L"8.8.8.8", L"169.254.1.2", L"172.32.0.1"}) {
        const auto chosen = rwn::app::choose_pairing_address(literal, resolve);
        RWN_CHECK(chosen.outcome == Outcome::accepted);
    }
    RWN_CHECK(rwn::app::choose_pairing_address(L"100.96.8.10", resolve).ipv4 == ipv4(100, 96, 8, 10));
    RWN_CHECK(rwn::app::choose_pairing_address(L"26.12.34.56", resolve).ipv4 == ipv4(26, 12, 34, 56));
    for (const auto* outside : {L"0.0.0.0", L"0.1.2.3", L"240.0.0.1",
                                L"255.255.255.255", L"224.0.0.251"})
        RWN_CHECK(rwn::app::choose_pairing_address(outside, resolve).outcome == Outcome::not_admissible);
    for (const auto* bad : {L"", L"   ", L"192.168.0", L"192.168.0.015", L"192.168.0.256", L"1.2.3.4.5",
                            L"pc name", L"-pc", L"pc..ts.net", L"pc/1", L"pc:45444", L"\u9019\u53f0"})
        RWN_CHECK(rwn::app::choose_pairing_address(bad, resolve).outcome == Outcome::malformed);
    RWN_CHECK(resolver_calls == 0);
    // A MagicDNS name: the first unicast address wins.
    answer = {ipv4(224, 0, 0, 5), ipv4(100, 101, 1, 2), ipv4(192, 168, 0, 9)};
    const auto magic = rwn::app::choose_pairing_address(L"office-pc.tail1234.ts.net", resolve);
    RWN_CHECK(magic.outcome == Outcome::accepted && magic.ipv4 == ipv4(100, 101, 1, 2) && resolver_calls == 1);
    answer = {ipv4(0, 0, 0, 0), ipv4(239, 1, 2, 3), ipv4(255, 255, 255, 255)};
    RWN_CHECK(rwn::app::choose_pairing_address(L"evil.example", resolve).outcome == Outcome::not_admissible);
    answer = {};
    RWN_CHECK(rwn::app::choose_pairing_address(L"missing", resolve).outcome == Outcome::not_found);
    RWN_CHECK(rwn::app::looks_like_ipv4(L"8.8.8.8") && !rwn::app::looks_like_ipv4(L"pc.local"));
}

// Fix r1 M2: only an error before the host proved the pairing moves on to
// the next route; the host's own answer after that is final.
void connect_first_route_retries_only_before_the_host_is_verified() {
    const std::vector<std::string> routes{"10.0.0.1", "10.0.0.2", "10.0.0.3"};
    const auto never = [] { return false; };
    std::vector<std::string> tried;
    // Unreachable, then wrong pins: both before verification.
    const auto reached = rwn::viewer::connect_first_route(routes, never, [&](const std::string& route, bool&) {
        tried.push_back(route);
        if (route != "10.0.0.3") throw std::runtime_error("unreachable");
        return route;
    });
    RWN_CHECK(reached == "10.0.0.3" && tried == routes);
    // Verified, then refused: final, the next route is not tried.
    tried.clear();
    std::string error;
    try {
        static_cast<void>(rwn::viewer::connect_first_route(routes, never, [&](const std::string& route, bool& verified) {
            tried.push_back(route);
            verified = true;
            throw std::runtime_error("TLS desktop admission rejected");
            return route;
        }));
    } catch (const std::runtime_error& failure) {
        error = failure.what();
    }
    RWN_CHECK(error == "TLS desktop admission rejected" && tried == std::vector<std::string>{"10.0.0.1"});
    // Stopped: final.
    tried.clear();
    bool stopped = false;
    try {
        static_cast<void>(rwn::viewer::connect_first_route(routes, [] { return true; },
                                                           [&](const std::string& route, bool&) -> std::string {
                                                               tried.push_back(route);
                                                               throw std::runtime_error("cancelled");
                                                           }));
    } catch (const std::runtime_error&) {
        stopped = true;
    }
    RWN_CHECK(stopped && tried.size() == 1);
    // Every route fails before verification: the last error, at most 8 tried.
    tried.clear();
    std::vector<std::string> many;
    for (unsigned last = 1; last <= 12; ++last) many.push_back("10.0.1." + std::to_string(last));
    error.clear();
    try {
        static_cast<void>(rwn::viewer::connect_first_route(many, never, [&](const std::string& route, bool&) -> std::string {
            tried.push_back(route);
            throw std::runtime_error("unreachable " + route);
        }));
    } catch (const std::runtime_error& failure) {
        error = failure.what();
    }
    RWN_CHECK(tried.size() == rwn::viewer::maximum_connect_candidates && error == "unreachable 10.0.1.8");
}

// Final review m7: a host that answers with another certificate than the
// pairing's (the computer was reset, or another one now has its address) is
// told apart, and wins over a later route that is merely unreachable: the
// user is asked to pair again rather than shown a network error.
// After a drop the address that worked is tried at once; others are looked
// for only when nobody, or another computer, answers there.
void connect_first_route_looks_for_others_only_when_needed() {
    using rwn::transport::TlsTransportInterrupted;
    using Routes = std::vector<std::string>;
    int searches = 0;
    Routes tried;
    const auto search = [&] {
        ++searches;
        return Routes{"10.0.0.9", "10.0.0.1", "100.64.0.1"};
    };
    const auto connect = [&](const Routes& known, const std::string& host, const bool stop = false) {
        tried.clear();
        searches = 0;
        return rwn::viewer::connect_first_route(known, search, [&] { return stop; },
                                                [&](const std::string& route, bool&) {
                                                    tried.push_back(route);
                                                    if (route != host)
                                                        throw TlsTransportInterrupted(
                                                            TlsTransportInterrupted::Reason::timeout, "unreachable");
                                                    return route;
                                                });
    };
    RWN_CHECK(connect({"10.0.0.1"}, "10.0.0.1") == "10.0.0.1" && searches == 0);
    // It moved: the known address is not tried again among the others.
    RWN_CHECK(connect({"10.0.0.1"}, "100.64.0.1") == "100.64.0.1" && searches == 1);
    RWN_CHECK((tried == Routes{"10.0.0.1", "10.0.0.9", "100.64.0.1"}));
    // The first connection knows none.
    RWN_CHECK(connect({}, "10.0.0.9") == "10.0.0.9" && searches == 1);
    // Closed meanwhile: no search.
    bool interrupted = false;
    try {
        static_cast<void>(connect({"10.0.0.1"}, "none", true));
    } catch (const TlsTransportInterrupted&) {
        interrupted = true;
    }
    RWN_CHECK(interrupted && searches == 0 && tried.size() == 1);
    // Nowhere: worth another try later.
    interrupted = false;
    try {
        static_cast<void>(connect({"10.0.0.1"}, "none"));
    } catch (const TlsTransportInterrupted&) {
        interrupted = true;
    }
    RWN_CHECK(interrupted && searches == 1 && tried.size() == 3);
    // No address at all is not a network failure.
    std::string error;
    try {
        static_cast<void>(rwn::viewer::connect_first_route(
            Routes{}, [] { return Routes{}; }, [] { return false; },
            [](const std::string& route, bool&) { return route; }));
    } catch (const TlsTransportInterrupted&) {
        error = "interrupted";
    } catch (const std::runtime_error& failure) {
        error = failure.what();
    }
    RWN_CHECK(error == "No address is known for this Windows host.");
}

void connect_first_route_reports_a_changed_identity() {
    const std::vector<std::string> routes{"10.0.0.1", "10.0.0.2"};
    std::vector<std::string> tried;
    bool changed = false;
    try {
        static_cast<void>(rwn::viewer::connect_first_route(routes, [] { return false; },
                                                           [&](const std::string& route, bool&) -> std::string {
                                                               tried.push_back(route);
                                                               if (route == "10.0.0.1")
                                                                   throw rwn::transport::TlsPeerNotPinned(
                                                                       "Schannel peer certificate is not paired");
                                                               throw std::runtime_error("unreachable");
                                                           }));
    } catch (const rwn::transport::TlsPeerNotPinned&) {
        changed = true;
    }
    RWN_CHECK(changed && tried == routes);
    // A later route that connects still wins.
    tried.clear();
    const auto reached = rwn::viewer::connect_first_route(routes, [] { return false; },
                                                          [&](const std::string& route, bool&) {
                                                              tried.push_back(route);
                                                              if (route == "10.0.0.1")
                                                                  throw rwn::transport::TlsPeerNotPinned("not paired");
                                                              return route;
                                                          });
    RWN_CHECK(reached == "10.0.0.2" && tried == routes);
    RWN_CHECK(rwn::viewer::host_identity_changed_text(false) == "The remote computer's identity changed. Pair again.");
    RWN_CHECK(rwn::viewer::host_identity_changed_text(true) ==
              "\xe5\xb0\x8d\xe6\x96\xb9\xe8\xba\xab\xe5\x88\x86\xe5\xb7\xb2\xe6\x94\xb9\xe8\xae\x8a\xef\xbc\x8c"
              "\xe8\xab\x8b\xe9\x87\x8d\xe6\x96\xb0\xe9\x85\x8d\xe5\xb0\x8d");
}

// Of several addresses that all failed, what a host answered says more than
// that another one could not be reached, whichever was tried last: it is
// shown, and it decides whether a lost session is tried again.
void connect_first_route_prefers_what_a_host_answered() {
    using Interrupted = rwn::transport::TlsTransportInterrupted;
    const std::vector<std::string> routes{"10.0.0.1", "10.0.0.2", "10.0.0.3"};
    const auto error_of = [&](const std::string& answering) {
        try {
            static_cast<void>(rwn::viewer::connect_first_route(
                routes, [] { return false; }, [&](const std::string& route, bool&) -> std::string {
                    if (route == answering) throw std::runtime_error("certificate expired");
                    throw Interrupted(Interrupted::Reason::timeout, "unreachable " + route);
                }));
        } catch (const Interrupted& error) {
            return std::string("network: ") + error.what();
        } catch (const std::exception& error) {
            return std::string(error.what());
        }
        return std::string("connected");
    };
    for (const auto& route : routes) RWN_CHECK(error_of(route) == "certificate expired");
    RWN_CHECK(error_of("none") == "network: unreachable 10.0.0.3");
    // So does a computer that answered but made no secure connection: the
    // person is not sent to look for a network problem there is not.
    const auto reason_of = [&](const std::string& closing) {
        try {
            static_cast<void>(rwn::viewer::connect_first_route(
                routes, [] { return false; }, [&](const std::string& route, bool&) -> std::string {
                    throw Interrupted(route == closing ? Interrupted::Reason::not_secured : Interrupted::Reason::timeout,
                                      route);
                }));
        } catch (const Interrupted& error) {
            return error.reason();
        }
        return Interrupted::Reason::cancelled;
    };
    for (const auto& route : routes) RWN_CHECK(reason_of(route) == Interrupted::Reason::not_secured);
    RWN_CHECK(reason_of("none") == Interrupted::Reason::timeout);
    // After a drop the host's address is known and the others are looked up.
    // One of those may be another computer's by now: its refusal says nothing
    // about the paired one, which may only be asleep.
    const auto after_a_drop = [&](const std::string& known, const std::string& closing) {
        try {
            static_cast<void>(rwn::viewer::connect_first_route(
                known.empty() ? std::vector<std::string>{} : std::vector<std::string>{known},
                [&] { return routes; }, [] { return false; },
                [&](const std::string& route, bool&) -> std::string {
                    throw Interrupted(route == closing ? Interrupted::Reason::not_secured : Interrupted::Reason::timeout,
                                      route);
                }));
        } catch (const Interrupted& error) {
            return error.reason();
        }
        return Interrupted::Reason::cancelled;
    };
    RWN_CHECK(after_a_drop("10.0.0.1", "10.0.0.1") == Interrupted::Reason::not_secured);
    RWN_CHECK(after_a_drop("10.0.0.1", "10.0.0.2") == Interrupted::Reason::timeout);
    RWN_CHECK(after_a_drop("10.0.0.1", "10.0.0.3") == Interrupted::Reason::timeout);
    // The first connection knows none: whoever answers is the best guess.
    RWN_CHECK(after_a_drop({}, "10.0.0.2") == Interrupted::Reason::not_secured);
    // Nor does anything else it answers (a Mac that has the address by now
    // ends the handshake with an alert): it would end the window for good.
    const auto answer_after_a_drop = [&](const std::string& known, const std::string& answering) {
        try {
            static_cast<void>(rwn::viewer::connect_first_route(
                known.empty() ? std::vector<std::string>{} : std::vector<std::string>{known},
                [&] { return routes; }, [] { return false; },
                [&](const std::string& route, bool&) -> std::string {
                    if (route == answering) throw std::runtime_error("handshake failed");
                    throw Interrupted(Interrupted::Reason::timeout, "unreachable " + route);
                }));
        } catch (const Interrupted& error) {
            return std::string("network: ") + error.what();
        } catch (const std::exception& error) {
            return std::string(error.what());
        }
        return std::string("connected");
    };
    RWN_CHECK(answer_after_a_drop("10.0.0.1", "10.0.0.1") == "handshake failed");
    RWN_CHECK(answer_after_a_drop("10.0.0.1", "10.0.0.2") == "network: unreachable 10.0.0.3");
    RWN_CHECK(answer_after_a_drop("10.0.0.1", "10.0.0.3") == "network: unreachable 10.0.0.2");
    RWN_CHECK(answer_after_a_drop({}, "10.0.0.2") == "handshake failed");
}

// Fix r1 M5: the routes come from hosts.json as it is at each connect.
void paired_host_routes_reread_the_directory() {
    const TrustRegistryDirectory files("hosts-routes");
    const auto path = files.root() / "hosts.json";
    const std::string id(paired_host_id);
    rwn::viewer::HostDirectory hosts;
    hosts.add(paired_host({"192.168.0.15"}));
    hosts.save(path);
    RWN_CHECK((rwn::viewer::paired_host_routes(path, id, {}) == std::vector<std::string>{"192.168.0.15"}));
    // Another viewer remembered a new route (a DHCP change) since.
    hosts.record_success(id, "192.168.0.31");
    hosts.save(path);
    RWN_CHECK((rwn::viewer::paired_host_routes(path, id, {discovered(paired_host_device, ipv4(192, 168, 0, 40))}) ==
               std::vector<std::string>{"192.168.0.40", "192.168.0.31", "192.168.0.15"}));
    // A record that is gone fails closed.
    rwn::viewer::HostDirectory{}.save(path);
    bool gone = false;
    try {
        static_cast<void>(rwn::viewer::paired_host_routes(path, id, {}));
    } catch (const std::invalid_argument&) {
        gone = true;
    }
    RWN_CHECK(gone);
}

// Fix r1 M7: a failed save of hosts.json names that file.
void host_directory_save_errors_name_the_hosts_file() {
    const TrustRegistryDirectory files("hosts-save-error");
    const auto path = files.root() / "hosts.json";
    std::filesystem::create_directory(path);  // cannot be replaced by a file
    rwn::viewer::HostDirectory hosts;
    hosts.add(paired_host({"192.168.0.15"}));
    std::string error;
    try {
        hosts.save(path);
    } catch (const std::runtime_error& failure) {
        error = failure.what();
    }
    RWN_CHECK(!error.empty());
    RWN_CHECK(error.find("trusted devices") == std::string::npos);
    RWN_CHECK(error.find("paired hosts file") != std::string::npos);
    RWN_CHECK(files.entry_count() == 1);  // no temporary file left behind
}

[[nodiscard]] std::string read_file_text(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Final review C4: --add-host-route adds an address (for example the host's
// Tailscale IPv4) to a paired host's record, so it is reached over that
// route with no new pairing. Only the address list changes.
void add_host_route_adds_only_an_admissible_address() {
    using rwn::viewer::AddRouteResult;
    const TrustRegistryDirectory files("hosts-add-route");
    const auto path = files.root() / "hosts.json";
    const std::string id(paired_host_id);
    rwn::viewer::HostDirectory hosts;
    hosts.add(paired_host({"192.168.0.15"}));
    auto other = paired_host({"192.168.0.77"}, std::string(32, 'a'), "abcdefabcdefabcdefabcdef");
    other.name = "Den-PC";
    hosts.add(other);
    hosts.save(path);
    const auto before = rwn::viewer::HostDirectory::load(path);

    // Success: added after the stored routes; the record is otherwise unchanged.
    RWN_CHECK(rwn::viewer::add_host_route(path, id, "100.101.102.103") == AddRouteResult::added);
    auto after = rwn::viewer::HostDirectory::load(path);
    auto expected = *before.find(id);
    expected.addresses = {"192.168.0.15", "100.101.102.103"};
    RWN_CHECK(*after.find(id) == expected);
    RWN_CHECK(*after.find("abcdefabcdefabcdefabcdef") == *before.find("abcdefabcdefabcdefabcdef"));
    // Any unicast IPv4 (Radmin VPN 26.x here) is a route; other addresses
    // before Tailscale when connecting, whatever order they were added in.
    RWN_CHECK(rwn::viewer::add_host_route(path, id, "10.0.0.9") == AddRouteResult::added);
    RWN_CHECK(rwn::viewer::add_host_route(path, id, "26.12.34.56") == AddRouteResult::added);
    RWN_CHECK((rwn::viewer::paired_host_routes(path, id, {}) ==
               std::vector<std::string>{"192.168.0.15", "10.0.0.9", "26.12.34.56", "100.101.102.103"}));
    // A duplicate is a no-op: the file is not rewritten.
    const auto written = std::filesystem::last_write_time(path);
    const auto text = read_file_text(path);
    RWN_CHECK(rwn::viewer::add_host_route(path, id, "100.101.102.103") == AddRouteResult::already_present);
    RWN_CHECK(read_file_text(path) == text && std::filesystem::last_write_time(path) == written);

    const auto refused = [&](const std::string& pairing_id, const std::string& address, const std::string& expect) {
        std::string error;
        try {
            static_cast<void>(rwn::viewer::add_host_route(path, pairing_id, address));
        } catch (const std::invalid_argument& failure) {
            error = failure.what();
        }
        RWN_CHECK(error == expect);
        RWN_CHECK(read_file_text(path) == text);  // nothing written
    };
    const std::string not_route =
        "Not an address LanPilot connects to: use the host's unicast IPv4 address (LAN or VPN; not 0.x, "
        "multicast 224.x-239.x or 240.x and above).";
    for (const auto* bad : {"0.0.0.0", "0.1.2.3", "224.0.0.1", "240.1.2.3", "255.255.255.255", "192.168.0.1x",
                            "192.168.00.1", "::1", "office-pc", ""})
        refused(id, bad, not_route);
    refused("ffffffffffffffffffffffff", "100.101.102.103",
            "No paired Windows host has this pairing id. Run --list-hosts to see them.");
    refused("not-an-id", "100.101.102.103",
            "No paired Windows host has this pairing id. Run --list-hosts to see them.");

    // The cap: 8 addresses. A ninth is refused; nothing is dropped.
    for (unsigned last = 1; last <= 4; ++last)
        RWN_CHECK(rwn::viewer::add_host_route(path, id, "192.168.1." + std::to_string(last)) == AddRouteResult::added);
    RWN_CHECK(rwn::viewer::HostDirectory::load(path).find(id)->addresses.size() == rwn::viewer::maximum_host_addresses);
    const auto full = read_file_text(path);
    std::string error;
    try {
        static_cast<void>(rwn::viewer::add_host_route(path, id, "100.64.0.1"));
    } catch (const std::invalid_argument& failure) {
        error = failure.what();
    }
    RWN_CHECK(error == "This paired Windows host already has 8 addresses.");
    RWN_CHECK(read_file_text(path) == full);
    // A duplicate is still a no-op when full.
    RWN_CHECK(rwn::viewer::add_host_route(path, id, "192.168.1.3") == AddRouteResult::already_present);
    // The label (the pairing's verification name) never changes.
    RWN_CHECK(rwn::viewer::HostDirectory::load(path).find(id)->label_ipv4 == "192.168.0.15");
}

// Final fix wave I3 (移除 on a Windows device row): the record and its
// pairing go together. The pairing's certificates and keys are forgotten
// first (an injected forget here); only when every one is gone do the record
// and its journal directory go, so a failed forget leaves everything for a
// later attempt. Unknown ids and other records are untouched.
void forget_paired_host_removes_the_record_after_its_pairing() {
    using rwn::viewer::ForgetHostResult;
    const TrustRegistryDirectory files("hosts-forget");
    const auto path = files.root() / "hosts.json";
    const std::string id(paired_host_id), other("fedcba9876543210fedcba98");
    const auto journal = files.root() / id;
    std::filesystem::create_directories(journal);
    std::ofstream(journal / "journal.json") << "{}";
    {
        rwn::viewer::HostDirectory hosts;
        hosts.add(paired_host({"192.168.0.15"}));
        hosts.add(paired_host({"192.168.0.16"}, "ffeeddccbbaa99887766554433221100", other));
        hosts.save(path);
    }
    std::vector<std::filesystem::path> forgotten;
    const auto forget = [&](const std::filesystem::path& directory) {
        forgotten.push_back(directory);
        return true;
    };
    RWN_CHECK(rwn::viewer::forget_paired_host(path, journal, "aaaaaaaaaaaaaaaaaaaaaaaa", forget) ==
              ForgetHostResult::not_found);
    RWN_CHECK(forgotten.empty() && rwn::viewer::HostDirectory::load(path).hosts().size() == 2U);
    // A forget that fails (or throws) leaves the record and the journal.
    RWN_CHECK(rwn::viewer::forget_paired_host(path, journal, id, [](const std::filesystem::path&) { return false; }) ==
              ForgetHostResult::incomplete);
    RWN_CHECK(rwn::viewer::forget_paired_host(path, journal, id, [](const std::filesystem::path&) -> bool {
                  throw std::runtime_error("store");
              }) == ForgetHostResult::incomplete);
    RWN_CHECK(rwn::viewer::HostDirectory::load(path).find(id) && std::filesystem::exists(journal));
    RWN_CHECK(rwn::viewer::forget_paired_host(path, journal, id, forget) == ForgetHostResult::removed);
    const auto after = rwn::viewer::HostDirectory::load(path);
    RWN_CHECK(!after.find(id) && after.find(other) && after.hosts().size() == 1U);
    RWN_CHECK(forgotten.size() == 1U && forgotten[0] == journal && !std::filesystem::exists(journal));
}

// Final fix wave M4: hosts.json is changed by more than one process (the
// app, a connect, --add-host-route). Every load-change-save holds the named
// mutex Local\LanPilot.Hosts, so another process's change is never lost.
// A thread holding that mutex stands in for the other process (a Win32
// mutex is owned by a thread, never shared with another one).
void hosts_file_changes_wait_for_the_named_mutex() {
    using rwn::viewer::AddRouteResult;
    const TrustRegistryDirectory files("hosts-named-mutex");
    const auto path = files.root() / "hosts.json";
    const std::string id(paired_host_id);
    {
        rwn::viewer::HostDirectory hosts;
        hosts.add(paired_host({"192.168.0.15"}));
        hosts.save(path);
    }
    std::atomic_bool holding{false}, release{false}, finished{false};
    std::thread other([&] {
        const HANDLE mutex = CreateMutexW(nullptr, FALSE, rwn::viewer::hosts_file_mutex_name);
        if (!mutex) return;
        WaitForSingleObject(mutex, INFINITE);
        // The other process's load-change-save, started before ours.
        auto directory = rwn::viewer::HostDirectory::load(path);
        holding = true;
        while (!release) Sleep(1);
        static_cast<void>(directory.add_route(id, "10.0.0.8"));
        directory.save(path);
        ReleaseMutex(mutex);
        CloseHandle(mutex);
    });
    while (!holding) Sleep(1);
    std::thread ours([&] {
        try {
            static_cast<void>(rwn::viewer::add_host_route(path, id, "10.0.0.9"));
        } catch (const std::exception&) {
        }
        finished = true;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds{300});
    const bool waited = !finished;
    release = true;
    other.join();
    ours.join();
    RWN_CHECK(waited);
    const auto after = rwn::viewer::HostDirectory::load(path);
    const auto* record = after.find(id);
    RWN_CHECK(record != nullptr);
    if (record) {
        RWN_CHECK(std::ranges::count(record->addresses, std::string("10.0.0.8")) == 1);
        RWN_CHECK(std::ranges::count(record->addresses, std::string("10.0.0.9")) == 1);
    }
    // A caller that must not wait (the app's refresh) skips its turn while
    // another process holds the file.
    {
        std::atomic_bool held{false}, done{false};
        std::thread holder([&] {
            const HANDLE mutex = CreateMutexW(nullptr, FALSE, rwn::viewer::hosts_file_mutex_name);
            if (!mutex) return;
            WaitForSingleObject(mutex, INFINITE);
            held = true;
            while (!done) Sleep(1);
            ReleaseMutex(mutex);
            CloseHandle(mutex);
        });
        while (!held) Sleep(1);
        bool skipped = false;
        {
            const rwn::viewer::HostsFileLock attempt(rwn::viewer::HostsFileLock::Mode::try_only);
            skipped = !attempt.owns_lock();
        }
        done = true;
        holder.join();
        RWN_CHECK(skipped);
        const rwn::viewer::HostsFileLock again(rwn::viewer::HostsFileLock::Mode::try_only);
        RWN_CHECK(again.owns_lock());
    }
}

void dns_sd_discovery_accepts_only_the_host_shape() {
    using rwn::platform::windows::detail::discovered_host;
    constexpr std::wstring_view service = L"_lanpilot._tcp.local";
    const auto address = [](const unsigned a, const unsigned b, const unsigned c, const unsigned d) {
        const auto bytes = ipv4(a, b, c, d);
        IP4_ADDRESS value{};
        std::memcpy(&value, bytes.data(), sizeof(value));
        return value;
    };
    const std::wstring id(paired_host_device.begin(), paired_host_device.end());
    const std::vector<std::pair<std::wstring, std::wstring>> txt{{L"v", L"2"}, {L"id", id}, {L"os", L"windows"}};
    const auto lan = address(192, 168, 0, 20);
    const auto found = discovered_host(L"Office-PC._lanpilot._tcp.local", service, &lan, 45443, txt);
    RWN_CHECK(found.has_value());
    RWN_CHECK(*found == discovered(paired_host_device, ipv4(192, 168, 0, 20)));
    // Any unicast address is reported (a VPN one, here Radmin VPN 26.x);
    // 0.x, multicast and 240.x and above are not.
    const auto vpn = address(26, 12, 34, 56);
    const auto vpn_found = discovered_host(L"Office-PC._lanpilot._tcp.local", service, &vpn, 45443, txt);
    RWN_CHECK(vpn_found && *vpn_found == discovered(paired_host_device, ipv4(26, 12, 34, 56)));
    for (const auto refused : {address(0, 0, 0, 0), address(224, 0, 0, 251), address(255, 255, 255, 255)})
        RWN_CHECK(!discovered_host(L"Office-PC._lanpilot._tcp.local", service, &refused, 45443, txt));
    RWN_CHECK(!discovered_host(L"Office-PC._lanpilot._tcp.local", service, nullptr, 45443, txt));
    RWN_CHECK(!discovered_host(L"Office-PC._lanpilot._tcp.local", service, &lan, 0, txt));
    RWN_CHECK(!discovered_host(L"Office-PC._rwn._tcp.local", service, &lan, 45443, txt));
    RWN_CHECK(!discovered_host(L"._lanpilot._tcp.local", service, &lan, 45443, txt));
    RWN_CHECK(!discovered_host(L"Office\x01PC._lanpilot._tcp.local", service, &lan, 45443, txt));
    for (const auto& bad : std::vector<std::vector<std::pair<std::wstring, std::wstring>>>{
             {{L"v", L"1"}, {L"id", id}, {L"os", L"windows"}},
             {{L"v", L"2"}, {L"id", id}, {L"os", L"macos"}},
             {{L"v", L"2"}, {L"id", id.substr(1)}, {L"os", L"windows"}},
             {{L"v", L"2"}, {L"id", L"00112233445566778899AABBCCDDEEFF"}, {L"os", L"windows"}},
             {{L"v", L"2"}, {L"id", id}},
             {{L"v", L"2"}, {L"id", id}, {L"os", L"windows"}, {L"x", L"1"}},
             {{L"v", L"2"}, {L"id", id}, {L"id", id}},
         })
        RWN_CHECK(!discovered_host(L"Office-PC._lanpilot._tcp.local", service, &lan, 45443, bad));
}

[[nodiscard]] bool process_is_elevated() {
    HANDLE token{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        throw std::runtime_error("process token unavailable");
    TOKEN_ELEVATION elevation{};
    DWORD size{};
    const auto queried = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
    CloseHandle(token);
    if (!queried) throw std::runtime_error("process elevation unavailable");
    return elevation.TokenIsElevated != 0;
}

struct LocalFreeDeleter {
    void operator()(void* value) const noexcept { LocalFree(value); }
};
using LocalSecurity = std::unique_ptr<void, LocalFreeDeleter>;

struct ScopeExit {
    std::function<void()> action;
    ~ScopeExit() { action(); }
};

[[nodiscard]] std::filesystem::path unique_host_fixture(const std::string_view name) {
    static unsigned sequence{};
    return std::filesystem::canonical(std::filesystem::temp_directory_path()) /
        ("lanpilot-host-store-" + std::string(name) + "-" + std::to_string(GetCurrentProcessId()) +
         "-" + std::to_string(++sequence));
}

[[nodiscard]] LocalSecurity read_security(const std::filesystem::path& path) {
    PSECURITY_DESCRIPTOR raw{};
    RWN_CHECK(GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT,
                                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, nullptr, nullptr, &raw) == ERROR_SUCCESS);
    return LocalSecurity(raw);
}

[[nodiscard]] LocalSecurity security_from_sddl(const std::wstring& sddl) {
    PSECURITY_DESCRIPTOR raw{};
    RWN_CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &raw, nullptr));
    return LocalSecurity(raw);
}

[[nodiscard]] std::vector<std::byte> well_known_sid(const WELL_KNOWN_SID_TYPE type) {
    std::vector<std::byte> sid(SECURITY_MAX_SID_SIZE);
    DWORD size = static_cast<DWORD>(sid.size());
    RWN_CHECK(CreateWellKnownSid(type, nullptr, sid.data(), &size));
    sid.resize(size);
    return sid;
}

[[nodiscard]] PACL dacl_of(void* security) {
    BOOL present{}, defaulted{};
    PACL dacl{};
    RWN_CHECK(GetSecurityDescriptorDacl(security, &present, &dacl, &defaulted) && present && dacl);
    return dacl;
}

[[nodiscard]] bool dacl_protected(void* security) {
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision{};
    RWN_CHECK(GetSecurityDescriptorControl(security, &control, &revision));
    return (control & SE_DACL_PROTECTED) != 0;
}

// Exactly two full-control allow ACEs, SYSTEM and Administrators, with
// inheritance from the parent turned off.
void require_system_and_administrators_only(void* security, const bool directory) {
    RWN_CHECK(dacl_protected(security));
    const auto* dacl = dacl_of(security);
    RWN_CHECK(dacl->AceCount == 2);
    auto system = well_known_sid(WinLocalSystemSid);
    auto administrators = well_known_sid(WinBuiltinAdministratorsSid);
    bool saw_system = false, saw_administrators = false, saw_other = false;
    for (DWORD index = 0; index < dacl->AceCount; ++index) {
        void* raw{};
        RWN_CHECK(GetAce(const_cast<PACL>(dacl), index, &raw));
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        RWN_CHECK(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE);
        RWN_CHECK(ace->Mask == FILE_ALL_ACCESS);
        RWN_CHECK(ace->Header.AceFlags ==
                  (directory ? (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : 0));
        if (EqualSid(&ace->SidStart, system.data())) saw_system = true;
        else if (EqualSid(&ace->SidStart, administrators.data())) saw_administrators = true;
        else saw_other = true;
    }
    RWN_CHECK(saw_system && saw_administrators && !saw_other);
}

void require_owner_system_or_administrators(void* security) {
    PSID owner{};
    BOOL defaulted{};
    RWN_CHECK(GetSecurityDescriptorOwner(security, &owner, &defaulted) && owner);
    auto system = well_known_sid(WinLocalSystemSid);
    auto administrators = well_known_sid(WinBuiltinAdministratorsSid);
    RWN_CHECK(EqualSid(owner, system.data()) || EqualSid(owner, administrators.data()));
}

// Gives the (non-administrative) owner back full control so the test can
// delete a fixture whose DACL it narrowed itself.
void reclaim_and_remove(const std::filesystem::path& path) {
    PSECURITY_DESCRIPTOR raw{};
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;OW)", SDDL_REVISION_1, &raw, nullptr)) {
        const LocalSecurity owned(raw);
        BOOL present{}, defaulted{};
        PACL dacl{};
        if (GetSecurityDescriptorDacl(raw, &present, &dacl, &defaulted))
            static_cast<void>(SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr));
    }
    std::error_code ignored;
    std::filesystem::remove(path, ignored);
}

// A directory junction (mount point), which a standard user may create.
void make_junction(const std::filesystem::path& link, const std::filesystem::path& target) {
    RWN_CHECK(CreateDirectoryW(link.c_str(), nullptr));
    const HANDLE handle = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    RWN_CHECK(handle != INVALID_HANDLE_VALUE);
    const std::wstring substitute = L"\\??\\" + target.wstring();
    const auto name_bytes = static_cast<std::uint16_t>(substitute.size() * sizeof(wchar_t));
    // Tag, data length, reserved; substitute offset/length, print offset/
    // length; then the substitute name and an empty print name, each NUL-ended.
    std::vector<std::byte> buffer(16U + name_bytes + 2U + 2U);
    const auto put16 = [&](const std::size_t at, const std::uint16_t value) {
        std::memcpy(buffer.data() + at, &value, sizeof(value));
    };
    const DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
    std::memcpy(buffer.data(), &tag, sizeof(tag));
    put16(4, static_cast<std::uint16_t>(buffer.size() - 8U));
    put16(10, name_bytes);
    put16(12, static_cast<std::uint16_t>(name_bytes + 2U));
    std::memcpy(buffer.data() + 16, substitute.data(), name_bytes);
    DWORD returned{};
    const auto set = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, buffer.data(),
        static_cast<DWORD>(buffer.size()), nullptr, 0, &returned, nullptr);
    CloseHandle(handle);
    RWN_CHECK(set);
}

[[nodiscard]] std::string runtime_error_message(const std::function<void()>& action) {
    try {
        action();
    } catch (const std::runtime_error& error) {
        return error.what();
    }
    return {};
}

[[nodiscard]] std::vector<std::byte> current_user_sid() {
    HANDLE token{};
    RWN_CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    std::vector<std::byte> user(512);
    DWORD size{};
    const auto queried = GetTokenInformation(token, TokenUser, user.data(), static_cast<DWORD>(user.size()), &size);
    CloseHandle(token);
    RWN_CHECK(queried);
    const auto sid = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    std::vector<std::byte> copy(GetLengthSid(sid));
    RWN_CHECK(CopySid(static_cast<DWORD>(copy.size()), copy.data(), sid));
    return copy;
}

void set_dacl(const std::filesystem::path& path, PACL dacl) {
    RWN_CHECK(SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr,
        dacl, nullptr) == ERROR_SUCCESS);
}

void host_storage_rejects_wider_access_foreign_owner_and_reparse_points() {
    namespace host = rwn::platform::windows::detail;
    const bool elevated = process_is_elevated();

    // The security every host directory and file is created with.
    for (const bool directory : {true, false}) {
        const auto security = security_from_sddl(host::protected_object_sddl(directory));
        require_system_and_administrators_only(security.get(), directory);
        require_owner_system_or_administrators(security.get());
    }

    // A pre-existing directory with wider access is an error and is left as is.
    const auto wide = unique_host_fixture("wide");
    const ScopeExit remove_wide{[&] { std::error_code ignored; std::filesystem::remove(wide, ignored); }};
    RWN_CHECK(std::filesystem::create_directory(wide));
    const auto before = dacl_of(read_security(wide).get())->AceCount;
    RWN_CHECK(runtime_error_message([&] { host::ensure_protected_directory(wide); })
                  .find("beyond SYSTEM and Administrators") != std::string::npos);
    const auto after = read_security(wide);
    RWN_CHECK(!dacl_protected(after.get()) && dacl_of(after.get())->AceCount == before);

    // A missing (NULL) DACL grants everyone everything, even when protected.
    const auto open_to_all = unique_host_fixture("null-dacl");
    const ScopeExit remove_open{[&] { std::error_code ignored; std::filesystem::remove(open_to_all, ignored); }};
    RWN_CHECK(std::filesystem::create_directory(open_to_all));
    set_dacl(open_to_all, nullptr);
    {
        const auto security = read_security(open_to_all);
        BOOL present{}, defaulted{};
        PACL dacl{};
        RWN_CHECK(GetSecurityDescriptorDacl(security.get(), &present, &dacl, &defaulted) && dacl == nullptr);
    }
    RWN_CHECK(runtime_error_message([&] { host::ensure_protected_directory(open_to_all); })
                  .find("beyond SYSTEM and Administrators") != std::string::npos);

    // Deny entries do not excuse an allow for anyone else: protected, with
    // SYSTEM and Administrators, a deny for Guests and an allow for this user.
    const auto denied = unique_host_fixture("deny-dacl");
    const ScopeExit remove_denied{[&] { std::error_code ignored; std::filesystem::remove(denied, ignored); }};
    RWN_CHECK(std::filesystem::create_directory(denied));
    {
        auto user_sid = current_user_sid();
        LPWSTR text{};
        RWN_CHECK(ConvertSidToStringSidW(user_sid.data(), &text));
        const LocalSecurity text_owner(text);
        const auto security = security_from_sddl(
            std::wstring(L"D:P(D;OICI;FA;;;BG)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;") + text + L")");
        set_dacl(denied, dacl_of(security.get()));
    }
    RWN_CHECK(runtime_error_message([&] { host::ensure_protected_directory(denied); })
                  .find("beyond SYSTEM and Administrators") != std::string::npos);

    // Reparse points anywhere in the path are rejected and nothing is created
    // through them.
    const auto target = unique_host_fixture("target");
    const auto junction = unique_host_fixture("junction");
    const ScopeExit remove_junction{[&] {
        RemoveDirectoryW(junction.c_str());
        std::error_code ignored;
        std::filesystem::remove(target / "child", ignored);
        std::filesystem::remove(target, ignored);
    }};
    RWN_CHECK(std::filesystem::create_directory(target));
    make_junction(junction, target);
    RWN_CHECK(runtime_error_message([&] { host::ensure_protected_directory(junction); })
                  .find("reparse point") != std::string::npos);
    RWN_CHECK(runtime_error_message([&] { host::ensure_protected_directory(junction / "child"); })
                  .find("reparse point") != std::string::npos);
    RWN_CHECK(!std::filesystem::exists(target / "child"));

    const auto fresh = unique_host_fixture("fresh");
    if (!elevated) {
        // A standard user's directory with the exact DACL fails closed. (A
        // standard user cannot even open it; the owner rule itself is
        // checked in the elevated --machine-scope run.)
        const auto squat = unique_host_fixture("owner");
        const ScopeExit remove_squat{[&] { reclaim_and_remove(squat); }};
        RWN_CHECK(std::filesystem::create_directory(squat));
        const auto narrow = security_from_sddl(host::protected_object_sddl(true));
        set_dacl(squat, dacl_of(narrow.get()));
        RWN_CHECK(!runtime_error_message([&] { host::ensure_protected_directory(squat); }).empty());
        // Creation needs an administrative owner, so it fails closed and
        // leaves nothing behind.
        RWN_CHECK(!runtime_error_message([&] { host::ensure_protected_directory(fresh); }).empty());
        RWN_CHECK(!std::filesystem::exists(fresh));
    } else {
        const ScopeExit remove_fresh{[&] { std::error_code ignored; std::filesystem::remove(fresh, ignored); }};
        host::ensure_protected_directory(fresh);
        host::ensure_protected_directory(fresh);
        const auto created = read_security(fresh);
        require_system_and_administrators_only(created.get(), true);
        require_owner_system_or_administrators(created.get());
    }
}

[[nodiscard]] std::vector<std::byte> ascii_bytes(const std::string_view text) {
    std::vector<std::byte> bytes;
    for (const auto character : text) bytes.push_back(static_cast<std::byte>(character));
    return bytes;
}

// A reader that holds trusted-devices.json open (full sharing) while a save
// replaces it: MoveFileExW(REPLACE_EXISTING) then fails with access denied
// for a moment. The save retries briefly instead of failing.
void trust_registry_save_survives_a_briefly_open_target() {
    const TrustRegistryDirectory directory("held-open");
    rwn::host::TrustRegistry registry;
    registry.upsert(trusted_device(1, "Before"));
    registry.save(directory.file());
    for (int round = 0; round < 3; ++round) {
        const HANDLE held = CreateFileW(directory.file().c_str(), GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        RWN_CHECK(held != INVALID_HANDLE_VALUE);
        // Longer than a busy computer's hesitation, not than a scanner's.
        std::jthread release([held] {
            std::this_thread::sleep_for(std::chrono::milliseconds{250});
            CloseHandle(held);
        });
        registry.upsert(trusted_device(1, "After " + std::to_string(round)));
        registry.save(directory.file());
        release.join();
        RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices().at(0).name ==
                  "After " + std::to_string(round));
    }
    // Only the destination remains: no staging file is left behind.
    RWN_CHECK(directory.entry_count() == 1U);
    // Reading waits as well, for one that lets nobody else in.
    const HANDLE held = CreateFileW(directory.file().c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    RWN_CHECK(held != INVALID_HANDLE_VALUE);
    std::jthread release([held] {
        std::this_thread::sleep_for(std::chrono::milliseconds{250});
        CloseHandle(held);
    });
    RWN_CHECK(rwn::host::TrustRegistry::load(directory.file()).devices().at(0).name == "After 2");
}

// Task 9 fix M4: the input thread follows the input desktop at most every
// 100 ms; while it cannot, single events are dropped instead of ending the
// session, which ends only after 10 s of failures (as capture does).
void input_desktop_follower_rate_limits_and_budgets_failures() {
    using rwn::platform::windows::InputDesktopFollower;
    using namespace std::chrono_literals;
    const auto t0 = InputDesktopFollower::Clock::time_point{} + 1h;
    int calls = 0;
    bool failing = false;
    const auto follow = [&] {
        ++calls;
        if (failing) throw std::system_error(ERROR_ACCESS_DENIED, std::system_category(), "input desktop unavailable");
        return false;
    };
    const auto throws = [](auto&& action) {
        try {
            action();
        } catch (const std::system_error&) {
            return true;
        }
        return false;
    };
    InputDesktopFollower follower;
    RWN_CHECK(follower.before_event(t0, follow) && calls == 1);
    // Within 100 ms: no new OpenInputDesktop.
    RWN_CHECK(follower.before_event(t0 + 50ms, follow) && calls == 1);
    RWN_CHECK(follower.before_event(t0 + 100ms, follow) && calls == 2);
    // A transient failure drops that event, and every event until a check
    // succeeds, without another check inside 100 ms.
    failing = true;
    RWN_CHECK(!follower.before_event(t0 + 200ms, follow) && calls == 3);
    RWN_CHECK(!follower.before_event(t0 + 250ms, follow) && calls == 3);
    RWN_CHECK(!follower.before_event(t0 + 200ms + 10s, follow));
    // Past the 10 s budget the session ends.
    RWN_CHECK(throws([&] { static_cast<void>(follower.before_event(t0 + 200ms + 10s + 100ms, follow)); }));
    // A delivered event resets the budget (N1: a check alone does not).
    InputDesktopFollower recovering;
    RWN_CHECK(!recovering.before_event(t0, follow));
    failing = false;
    RWN_CHECK(recovering.before_event(t0 + 9s, follow));
    recovering.after_send_succeeded();
    failing = true;
    RWN_CHECK(!recovering.before_event(t0 + 18s, follow));
    RWN_CHECK(!recovering.before_event(t0 + 27s, follow));
    // A send that fails (the desktop switched inside the 100 ms) drops the
    // event and checks again at the next one, within the same budget.
    failing = false;
    InputDesktopFollower sending;
    RWN_CHECK(sending.before_event(t0, follow));
    const auto before = calls;
    RWN_CHECK(!throws([&] { sending.after_send_failed(t0 + 10ms); }));
    RWN_CHECK(sending.before_event(t0 + 20ms, follow) && calls == before + 1);
    sending.after_send_failed(t0 + 30ms);
    RWN_CHECK(throws([&] { sending.after_send_failed(t0 + 30ms + 10s + 1ms); }));
    // N1: a successful check between two send failures does not restart
    // the budget; only a delivered event does. Sends that keep failing
    // end the session after 10 s.
    InputDesktopFollower stuck;
    RWN_CHECK(stuck.before_event(t0, follow));
    stuck.after_send_failed(t0 + 10ms);
    RWN_CHECK(stuck.before_event(t0 + 5s, follow));
    RWN_CHECK(throws([&] { stuck.after_send_failed(t0 + 11s); }));
    InputDesktopFollower delivered;
    RWN_CHECK(delivered.before_event(t0, follow));
    delivered.after_send_failed(t0 + 10ms);
    RWN_CHECK(delivered.before_event(t0 + 5s, follow));
    delivered.after_send_succeeded();
    RWN_CHECK(!throws([&] { delivered.after_send_failed(t0 + 11s); }));
}

// Task 9 fix N2: a release (key-up, button-up) is never dropped on a desktop
// switch, and after a switch everything still held is released on the new
// desktop, so a down/up pair split by the switch cannot leave Ctrl held on
// the lock screen.
void following_input_never_leaves_input_held() {
    using rwn::platform::windows::FollowingInput;
    using namespace std::chrono_literals;
    const auto t0 = FollowingInput::Clock::time_point{} + 1h;
    bool switching = false, moved = false, sending = true;
    std::vector<INPUT> sent;
    FollowingInput input(
        [&] {
            if (switching) throw std::system_error(ERROR_ACCESS_DENIED, std::system_category(), "switching");
            return std::exchange(moved, false);
        },
        [&](INPUT& event) {
            if (!sending) return false;
            sent.push_back(event);
            return true;
        });
    const auto key = [](const WORD vk, const bool up) {
        INPUT event{};
        event.type = INPUT_KEYBOARD;
        event.ki.wVk = vk;
        event.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0;
        return event;
    };
    const auto button = [](const DWORD flags) {
        INPUT event{};
        event.type = INPUT_MOUSE;
        event.mi.dwFlags = flags;
        return event;
    };
    const auto is = [](const INPUT& event, const WORD vk, const bool up) {
        return event.type == INPUT_KEYBOARD && event.ki.wVk == vk && ((event.ki.dwFlags & KEYEVENTF_KEYUP) != 0) == up;
    };
    // Ctrl and the left button go down on the user's desktop.
    RWN_CHECK(input.deliver(key(VK_CONTROL, false), t0));
    RWN_CHECK(input.deliver(button(MOUSEEVENTF_LEFTDOWN), t0 + 1ms));
    RWN_CHECK(input.held() == 2U);
    // The desktop switches to Winlogon. While it cannot be reached a press
    // is dropped, but a release is still sent.
    switching = true;
    RWN_CHECK(!input.deliver(key('A', false), t0 + 200ms));
    RWN_CHECK(input.deliver(key('A', true), t0 + 210ms));
    RWN_CHECK(is(sent.back(), 'A', true));
    RWN_CHECK(input.held() == 2U);
    // Ctrl's release fails on the old desktop: it is kept, not lost.
    sending = false;
    RWN_CHECK(!input.deliver(key(VK_CONTROL, true), t0 + 220ms));
    RWN_CHECK(input.held() == 2U);
    // The switch completes: before the next event, Ctrl and the button are
    // released on the new desktop.
    switching = false;
    sending = true;
    moved = true;
    const auto before = sent.size();
    RWN_CHECK(input.deliver(key('B', false), t0 + 400ms));
    RWN_CHECK(sent.size() == before + 3U);
    RWN_CHECK(is(sent[before], VK_CONTROL, true) || is(sent[before + 1], VK_CONTROL, true));
    RWN_CHECK(sent[before].type == INPUT_MOUSE || sent[before + 1].type == INPUT_MOUSE);
    RWN_CHECK(std::any_of(sent.begin() + static_cast<std::ptrdiff_t>(before), sent.end(), [](const INPUT& event) {
        return event.type == INPUT_MOUSE && event.mi.dwFlags == MOUSEEVENTF_LEFTUP;
    }));
    RWN_CHECK(is(sent.back(), 'B', false));
    // Only B is held now; its release clears it.
    RWN_CHECK(input.held() == 1U);
    RWN_CHECK(input.deliver(key('B', true), t0 + 410ms));
    RWN_CHECK(input.held() == 0U);
    // A down/up pair dropped whole is never sent and leaves nothing held.
    switching = true;
    const auto quiet = sent.size();
    RWN_CHECK(!input.deliver(key('C', false), t0 + 600ms));
    static_cast<void>(input.deliver(key('C', true), t0 + 610ms));
    RWN_CHECK(std::none_of(sent.begin() + static_cast<std::ptrdiff_t>(quiet), sent.end(),
                           [&](const INPUT& event) { return is(event, 'C', false); }));
    RWN_CHECK(input.held() == 0U);
}

// Task 9 fix N3: an uninstall whose files were in use marks them (and the
// program folder) for deletion at the next restart. A reinstall before that
// restart would be deleted then, so install refuses while any pending
// rename or delete touches the folder. Detection over the registry's
// PendingFileRenameOperations format: source/destination pairs, "\??\"
// prefixes, an empty destination for a delete, "!" for replace.
void pending_reboot_deletes_of_the_program_folder_are_detected() {
    namespace win = rwn::platform::windows;
    using namespace std::string_literals;
    const std::filesystem::path folder = LR"(C:\Program Files\LanPilot\host)";
    const auto touches = [&](const std::wstring& operations) {
        return win::detail::pending_reboot_operations_touch(operations, folder);
    };
    RWN_CHECK(!touches(L""s));
    RWN_CHECK(!touches(L"\0\0"s));
    // Deletes of the folder and of a file in it (any case).
    RWN_CHECK(touches(LR"(\??\C:\Program Files\LanPilot\host)"s + L"\0\0\0"s));
    RWN_CHECK(touches(LR"(\??\c:\program files\lanpilot\HOST\rwn-desktop-agent.exe)"s + L"\0\0\0"s));
    // Behind another operation, and as a rename's destination.
    RWN_CHECK(touches(LR"(\??\C:\Temp\a.tmp)"s + L"\0\0"s + LR"(\??\C:\Program Files\LanPilot\host\x.dll)"s +
                      L"\0\0\0"s));
    RWN_CHECK(touches(LR"(\??\C:\Temp\b.dll)"s + L"\0"s + LR"(!\??\C:\Program Files\LanPilot\host\b.dll)"s +
                      L"\0\0"s));
    // Neighbours do not count: another leaf, a sibling with the same prefix,
    // the parent folder's other files.
    RWN_CHECK(!touches(LR"(\??\C:\Program Files\LanPilot\host-test\rwn-desktop-agent.exe)"s + L"\0\0"s +
                       LR"(\??\C:\Program Files\LanPilot\hostile)"s + L"\0\0"s +
                       LR"(\??\C:\Program Files\LanPilot\readme.txt)"s + L"\0\0\0"s));
    // The machine's own list can be read unelevated (usually empty here).
    static_cast<void>(win::detail::pending_reboot_operations());
}

// Task 9 fix I2: the LocalSystem service's image directory may be written by
// no one outside its trusted owners, and no ancestor may let anyone else
// delete, rename or re-ACL it. Unelevated, this user stands in for the
// trusted Administrators (the service uses SYSTEM, Administrators and
// TrustedInstaller).
void host_program_directory_protection_is_checked() {
    namespace win = rwn::platform::windows;
    auto user = current_user_sid();
    LPWSTR user_text{};
    RWN_CHECK(ConvertSidToStringSidW(user.data(), &user_text));
    const std::wstring user_sddl(user_text);
    LocalFree(user_text);
    auto trusted = win::detail::program_directory_owners();
    const auto without_user = trusted;
    trusted.emplace_back(user.data());
    const TrustRegistryDirectory parent("program-directory");
    const auto make = [&](const std::filesystem::path& path, const std::wstring& extra) {
        const auto sddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user_sddl +
                          L")(A;OICI;0x1200a9;;;BU)" + extra;
        PSECURITY_DESCRIPTOR descriptor{};
        RWN_CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor,
                                                                      nullptr));
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
        const auto created = CreateDirectoryW(path.c_str(), &attributes);
        LocalFree(descriptor);
        RWN_CHECK(created);
    };
    // The walk starts at a protected base: what lies above a temporary
    // directory differs between machines (the service walks from the root).
    const auto base = parent.root() / "base";
    make(base, L"");
    const auto failure = [&](const std::filesystem::path& path) {
        return win::detail::program_directory_failure(path, trusted, base);
    };

    // (a) Protected: trusted owners full control, Users read and execute.
    const auto good = base / "good";
    make(good, L"");
    RWN_CHECK(failure(good).empty());
    {
        std::ofstream(good / "rwn-desktop-agent.exe") << "image";
    }
    RWN_CHECK(win::detail::program_file_failure(good / "rwn-desktop-agent.exe", trusted).empty());
    // Its owner (this user) is not trusted by the production set.
    RWN_CHECK(!win::detail::program_directory_failure(good, without_user, base).empty());

    // (b) User-writable: Users may modify.
    const auto writable = base / "writable";
    make(writable, L"(A;OICI;0x1301bf;;;BU)");
    RWN_CHECK(!failure(writable).empty());
    {
        std::ofstream(writable / "rwn-desktop-agent.exe") << "image";
    }
    RWN_CHECK(!win::detail::program_file_failure(writable / "rwn-desktop-agent.exe", trusted).empty());
    // Each right alone that lets someone else plant, replace or re-ACL a
    // file: write (add file), append (add folder), write EA, delete child,
    // write attributes, delete, WRITE_DAC, WRITE_OWNER, generic all/write;
    // and an inherit-only grant, which reaches every file put there later.
    int round = 0;
    for (const auto* grant : {L"(A;;0x2;;;WD)", L"(A;;0x4;;;WD)", L"(A;;0x10;;;WD)", L"(A;;0x40;;;WD)",
                              L"(A;;0x100;;;WD)", L"(A;;0x10000;;;WD)", L"(A;;0x40000;;;WD)", L"(A;;0x80000;;;WD)",
                              L"(A;;GA;;;WD)", L"(A;;GW;;;WD)", L"(A;OICIIO;FA;;;BU)"}) {
        const auto one = base / ("one-" + std::to_string(++round));
        make(one, grant);
        RWN_CHECK(!failure(one).empty());
    }

    // An ancestor that lets everyone delete its children, change its DACL or
    // take it over fails, though the directory itself is protected.
    for (const auto* grant : {L"(A;;0x40;;;WD)", L"(A;;0x10000;;;WD)", L"(A;;0x40000;;;WD)", L"(A;;0x80000;;;WD)",
                              L"(A;;GA;;;WD)"}) {
        const auto ancestor = base / ("ancestor-" + std::to_string(++round));
        make(ancestor, grant);
        make(ancestor / "host", L"");
        RWN_CHECK(!failure(ancestor / "host").empty());
    }
    // An ancestor where others may only add folders passes: the volume root
    // grants Authenticated Users exactly that, and it cannot replace a
    // component that already exists.
    const auto adds = base / "adds";
    make(adds, L"(A;;0x4;;;AU)");
    make(adds / "host", L"");
    RWN_CHECK(failure(adds / "host").empty());

    // Missing, or a file where a directory belongs.
    RWN_CHECK(!failure(base / "missing").empty());
    // A walk start that is not above the directory.
    RWN_CHECK(!win::detail::program_directory_failure(good, trusted, writable).empty());
    RWN_CHECK(!failure(good / "rwn-desktop-agent.exe").empty());

    // The DLLs the loader would take from beside an image: its own imports
    // that exist there (any case), and theirs. A static image has none.
    const auto imports = parent.root() / "imports";
    std::filesystem::create_directory(imports);
    wchar_t self[MAX_PATH]{};
    RWN_CHECK(GetModuleFileNameW(nullptr, self, MAX_PATH) > 0);
    std::filesystem::copy_file(self, imports / "image.exe");
    RWN_CHECK(win::detail::local_imports(imports / "image.exe").empty());
    wchar_t system[MAX_PATH]{};
    RWN_CHECK(GetSystemDirectoryW(system, MAX_PATH) > 0);
    std::filesystem::copy_file(std::filesystem::path(system) / "advapi32.dll", imports / "advapi32.dll");
    const auto local = win::detail::local_imports(imports / "image.exe");
    RWN_CHECK(local.size() == 1U && _wcsicmp(local.front().c_str(), L"advapi32.dll") == 0);

    // Task 6 fix I2(a): the package ships no DLLs, so an agent outside the
    // protected program folder with a DLL it would load beside it is refused
    // (nothing is copied into Program Files). Without one, only the agent is
    // copied; in place (the protected folder itself) it is verified as is.
    const auto elsewhere = parent.root() / "elsewhere";
    std::filesystem::create_directory(elsewhere);
    bool refused = false;
    try {
        static_cast<void>(win::detail::program_files_to_copy(imports / "image.exe", elsewhere));
    } catch (const std::runtime_error&) {
        refused = true;
    }
    RWN_CHECK(refused);
    const auto in_place = win::detail::program_files_to_copy(imports / "image.exe", imports);
    RWN_CHECK(in_place.size() == 2U && in_place.front() == L"image.exe");
    std::filesystem::remove(imports / "advapi32.dll");
    const auto clean = win::detail::program_files_to_copy(imports / "image.exe", elsewhere);
    RWN_CHECK(clean.size() == 1U && clean.front() == L"image.exe");

    // Task 6 fix M5: the elevated install pins its own image share-read
    // only and copies from that handle, never again by path: while pinned
    // nobody can rename, replace or write it, and the copy has its bytes.
    {
        const auto image = imports / "image.exe";
        const auto pinned = win::detail::open_pinned_image(image);
        RWN_CHECK(pinned != nullptr && pinned != INVALID_HANDLE_VALUE);
        RWN_CHECK(!MoveFileExW(image.c_str(), (imports / "renamed.exe").c_str(), 0));
        const HANDLE writer = CreateFileW(image.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE |
                                          FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        RWN_CHECK(writer == INVALID_HANDLE_VALUE);
        if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer);
        const auto copy = elsewhere / "copy.exe";
        win::detail::copy_pinned_file(pinned, copy);
        CloseHandle(pinned);
        std::ifstream a(image, std::ios::binary), b(copy, std::ios::binary);
        const std::string left((std::istreambuf_iterator<char>(a)), {}), right((std::istreambuf_iterator<char>(b)), {});
        RWN_CHECK(!left.empty() && left == right);
        // The running image itself can be pinned (as --install-service does).
        const auto running = win::detail::open_pinned_image(self);
        RWN_CHECK(running != nullptr && running != INVALID_HANDLE_VALUE);
        CloseHandle(running);
    }
}

// Task 9 ruling 4: a save into a protected directory (the host data root,
// SYSTEM and Administrators only) leaves the file with its own protected
// DACL of the directory's file ACEs, not only an inherited one, and every
// later save keeps it. Unelevated, the directory also grants this user, so
// the test can read the file back. Unprotected directories (the fixtures)
// are unchanged: the file inherits as before.
void trust_registry_save_keeps_a_protected_dacl() {
    const auto user = current_user_sid();
    LPWSTR user_text{};
    RWN_CHECK(ConvertSidToStringSidW(const_cast<std::byte*>(user.data()), &user_text));
    const std::wstring user_sddl(user_text);
    LocalFree(user_text);
    const TrustRegistryDirectory parent("protected-save");
    const auto directory = parent.root() / "host";
    {
        const auto sddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user_sddl + L")";
        PSECURITY_DESCRIPTOR descriptor{};
        RWN_CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor,
                                                                      nullptr));
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
        const auto created = CreateDirectoryW(directory.c_str(), &attributes);
        LocalFree(descriptor);
        RWN_CHECK(created);
    }
    const auto file = directory / "trusted-devices.json";
    const auto check_protected = [&] {
        PACL dacl{};
        PSECURITY_DESCRIPTOR raw{};
        RWN_CHECK(GetNamedSecurityInfoW(file.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                        &dacl, nullptr, &raw) == ERROR_SUCCESS);
        const std::unique_ptr<void, decltype(&LocalFree)> held(raw, LocalFree);
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision{};
        RWN_CHECK(GetSecurityDescriptorControl(raw, &control, &revision));
        RWN_CHECK(dacl != nullptr && (control & SE_DACL_PROTECTED) != 0);
        RWN_CHECK(dacl->AceCount == 3U);
        std::array<std::byte, SECURITY_MAX_SID_SIZE> system{}, administrators{};
        DWORD size = static_cast<DWORD>(system.size());
        RWN_CHECK(CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &size));
        size = static_cast<DWORD>(administrators.size());
        RWN_CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators.data(), &size));
        for (DWORD index = 0; index < dacl->AceCount; ++index) {
            void* entry{};
            RWN_CHECK(GetAce(dacl, index, &entry));
            const auto* header = static_cast<const ACE_HEADER*>(entry);
            RWN_CHECK(header->AceType == ACCESS_ALLOWED_ACE_TYPE && (header->AceFlags & INHERITED_ACE) == 0);
            const auto sid = static_cast<PSID>(&static_cast<ACCESS_ALLOWED_ACE*>(entry)->SidStart);
            RWN_CHECK(EqualSid(sid, system.data()) || EqualSid(sid, administrators.data()) ||
                      EqualSid(sid, const_cast<std::byte*>(user.data())));
        }
    };
    rwn::host::TrustRegistry registry;
    registry.upsert(trusted_device(1, "First"));
    registry.save(file);
    check_protected();
    registry.upsert(trusted_device(2, "Second"));
    registry.save(file);
    check_protected();
    RWN_CHECK(rwn::host::TrustRegistry::load(file).devices().size() == 2U);

    // An ordinary directory: the file inherits, as before.
    const auto plain = parent.root() / "trusted-devices.json";
    registry.save(plain);
    PSECURITY_DESCRIPTOR raw{};
    PACL dacl{};
    RWN_CHECK(GetNamedSecurityInfoW(plain.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl,
                                    nullptr, &raw) == ERROR_SUCCESS);
    const std::unique_ptr<void, decltype(&LocalFree)> held(raw, LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision{};
    RWN_CHECK(GetSecurityDescriptorControl(raw, &control, &revision));
    RWN_CHECK((control & SE_DACL_PROTECTED) == 0);
}

void host_device_id_is_32_lowercase_hex_and_malformed_is_an_error() {
    namespace host = rwn::platform::windows::detail;
    std::array<std::byte, 16> raw{};
    for (std::size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<std::byte>(i * 0x11U);
    constexpr std::string_view id = "00112233445566778899aabbccddeeff";
    RWN_CHECK(host::format_host_device_id(raw) == id);
    RWN_CHECK(host::parse_host_device_id(ascii_bytes(id)) == id);
    for (const auto& malformed : {
             std::string{}, std::string(id.substr(1)), std::string(id) + "0",
             std::string("00112233445566778899AABBCCDDEEFF"),
             std::string("0011223344556677889gaabbccddeeff"), std::string(id) + "\n",
             std::string(" 0112233445566778899aabbccddeeff"),
             std::string("0011223344556677\0" "899aabbccddeeff", 32)})
        rwn::test::require_throws<std::runtime_error>(
            [&] { static_cast<void>(host::parse_host_device_id(ascii_bytes(malformed))); },
            "malformed host device id rejected");
}

// Two windows to the same computer that connect at the same moment, as after
// a network change: the second waits until the first is done with the
// pairing's files. One that stays in use says nothing about the pairing, so a
// lost session tries again.
void a_pairing_in_use_is_waited_for() {
    using namespace std::chrono_literals;
    using rwn::platform::windows::EnrollmentScope;
    using Interrupted = rwn::transport::TlsTransportInterrupted;
    using Clock = std::chrono::steady_clock;
    namespace win = rwn::platform::windows;
    const auto root = unique_host_fixture("journal-in-use");
    const ScopeExit remove{[&] {
        std::error_code ignored;
        std::filesystem::remove(root / "owner.lock", ignored);
        std::filesystem::remove(root, ignored);
    }};
    const auto ended_as = [&](const rwn::core::CancellationToken stop, const std::chrono::milliseconds limit) {
        try {
            static_cast<void>(win::enrollment_journal_when_free(root, EnrollmentScope::user, stop, limit));
        } catch (const Interrupted& error) {
            return std::optional(error.reason());
        }
        return std::optional<Interrupted::Reason>{};
    };
    auto held = win::enrollment_journal_at(root, EnrollmentScope::user);
    bool in_use{};
    try {
        static_cast<void>(win::enrollment_journal_at(root, EnrollmentScope::user));
    } catch (const win::EnrollmentJournalInUse&) {
        in_use = true;
    }
    RWN_CHECK(in_use);
    {
        const auto began = Clock::now();
        std::unique_ptr<rwn::core::enrollment::FileEnrollmentJournal> second;
        {
            std::jthread done([&] {
                std::this_thread::sleep_for(300ms);
                held.reset();
            });
            second = win::enrollment_journal_when_free(root, EnrollmentScope::user, {}, 10s);
        }
        const auto waited = Clock::now() - began;
        RWN_CHECK(second && waited >= 250ms && waited < 5s);
        held = std::move(second);
    }
    RWN_CHECK(ended_as({}, 200ms) == Interrupted::Reason::unavailable);
    rwn::core::CancellationSource stop;
    stop.request_stop();
    const auto began = Clock::now();
    RWN_CHECK(ended_as(stop.token(), 10s) == Interrupted::Reason::cancelled && Clock::now() - began < 1s);
    // Anything else is told at once, and where it stopped.
    const auto error = runtime_error_message([&] {
        static_cast<void>(win::enrollment_journal_when_free("relative", EnrollmentScope::user, {}, 10s));
    });
    RWN_CHECK(error.starts_with("protected enrollment journal unavailable (") && Clock::now() - began < 2s);
}

// A virus scanner or a backup has a pairing's file open for a moment, just
// when it is read or replaced.
void a_pairing_file_that_is_briefly_open_is_tried_again() {
    using namespace std::chrono_literals;
    namespace e = rwn::core::enrollment;
    const auto root = unique_host_fixture("journal-briefly-open");
    const ScopeExit remove{[&] {
        std::error_code ignored;
        for (const auto* name : {"owner.lock", "enrollment.pending", ".enrollment.next"})
            std::filesystem::remove(root / name, ignored);
        std::filesystem::remove(root, ignored);
    }};
    auto journal =
        rwn::platform::windows::enrollment_journal_at(root, rwn::platform::windows::EnrollmentScope::user);
    e::EnrollmentRecord record;
    record.transaction[0] = std::byte{1};
    record.revision = 1;
    record.role = e::PairRole::client;
    e::KeyReference reference{e::KeyPurpose::client, {}};
    reference.id[0] = std::byte{2};
    record.keys.push_back({reference, false, {}});
    journal->save(record);
    const auto held_for_a_moment = [&] {
        const HANDLE held = CreateFileW((root / "enrollment.pending").c_str(), GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        RWN_CHECK(held != INVALID_HANDLE_VALUE);
        return std::jthread([held] {
            std::this_thread::sleep_for(150ms);
            CloseHandle(held);
        });
    };
    {
        const auto release = held_for_a_moment();
        RWN_CHECK(journal->load()->revision == 1);
    }
    {
        const auto release = held_for_a_moment();
        ++record.revision;
        journal->save(record);
    }
    RWN_CHECK(journal->load()->revision == 2);
}

void enrollment_scopes_keep_user_paths_and_fail_closed_unelevated() {
    using rwn::platform::windows::EnrollmentScope;
    // User scope: the protected per-user layout used today (current user and
    // SYSTEM only, inheritance off).
    const auto user = unique_host_fixture("user-journal");
    const ScopeExit remove_user{[&] {
        std::error_code ignored;
        std::filesystem::remove(user / "owner.lock", ignored);
        std::filesystem::remove(user, ignored);
    }};
    {
        auto journal = rwn::platform::windows::enrollment_journal_at(user, EnrollmentScope::user);
        RWN_CHECK(!journal->load().has_value());
        const auto security = read_security(user);
        RWN_CHECK(dacl_protected(security.get()) && dacl_of(security.get())->AceCount == 2);
    }
    if (process_is_elevated()) {
        std::cout << "[INFO] unelevated machine-scope checks not applicable; run with --machine-scope\n";
        return;
    }
    // Machine scope needs an administrator: without one nothing is created.
    const auto machine = unique_host_fixture("machine-journal");
    RWN_CHECK(!runtime_error_message([&] {
        static_cast<void>(rwn::platform::windows::enrollment_journal_at(machine, EnrollmentScope::machine));
    }).empty());
    RWN_CHECK(!std::filesystem::exists(machine));
    rwn::core::enrollment::KeyReference reference{rwn::core::enrollment::KeyPurpose::server, {}};
    rwn::platform::enrollment::secure_random(reference.id);
    auto keys = rwn::platform::windows::enrollment_key_store(EnrollmentScope::machine);
    RWN_CHECK(!runtime_error_message([&] {
        auto key = keys->create_new(reference);
        static_cast<void>(keys->remove_if_matches(reference, key->public_key()));
    }).empty());
    // An unelevated lookup of a key that does not exist never yields a signer:
    // either every provider reports it absent (null) or a provider refuses the
    // lookup (an error). Both fail closed; create_new stays refused above.
    std::unique_ptr<rwn::core::enrollment::Signer> opened;
    try {
        opened = keys->open(reference);
    } catch (const std::runtime_error&) {
    }
    RWN_CHECK(!opened);
}

// Elevated only (`rwn_flow_unit_tests --machine-scope`), Task 9 ruling 4:
// the files the service writes in the protected host data directory stay
// protected on their own after an atomic replace, and the pending pairing
// directory keeps its protection once it is moved into pairings\<id>.
void machine_scope_saves_keep_protection() {
    using rwn::platform::windows::EnrollmentScope;
    namespace host = rwn::platform::windows::detail;
    const auto open_handle = [](const std::filesystem::path& path, const bool directory) {
        const HANDLE handle = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                          OPEN_EXISTING,
                                          directory ? FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
                                                    : FILE_FLAG_OPEN_REPARSE_POINT,
                                          nullptr);
        RWN_CHECK(handle != INVALID_HANDLE_VALUE);
        return std::unique_ptr<void, decltype(&CloseHandle)>(handle, &CloseHandle);
    };
    const auto root = unique_host_fixture("machine-saves");
    const auto registry = root / "trusted-devices.json";
    const auto pairings = root / "pairings";
    rwn::transport::PairingTag tag{};
    tag[0] = std::byte{0x5a};
    const auto moved = pairings / rwn::transport::pairing_id(tag);
    const ScopeExit remove_root{[&] {
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
    }};
    host::ensure_protected_directory(root);

    // trusted-devices.json, saved twice (the second save replaces the file).
    rwn::host::TrustRegistry devices;
    devices.upsert({.tag = tag, .name = "Office PC", .always_accept = false, .allow_input = true,
                    .allow_audio = false, .paired_at = std::chrono::sys_seconds{std::chrono::seconds{1}}});
    devices.save(registry);
    devices.set_hosting(false);
    devices.save(registry);
    host::verify_protected_object(open_handle(registry, false).get(), false);
    require_owner_system_or_administrators(read_security(registry).get());
    RWN_CHECK(!rwn::host::TrustRegistry::load(registry).hosting());

    // pairings\pending, created by the machine-scope journal, then renamed.
    host::ensure_protected_directory(pairings);
    {
        auto journal = rwn::platform::windows::enrollment_journal_at(pairings / "pending", EnrollmentScope::machine);
        RWN_CHECK(!journal->load().has_value());
    }
    std::error_code rename_error;
    std::filesystem::rename(pairings / "pending", moved, rename_error);
    RWN_CHECK(!rename_error);
    host::verify_protected_object(open_handle(moved, true).get(), true);
    host::verify_protected_object(open_handle(moved / "owner.lock", false).get(), false);
    static_cast<void>(rwn::platform::windows::enrollment_journal_at(moved, EnrollmentScope::machine));
}

// What the installer asks before it installs. A connection limited to TLS 1.2
// stands for Windows 10, which has nothing newer.
void a_windows_without_tls13_is_told_apart() {
    using rwn::platform::windows::offers_tls13;
    using rwn::platform::windows::tls_client_hello;
    constexpr std::uint32_t tls12_client = 0x800, tls13_client = 0x2000;  // SP_PROT_..._CLIENT
    const auto newest = tls_client_hello(tls13_client);
    const auto older = tls_client_hello(tls12_client);
    RWN_CHECK(!older.empty() && !offers_tls13(older));
    RWN_CHECK(rwn::platform::windows::tls13_available() == offers_tls13(newest));
    // The computers the tests run on have it (Windows 11, Windows Server 2022).
    RWN_CHECK(offers_tls13(newest));
    // Cut anywhere, or nonsense: never offers it, never reads past the end.
    RWN_CHECK(!offers_tls13({}));
    for (std::size_t size = 0; size < newest.size(); ++size)
        RWN_CHECK(!offers_tls13(std::vector<std::byte>(newest.begin(), newest.begin() + static_cast<std::ptrdiff_t>(size))));
    RWN_CHECK(!offers_tls13(std::vector<std::byte>(newest.size(), std::byte{0xff})));
}

// Windows refuses a TLS server's key that the TPM holds (the loopback probe's
// --server-key shows it on a computer that has one).
void only_the_issuing_key_may_be_in_the_tpm() {
    using rwn::core::enrollment::KeyPurpose;
    using rwn::platform::windows::machine_key_may_use_tpm;
    RWN_CHECK(machine_key_may_use_tpm(KeyPurpose::authority));
    RWN_CHECK(!machine_key_may_use_tpm(KeyPurpose::server));
    RWN_CHECK(!machine_key_may_use_tpm(KeyPurpose::client));
}

// Elevated only (`rwn_flow_unit_tests --machine-scope`).
void enrollment_journal_at_machine_scope_dacl() {
    using rwn::platform::windows::EnrollmentScope;
    namespace host = rwn::platform::windows::detail;
    const auto root = unique_host_fixture("machine-journal");
    const ScopeExit remove_root{[&] {
        std::error_code ignored;
        std::filesystem::remove(root / "owner.lock", ignored);
        std::filesystem::remove(root, ignored);
    }};
    {
        auto journal = rwn::platform::windows::enrollment_journal_at(root, EnrollmentScope::machine);
        RWN_CHECK(!journal->load().has_value());
        const auto directory = read_security(root);
        require_system_and_administrators_only(directory.get(), true);
        require_owner_system_or_administrators(directory.get());
        const auto lock = read_security(root / "owner.lock");
        require_system_and_administrators_only(lock.get(), false);
        require_owner_system_or_administrators(lock.get());
    }
    // Reopening the same protected directory works.
    static_cast<void>(rwn::platform::windows::enrollment_journal_at(root, EnrollmentScope::machine));

    // A pre-existing directory with wider access is a hard error.
    const auto wide = unique_host_fixture("machine-wide");
    const ScopeExit remove_wide{[&] { std::error_code ignored; std::filesystem::remove(wide, ignored); }};
    RWN_CHECK(std::filesystem::create_directory(wide));
    RWN_CHECK(runtime_error_message([&] {
        static_cast<void>(rwn::platform::windows::enrollment_journal_at(wide, EnrollmentScope::machine));
    }).find("beyond SYSTEM and Administrators") != std::string::npos);
    RWN_CHECK(!std::filesystem::exists(wide / "owner.lock"));

    // The exact DACL with an owner other than SYSTEM or Administrators (here
    // this user's own SID, which can rewrite the DACL) is rejected.
    const auto owned = unique_host_fixture("machine-owner");
    const ScopeExit remove_owned{[&] { std::error_code ignored; std::filesystem::remove(owned, ignored); }};
    host::ensure_protected_directory(owned);
    {
        auto user_sid = current_user_sid();
        RWN_CHECK(SetNamedSecurityInfoW(const_cast<wchar_t*>(owned.c_str()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
            user_sid.data(), nullptr, nullptr, nullptr) == ERROR_SUCCESS);
    }
    RWN_CHECK(runtime_error_message([&] { host::ensure_protected_directory(owned); })
                  .find("owner is not SYSTEM or Administrators") != std::string::npos);
    RWN_CHECK(runtime_error_message([&] {
        static_cast<void>(rwn::platform::windows::enrollment_journal_at(owned, EnrollmentScope::machine));
    }).find("owner is not SYSTEM or Administrators") != std::string::npos);

    // The host device id is created once, then read back unchanged; a
    // malformed file is an error and is never regenerated.
    const auto data = unique_host_fixture("machine-host");
    const ScopeExit remove_data{[&] {
        std::error_code ignored;
        std::filesystem::remove(data / "device-id", ignored);
        std::filesystem::remove(data, ignored);
    }};
    host::ensure_protected_directory(data);
    const auto id = host::host_device_id_in(data);
    RWN_CHECK(host::parse_host_device_id(ascii_bytes(id)) == id);
    RWN_CHECK(host::host_device_id_in(data) == id);
    const auto file = read_security(data / "device-id");
    require_system_and_administrators_only(file.get(), false);
    require_owner_system_or_administrators(file.get());
    {
        std::ofstream corrupt(data / "device-id", std::ios::binary | std::ios::trunc);
        corrupt << "not a device id";
    }
    RWN_CHECK(runtime_error_message([&] { static_cast<void>(host::host_device_id_in(data)); })
                  .find("malformed") != std::string::npos);
    {
        std::ifstream kept(data / "device-id", std::ios::binary);
        const std::string content{std::istreambuf_iterator<char>(kept), {}};
        RWN_CHECK(content == "not a device id");
    }

    // Machine-scope key: machine flag, never exportable, separate from user keys.
    rwn::core::enrollment::KeyReference reference{rwn::core::enrollment::KeyPurpose::server, {}};
    rwn::platform::enrollment::secure_random(reference.id);
    auto keys = rwn::platform::windows::enrollment_key_store(EnrollmentScope::machine);
    RWN_CHECK(keys->open(reference) == nullptr);
    auto key = keys->create_new(reference);
    const auto public_key = key->public_key();
    const ScopeExit remove_key{[&] {
        try { static_cast<void>(keys->remove_if_matches(reference, public_key)); } catch (...) {}
    }};
    const auto provider = rwn::platform::windows::enrollment_key_provider(reference, EnrollmentScope::machine);
    // Never the TPM: Windows would refuse every connection to this computer.
    RWN_CHECK(provider == MS_KEY_STORAGE_PROVIDER);
    {
        NCRYPT_PROV_HANDLE storage{};
        RWN_CHECK(NCryptOpenStorageProvider(&storage, provider.c_str(), 0) == ERROR_SUCCESS);
        const auto label = rwn::core::enrollment::key_reference_name(reference);
        const std::wstring name(label.begin(), label.end());
        NCRYPT_KEY_HANDLE native{};
        const auto opened = NCryptOpenKey(storage, &native, name.c_str(), 0,
                                          NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
        DWORD type{}, policy{}, size{};
        const bool typed = opened == ERROR_SUCCESS &&
            NCryptGetProperty(native, NCRYPT_KEY_TYPE_PROPERTY, reinterpret_cast<PBYTE>(&type), sizeof(type), &size, 0) == ERROR_SUCCESS;
        const bool exported = opened == ERROR_SUCCESS &&
            NCryptGetProperty(native, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&policy), sizeof(policy), &size, 0) == ERROR_SUCCESS;
        if (native) NCryptFreeObject(native);
        NCryptFreeObject(storage);
        RWN_CHECK(typed && (type & NCRYPT_MACHINE_KEY_FLAG) != 0);
        RWN_CHECK(exported && policy == 0);
    }
    // Windows serves with it: a certificate of this computer on this key, from
    // a machine-scope authority (whose key may be in the TPM).
    {
        namespace e = rwn::core::enrollment;
        using namespace std::chrono;
        e::KeyReference issuing{e::KeyPurpose::authority, {}};
        rwn::platform::enrollment::secure_random(issuing.id);
        const auto authority = keys->create_new(issuing);
        const auto authority_key = authority->public_key();
        const ScopeExit remove_authority{[&] {
            try { static_cast<void>(keys->remove_if_matches(issuing, authority_key)); } catch (...) {}
        }};
        const auto serial = [] {
            e::Serial value{};
            rwn::platform::enrollment::secure_random(value);
            value[0] = (value[0] & std::byte{0x7f}) | std::byte{0x01};
            return value;
        };
        const auto now = floor<seconds>(system_clock::now());
        const e::Validity valid{now - minutes{5}, now + days{2}};
        const e::AlternativeName loopback{{std::byte{127}, std::byte{0}, std::byte{0}, std::byte{1}}, {}};
        const auto der = e::leaf_certificate(*authority, serial(), public_key, e::Role::server, valid, valid,
                                             std::span{&loopback, 1});
        const auto label = e::key_reference_name(reference);
        std::wstring container(label.begin(), label.end());
        auto storage = provider;
        CRYPT_KEY_PROV_INFO place{};
        place.pwszContainerName = container.data();
        place.pwszProvName = storage.data();
        place.dwFlags = CRYPT_MACHINE_KEYSET;
        const HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"MY");
        PCCERT_CONTEXT installed{};
        const auto local = CertCreateCertificateContext(X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()),
                                                        static_cast<DWORD>(der.size()));
        const bool added = store && local && CertSetCertificateContextProperty(local, CERT_KEY_PROV_INFO_PROP_ID, 0, &place) &&
            CertAddCertificateContextToStore(store, local, CERT_STORE_ADD_NEW, &installed);
        const ScopeExit remove_certificate{[&] {
            if (installed) CertDeleteCertificateFromStore(installed);  // frees it
            if (local) CertFreeCertificateContext(local);
            if (store) CertCloseStore(store, 0);
        }};
        RWN_CHECK(added);
        rwn::platform::windows::SchannelDesktopServerOptions host_options{
            .root_der = e::root_certificate(*authority, serial(), valid),
            .crl_der = e::revocation_list(*authority, 1, {valid.before, now + hours{20}}, valid, {}),
            .certificate_in_machine_store = true};
        DWORD hash_size = static_cast<DWORD>(host_options.server_certificate_sha1.size());
        RWN_CHECK(CertGetCertificateContextProperty(installed, CERT_SHA1_HASH_PROP_ID,
                                                    host_options.server_certificate_sha1.data(), &hash_size));
        rwn::platform::windows::check_desktop_server_credentials(host_options);
    }
    RWN_CHECK(rwn::platform::windows::enrollment_key_store()->open(reference) == nullptr);
    auto reopened = keys->open(reference);
    RWN_CHECK(reopened && reopened->public_key() == public_key);
    const std::array message{std::byte{'L'}, std::byte{'P'}, std::byte{'H'}, std::byte{'1'}};
    RWN_CHECK(rwn::platform::windows::enrollment_pairing_verifier()->verify(
        public_key, message, reopened->sign_sha256(message)));
    reopened.reset();
    key.reset();
    RWN_CHECK(keys->remove_if_matches(reference, public_key));
    RWN_CHECK(keys->open(reference) == nullptr);
}
#endif

[[nodiscard]] std::vector<std::byte> bytes_from_hex(
    const std::string_view value) {
    RWN_CHECK(value.size() % 2U == 0U);
    const auto nibble = [](const char character) -> std::uint8_t {
        if (character >= '0' && character <= '9') {
            return static_cast<std::uint8_t>(character - '0');
        }
        if (character >= 'a' && character <= 'f') {
            return static_cast<std::uint8_t>(character - 'a' + 10);
        }
        if (character >= 'A' && character <= 'F') {
            return static_cast<std::uint8_t>(character - 'A' + 10);
        }
        throw std::invalid_argument("test hex character is invalid");
    };
    std::vector<std::byte> result(value.size() / 2U);
    for (std::size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(
            (nibble(value[index * 2U]) << 4U) |
            nibble(value[index * 2U + 1U]));
    }
    return result;
}

class DeterministicOpusCodec final : public rwn::audio::OpusCodec {
public:
    std::vector<std::byte> encode(const rwn::audio::PcmFrame& frame) override {
        rwn::audio::validate_pcm_frame(frame);
        return {std::byte{0x4f}, std::byte{0x50}, std::byte{0x55}, std::byte{0x53}};
    }
    rwn::audio::PcmFrame decode(const rwn::audio::AudioPacket& packet) override {
        ++decoded;
        return frame(packet.samples_per_channel, 1);
    }
    rwn::audio::PcmFrame conceal_loss(
        const std::uint16_t samples_per_channel) override {
        ++concealed;
        return frame(samples_per_channel, 0);
    }
    static rwn::audio::PcmFrame frame(
        const std::uint16_t samples, const std::int16_t value) {
        return {
            .sample_rate = rwn::audio::opus_sample_rate,
            .channels = rwn::audio::opus_channels,
            .samples_per_channel = samples,
            .interleaved_samples = std::vector<std::int16_t>(
                static_cast<std::size_t>(rwn::audio::opus_channels) * samples,
                value),
        };
    }
    int decoded{};
    int concealed{};
};

class SingleFrameAudioCapture final : public rwn::audio::AudioCaptureBackend {
public:
    std::optional<rwn::audio::CapturedPcmFrame> next;
    std::optional<rwn::audio::CapturedPcmFrame> capture(
        const std::chrono::milliseconds timeout) override {
        last_timeout = timeout;
        auto result = std::move(next);
        next.reset();
        return result;
    }
    std::chrono::milliseconds last_timeout{};
};

class RecordingAudioPlayback final : public rwn::audio::AudioPlaybackBackend {
public:
    void play(
        const rwn::audio::PcmFrame& frame,
        const std::chrono::milliseconds timeout) override {
        frames.push_back(frame);
        last_timeout = timeout;
    }
    std::vector<rwn::audio::PcmFrame> frames;
    std::chrono::milliseconds last_timeout{};
};

class BoundUpdateSignatureVerifier final
    : public rwn::core::UpdateSignatureVerifier {
public:
    bool verify(
        const std::span<const std::byte> payload,
        const std::span<const std::byte> signature) const override {
        called = true;
        const std::string text(
            reinterpret_cast<const char*>(payload.data()), payload.size());
        return text.find("version=0.1.0\n") != std::string::npos &&
               signature.size() == 64 &&
               std::ranges::all_of(signature, [](const std::byte value) {
                   return value == std::byte{0x11};
               });
    }
    mutable bool called{};
};

class RecordingInputBackend final : public rwn::desktop::InputBackend {
public:
    void raw_key(const std::uint32_t hid_usage, const bool pressed) override {
        keys.emplace_back(hid_usage, pressed);
    }
    void text_commit(const std::string_view utf8) override {
        texts.emplace_back(utf8);
    }
    void pointer_move(
        const std::uint16_t normalized_x,
        const std::uint16_t normalized_y) override {
        moves.emplace_back(normalized_x, normalized_y);
    }
    void pointer_button(const std::uint8_t button, const bool pressed) override {
        buttons.emplace_back(button, pressed);
    }
    void pointer_wheel(const std::int32_t delta, const bool horizontal) override {
        wheels.emplace_back(delta, horizontal);
    }

    std::vector<std::pair<std::uint32_t, bool>> keys;
    std::vector<std::string> texts;
    std::vector<std::pair<std::uint16_t, std::uint16_t>> moves;
    std::vector<std::pair<std::uint8_t, bool>> buttons;
    std::vector<std::pair<std::int32_t, bool>> wheels;
};

struct RecordedStream {
    rwn::transport::StreamPurpose purpose{};
    std::vector<std::vector<std::byte>> writes;
};

class RecordingStream final : public rwn::transport::ReliableStream {
public:
    explicit RecordingStream(std::shared_ptr<RecordedStream> state)
        : state_(std::move(state)) {}
    void write(const std::span<const std::byte> data) override {
        state_->writes.emplace_back(data.begin(), data.end());
    }
    std::vector<std::byte> read() override { return {}; }

private:
    std::shared_ptr<RecordedStream> state_;
};

class RecordingTransport final : public rwn::transport::DuplexTransport {
public:
    std::unique_ptr<rwn::transport::ReliableStream> open_stream(
        const rwn::transport::StreamPurpose purpose) override {
        auto state = std::make_shared<RecordedStream>();
        state->purpose = purpose;
        streams.push_back(state);
        return std::make_unique<RecordingStream>(std::move(state));
    }
    void send_datagram(
        const rwn::transport::DatagramChannel channel,
        const std::span<const std::byte> data) override {
        datagrams.emplace_back(channel, std::vector<std::byte>(data.begin(), data.end()));
    }
    rwn::transport::AcceptedStream accept_stream(
        std::chrono::milliseconds) override {
        auto state = std::make_shared<RecordedStream>();
        state->purpose = rwn::transport::StreamPurpose::command;
        accepted_streams.push_back(state);
        return {
            .purpose = state->purpose,
            .stream = std::make_unique<RecordingStream>(std::move(state)),
        };
    }
    rwn::transport::ReceivedDatagram receive_datagram(
        std::chrono::milliseconds) override {
        return {
            .channel = rwn::transport::DatagramChannel::video,
            .payload = {std::byte{5}, std::byte{6}},
        };
    }

    std::vector<std::shared_ptr<RecordedStream>> streams;
    std::vector<std::shared_ptr<RecordedStream>> accepted_streams;
    std::vector<std::pair<rwn::transport::DatagramChannel,
                          std::vector<std::byte>>> datagrams;
};

class ScriptedTransportConnector final
    : public rwn::transport::TransportConnector {
public:
    std::unique_ptr<rwn::transport::Transport> connect(
        const rwn::transport::TransportMode mode,
        const rwn::transport::TransportEndpoint& endpoint,
        const rwn::transport::QuicTransportSettings&) override {
        attempts.push_back(mode);
        endpoints.push_back(endpoint);
        if (mode == rwn::transport::TransportMode::quic &&
            primary_failures_remaining != 0) {
            --primary_failures_remaining;
            throw std::runtime_error("scripted primary failure");
        }
        auto result = std::make_unique<RecordingTransport>();
        last_connection = result.get();
        return result;
    }
    bool migrate(
        rwn::transport::Transport&,
        const rwn::transport::TransportEndpoint& endpoint) override {
        migrations.push_back(endpoint);
        return migration_succeeds;
    }

    std::size_t primary_failures_remaining{};
    bool migration_succeeds{true};
    RecordingTransport* last_connection{};
    std::vector<rwn::transport::TransportMode> attempts;
    std::vector<rwn::transport::TransportEndpoint> endpoints;
    std::vector<rwn::transport::TransportEndpoint> migrations;
};

[[nodiscard]] rwn::transport::EncryptedPlaneEvidence fallback_evidence(
    const rwn::transport::EncryptedPlaneProtocol protocol) {
    rwn::transport::EncryptedPlaneEvidence result{
        .protocol = protocol,
        .chain_validated = true,
        .revocation_checked = true,
    };
    result.peer_certificate_sha256.fill(0x31);
    result.channel_binding.fill(0x42);
    return result;
}

class RecordingFallbackReliablePlane final
    : public rwn::transport::FallbackReliablePlane {
public:
    RecordingFallbackReliablePlane()
        : evidence_(fallback_evidence(
              rwn::transport::EncryptedPlaneProtocol::tls13)) {}

    const rwn::transport::EncryptedPlaneEvidence& evidence() const override {
        return evidence_;
    }
    std::unique_ptr<rwn::transport::ReliableStream> open_stream(
        const rwn::transport::StreamPurpose purpose) override {
        auto state = std::make_shared<RecordedStream>();
        state->purpose = purpose;
        opened.push_back(state);
        return std::make_unique<RecordingStream>(std::move(state));
    }
    rwn::transport::AcceptedStream accept_stream(
        const std::chrono::milliseconds timeout) override {
        last_accept_timeout = timeout;
        auto state = std::make_shared<RecordedStream>();
        state->purpose = rwn::transport::StreamPurpose::command;
        accepted.push_back(state);
        return {
            .purpose = state->purpose,
            .stream = std::make_unique<RecordingStream>(std::move(state)),
        };
    }

    rwn::transport::EncryptedPlaneEvidence evidence_;
    std::vector<std::shared_ptr<RecordedStream>> opened;
    std::vector<std::shared_ptr<RecordedStream>> accepted;
    std::chrono::milliseconds last_accept_timeout{};
};

class RecordingFallbackDatagramPlane final
    : public rwn::transport::FallbackDatagramPlane {
public:
    RecordingFallbackDatagramPlane()
        : evidence_(fallback_evidence(
              rwn::transport::EncryptedPlaneProtocol::dtls12)) {}

    const rwn::transport::EncryptedPlaneEvidence& evidence() const override {
        return evidence_;
    }
    void send_datagram(
        const rwn::transport::DatagramChannel channel,
        const std::span<const std::byte> data) override {
        sent.emplace_back(
            channel, std::vector<std::byte>(data.begin(), data.end()));
    }
    rwn::transport::ReceivedDatagram receive_datagram(
        const std::chrono::milliseconds timeout) override {
        last_receive_timeout = timeout;
        return {
            .channel = rwn::transport::DatagramChannel::video,
            .payload = {std::byte{0x51}, std::byte{0x52}},
        };
    }

    rwn::transport::EncryptedPlaneEvidence evidence_;
    std::vector<std::pair<rwn::transport::DatagramChannel,
                          std::vector<std::byte>>> sent;
    std::chrono::milliseconds last_receive_timeout{};
};

class RecordingFallbackProvider final
    : public rwn::transport::EncryptedFallbackProvider {
public:
    std::unique_ptr<rwn::transport::FallbackReliablePlane> connect_tls13(
        const rwn::transport::TransportEndpoint& endpoint,
        const rwn::transport::QuicTransportSettings&) override {
        ++tls_connections;
        last_tls_endpoint = endpoint;
        auto result = std::make_unique<RecordingFallbackReliablePlane>();
        reliable = result.get();
        return result;
    }
    std::unique_ptr<rwn::transport::FallbackDatagramPlane> connect_dtls12(
        const rwn::transport::TransportEndpoint& endpoint,
        const rwn::transport::QuicTransportSettings&) override {
        ++dtls_connections;
        last_dtls_endpoint = endpoint;
        auto result = std::make_unique<RecordingFallbackDatagramPlane>();
        datagrams = result.get();
        return result;
    }

    std::size_t tls_connections{};
    std::size_t dtls_connections{};
    rwn::transport::TransportEndpoint last_tls_endpoint;
    rwn::transport::TransportEndpoint last_dtls_endpoint;
    RecordingFallbackReliablePlane* reliable{};
    RecordingFallbackDatagramPlane* datagrams{};
};

[[nodiscard]] rwn::core::AuthorizationResult desktop_authorization() {
    return {
        .principal_matched = true,
        .workspace_allowed = true,
        .granted = {
            rwn::core::Capability::desktop_view,
            rwn::core::Capability::desktop_control,
            rwn::core::Capability::clipboard_read,
            rwn::core::Capability::clipboard_write},
        .denied = {},
    };
}

class RecordingTerminalBackend final : public rwn::core::TerminalBackend {
public:
    void open(
        const rwn::core::CommandSpec& command,
        const std::filesystem::path& resolved_working_directory,
        const rwn::core::TerminalSize size) override {
        opened = true;
        argv = command.argv;
        working_directory = resolved_working_directory;
        current_size = size;
    }
    void resize(const rwn::core::TerminalSize size) override {
        current_size = size;
    }
    std::size_t write(const std::span<const std::byte> bytes) override {
        input.insert(input.end(), bytes.begin(), bytes.end());
        return bytes.size();
    }
    std::vector<std::byte> read(const std::size_t maximum) override {
        const auto count = std::min(maximum, output.size());
        std::vector<std::byte> result(output.begin(), output.begin() +
            static_cast<std::ptrdiff_t>(count));
        output.erase(output.begin(), output.begin() +
            static_cast<std::ptrdiff_t>(count));
        return result;
    }
    void close() noexcept override { closed = true; }

    bool opened{};
    bool closed{};
    std::vector<std::string> argv;
    std::filesystem::path working_directory;
    rwn::core::TerminalSize current_size{};
    std::vector<std::byte> input;
    std::vector<std::byte> output;
};

std::span<const std::byte> bytes_of(const std::string_view value) {
    return std::as_bytes(std::span{value.data(), value.size()});
}

void envelope_round_trip_preserves_unknown_fields() {
    const rwn::protocol::Envelope original{
        .version = 1,
        .type = rwn::protocol::MessageType::capability_request,
        .correlation_id = "flow-001",
        .payload = {std::byte{0x10}, std::byte{0x20}},
        .unknown_fields = {{.tag = 900, .value = {std::byte{0xab}, std::byte{0xcd}}}},
    };
    RWN_CHECK(rwn::protocol::decode(rwn::protocol::encode(original)) == original);
}

void capability_request_is_policy_intersection() {
    using enum rwn::core::Capability;
    rwn::core::CapabilityRequest request;
    request.principal.id = "agent-a";
    request.principal.kind = rwn::core::PrincipalKind::agent;
    request.workspace = "game";
    request.requested = {workspace_read, build_submit, command_exec};
    const auto result = rwn::core::authorize(
        request, rwn::core::default_agent_policy("agent-a", "game"));
    RWN_CHECK(result.permits(workspace_read));
    RWN_CHECK(result.permits(build_submit));
    RWN_CHECK(!result.permits(command_exec));
    RWN_CHECK(result.denied.contains(command_exec));
}

void authenticated_authorized_session_opens_and_closes() {
    using enum rwn::core::Capability;
    rwn::core::CapabilityRequest request;
    request.principal.id = "device-a";
    request.principal.kind = rwn::core::PrincipalKind::device;
    request.workspace = "game";
    request.requested = {workspace_sync};
    const rwn::core::Policy policy{
        .principal_id = "device-a", .workspaces = {"game"}, .allowed = {workspace_sync}};

    rwn::core::Session session("session-1");
    RWN_CHECK(session.state() == rwn::core::SessionState::created);
    session.authenticate(true);
    RWN_CHECK(session.state() == rwn::core::SessionState::authenticated);
    session.open(rwn::core::authorize(request, policy));
    RWN_CHECK(session.state() == rwn::core::SessionState::open);
    session.close();
    RWN_CHECK(session.state() == rwn::core::SessionState::closed);
}

void unauthenticated_session_cannot_open() {
    rwn::core::Session session("session-2");
    const rwn::core::AuthorizationResult authorization{
        .principal_matched = true,
        .workspace_allowed = true,
        .granted = {rwn::core::Capability::workspace_read},
        .denied = {},
    };
    rwn::test::require_throws<std::logic_error>(
        [&] { session.open(authorization); }, "unauthenticated session open");
}

void paired_certificate_opens_and_renews_a_session() {
    using namespace std::chrono_literals;
    constexpr auto fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const auto now = rwn::core::WallClock::time_point{} + 100h;
    rwn::core::DeviceRegistry registry;
    rwn::core::PairingService pairing(registry);
    const auto challenge = pairing.begin(
        {.node_id = "mac-node", .node_name = "Mac node", .lan_endpoint = "192.168.1.8:4433", .fingerprint = fingerprint},
        "123456", now, 5min);
    const auto certificate = pairing.confirm(
        challenge, "123456", "windows-client", "Windows client", fingerprint, now, 24h);

    using enum rwn::core::Capability;
    rwn::core::CapabilityRequest request;
    request.principal.id = "windows-client";
    request.principal.kind = rwn::core::PrincipalKind::device;
    request.workspace = "game";
    request.requested = {workspace_sync};
    const rwn::core::Policy policy{.principal_id = "windows-client", .workspaces = {"game"}, .allowed = {workspace_sync}};
    rwn::core::Session session("paired-session");
    session.authenticate(certificate, registry, now);
    session.open(rwn::core::authorize(request, policy));
    session.renew(now + 1min, 15min);
    RWN_CHECK(session.active_at(now + 10min));

    rwn::core::AuditLog audit;
    audit.append({.occurred_at = now, .principal_id = "windows-client", .device_id = "windows-client",
                  .session_id = session.id(), .workspace_id = "game", .action = rwn::core::AuditAction::session_opened});
    RWN_CHECK(audit.for_session(session.id()).size() == 1);
}

void pairing_state_persists_and_revokes_atomically() {
    using namespace std::chrono_literals;
    const auto root = std::filesystem::temp_directory_path() /
        "rwn-flow-pairing-store";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root);
    rwn::test::TestDurableFileSystem filesystem;
    rwn::core::PairingStore store(root, "device.state", filesystem);
    const auto now = rwn::core::TimePoint{100h};
    const rwn::core::PairedDevice device{
        .id = "windows-client",
        .display_name = "Windows Client",
        .fingerprint =
            "0123456789abcdef0123456789abcdef"
            "0123456789abcdef0123456789abcdef",
        .certificate = {
            .device_id = "windows-client",
            .fingerprint =
                "0123456789abcdef0123456789abcdef"
                "0123456789abcdef0123456789abcdef",
            .serial = "client-serial-1",
            .not_before = now,
            .not_after = now + 24h,
        },
        .revoked = false,
    };
    RWN_CHECK(!store.exists());
    store.create(device);
    RWN_CHECK(store.exists());
    RWN_CHECK(store.load().id == device.id);
    RWN_CHECK(store.load().display_name == device.display_name);
    RWN_CHECK(!store.load().revoked);
    const auto revoked = store.revoke(device.id);
    RWN_CHECK(revoked.revoked);
    RWN_CHECK(store.load().revoked);
    RWN_CHECK(store.revoke(device.id).revoked);
    auto rotated = device;
    rotated.fingerprint =
        "abcdef0123456789abcdef0123456789"
        "abcdef0123456789abcdef0123456789";
    rotated.certificate.fingerprint = rotated.fingerprint;
    rotated.certificate.serial = "client-serial-2";
    store.replace_revoked(rotated);
    RWN_CHECK(!store.load().revoked);
    RWN_CHECK(store.load().fingerprint == rotated.fingerprint);
    std::filesystem::remove_all(root, ignored);
}

void pairing_control_binds_transport_identity_and_persists_device() {
    using namespace std::chrono_literals;
    constexpr auto client_fingerprint =
        "1234567890abcdef1234567890abcdef"
        "1234567890abcdef1234567890abcdef";
    constexpr auto node_fingerprint =
        "abcdef1234567890abcdef1234567890"
        "abcdef1234567890abcdef1234567890";
    const auto now = rwn::core::TimePoint{800h};
    const auto root = std::filesystem::temp_directory_path() /
        "rwn-flow-pairing-control";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root);
    rwn::test::TestDurableFileSystem filesystem;
    rwn::core::PairingStore store(root, "device.state", filesystem);
    const auto command = rwn::protocol::PairingConfirmCommand{
        .six_digit_code = "123456",
        .device_id = "windows-client",
        .display_name = "Windows Client",
        .certificate_sha256 = client_fingerprint,
    };
    RWN_CHECK(rwn::protocol::decode_pairing_confirm_command(
        rwn::protocol::encode_pairing_confirm_command(command)) == command);
    ControlTestStream server_stream;
    server_stream.reads.push_back(rwn::protocol::encode({
        .version = 1,
        .type = rwn::protocol::MessageType::pairing_confirm,
        .correlation_id = "pairing-windows-client",
        .payload = rwn::protocol::encode_pairing_confirm_command(command),
        .unknown_fields = {},
    }));
    rwn::node::NodePairingService service({
        .id = "challenge-1",
        .node = {
            .node_id = "mac-node",
            .node_name = "Mac Node",
            .lan_endpoint = "mac-node.local:4433",
            .fingerprint = node_fingerprint,
        },
        .six_digit_code = "123456",
        .expires_at = now + 5min,
    }, "windows-client", store, 24h);
    const auto served = service.serve_confirmation(
        server_stream,
        {.certificate_sha256 =
             rwn::transport::parse_apple_network_sha256_fingerprint(
                 client_fingerprint),
         .tls_1_3_negotiated = true,
         .certificate_chain_valid = true,
         .revocation_checked = true},
        now);
    RWN_CHECK(served.command == command);
    RWN_CHECK(served.reply.accepted);
    RWN_CHECK(store.load().fingerprint == client_fingerprint);
    ControlTestStream client_stream;
    client_stream.reads = server_stream.writes;
    RWN_CHECK(rwn::client::confirm_remote_pairing(client_stream, command) ==
              served.reply);
    RWN_CHECK(rwn::protocol::decode(client_stream.writes.front()).type ==
              rwn::protocol::MessageType::pairing_confirm);
    ControlTestStream replay;
    replay.reads = client_stream.writes;
    rwn::test::require_throws<std::invalid_argument>([&] {
        static_cast<void>(service.serve_confirmation(replay,
            {.certificate_sha256 = rwn::transport::parse_apple_network_sha256_fingerprint(client_fingerprint),
             .tls_1_3_negotiated = true, .certificate_chain_valid = true,
             .revocation_checked = true}, now));
    }, "successful pairing window must not be reusable");
    std::filesystem::remove_all(root, ignored);
}

void protocol_mutation_and_release_security_gates_pass_valid_corpora() {
    const auto first = rwn::protocol::run_envelope_mutation_gate(
        0x52574e2d763031ULL, 4096);
    const auto second = rwn::protocol::run_envelope_mutation_gate(
        0x52574e2d763031ULL, 4096);
    RWN_CHECK(first.passed);
    RWN_CHECK(first.accepted != 0);
    RWN_CHECK(first.rejected != 0);
    RWN_CHECK(first.corpus_fingerprint == second.corpus_fingerprint);
    RWN_CHECK(rwn::protocol::render_protocol_mutation_json(first).find(
                  "\"passed\": true") != std::string::npos);

    const auto archive = rwn::core::parse_archive_manifest(
        "directory\tApp\t0\t0\t0755\t-\n"
        "directory\tApp/bin\t0\t0\t0755\t-\n"
        "file\tApp/bin/node\t4096\t2048\t0755\t-\n"
        "file\tApp/README.md\t256\t128\t0644\t-\n"
        "symlink\tApp/current\t0\t0\t0777\tApp/bin/node\n");
    const auto archive_report =
        rwn::core::validate_archive_manifest(archive);
    RWN_CHECK(archive_report.passed);
    RWN_CHECK(archive_report.entries == 5);
    RWN_CHECK(archive_report.total_uncompressed_bytes == 4352);

    const std::string hash(64, 'a');
    const rwn::core::WorkspaceManifest repository{
        .workspace_id = "release-repository",
        .revision = 42,
        .entries = {
            {.path = "README.md", .kind = rwn::core::WorkspaceEntryKind::file,
             .size = 256, .content_hash = hash, .mode = 0644,
             .symlink_target = {}},
            {.path = "src", .kind = rwn::core::WorkspaceEntryKind::directory,
             .size = 0, .content_hash = {}, .mode = 0755,
             .symlink_target = {}},
            {.path = "src/main-link", .kind = rwn::core::WorkspaceEntryKind::symlink,
             .size = 0, .content_hash = {}, .mode = 0777,
             .symlink_target = "src/main.cpp"},
            {.path = "src/main.cpp", .kind = rwn::core::WorkspaceEntryKind::file,
             .size = 4096, .content_hash = hash, .mode = 0644,
             .symlink_target = {}},
        },
    };
    const auto repository_report =
        rwn::core::validate_repository_release(repository);
    RWN_CHECK(repository_report.passed);
    RWN_CHECK(repository_report.total_uncompressed_bytes == 4352);
    RWN_CHECK(rwn::core::render_release_security_json(repository_report).find(
                  "\"gate\": \"repository_manifest\"") !=
              std::string::npos);
}

void release_compatibility_and_signed_update_bind_real_package() {
    const auto policy = rwn::core::load_release_compatibility(
        std::filesystem::path(RWN_SOURCE_DIR) /
        "config/version-compatibility.toml");
    RWN_CHECK(policy.product_version ==
              rwn::core::parse_semantic_version("0.1.0"));
    RWN_CHECK(rwn::core::peer_is_compatible(
        policy, rwn::core::parse_semantic_version("0.1.42"), 1, 1));
    RWN_CHECK(!rwn::core::peer_is_compatible(
        policy, rwn::core::parse_semantic_version("0.2.0"), 1, 1));
    RWN_CHECK(rwn::core::state_schema_is_readable(policy, 1));

    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-update-verification-unit";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root);
    const auto package = root / "release.zip";
    {
        std::ofstream output(package, std::ios::binary);
        output << "verified release package bytes\n";
    }
    const rwn::core::UpdateManifest manifest{
        .version = rwn::core::parse_semantic_version("0.1.0"),
        .minimum_installed_version =
            rwn::core::parse_semantic_version("0.0.1"),
        .platform = "windows",
        .architecture = "amd64",
        .package_sha256 = rwn::core::sha256_file(package),
        .package_size = std::filesystem::file_size(package),
        .state_schema = 1,
        .package_schema = 1,
        .signature_algorithm = "ecdsa-p256-sha256",
        .signature_hex = std::string(128, '1'),
    };
    BoundUpdateSignatureVerifier verifier;
    const auto verified = rwn::core::verify_update_candidate(
        manifest, rwn::core::parse_semantic_version("0.0.1"), policy,
        "windows", "amd64", package, verifier);
    RWN_CHECK(verifier.called);
    RWN_CHECK(verified.package_path() ==
              std::filesystem::weakly_canonical(package));
    RWN_CHECK(rwn::core::canonical_update_payload(manifest).find(
                  "package_sha256=" + manifest.package_sha256) !=
              std::string::npos);
    std::filesystem::remove_all(root, ignored);
}

#if defined(RWN_TEST_WINDOWS_PLATFORM)
void windows_raw_keyboard_maps_full_standard_layout() {
    const auto map = [](const std::uint16_t make_code,
                        const std::uint16_t flags,
                        const std::uint16_t virtual_key) {
        return rwn::platform::windows::
            map_windows_raw_keyboard_to_hid_usage(
                make_code, flags, virtual_key);
    };
    RWN_CHECK(map(0x1e, 0, 'A') == 0x04U);
    RWN_CHECK(map(0x0c, 0, VK_OEM_MINUS) == 0x2dU);
    RWN_CHECK(map(0x2b, 0, VK_OEM_5) == 0x31U);
    RWN_CHECK(map(0x1c, 0, VK_RETURN) == 0x28U);
    RWN_CHECK(map(0x1c, RI_KEY_E0, VK_RETURN) == 0x58U);
    RWN_CHECK(map(0x1d, 0, VK_CONTROL) == 0xe0U);
    RWN_CHECK(map(0x1d, RI_KEY_E0, VK_CONTROL) == 0xe4U);
    RWN_CHECK(map(0x36, 0, VK_SHIFT) == 0xe5U);
    RWN_CHECK(map(0x48, 0, VK_UP) == 0x60U);
    RWN_CHECK(map(0x48, RI_KEY_E0, VK_UP) == 0x52U);
    RWN_CHECK(map(0x3b, 0, VK_F1) == 0x3aU);
    RWN_CHECK(map(0, 0, VK_F20) == 0x6fU);
    RWN_CHECK(!map(0, 0, VK_F21));
    RWN_CHECK(map(0, 0, VK_VOLUME_UP) == 0x80U);
    RWN_CHECK(!map(0, 0, 0xffU));

    using rwn::platform::windows::make_windows_raw_key_input;
    const auto check_key = [](std::uint32_t usage, WORD virtual_key, DWORD flags = 0) {
        const auto down = make_windows_raw_key_input(usage, true);
        const auto up = make_windows_raw_key_input(usage, false);
        RWN_CHECK(down && up);
        RWN_CHECK(down->wVk == virtual_key && up->wVk == virtual_key);
        RWN_CHECK(down->dwFlags == flags);
        RWN_CHECK(up->dwFlags == (flags | KEYEVENTF_KEYUP));
    };
    check_key(*map(0x0c, 0, VK_OEM_MINUS), VK_OEM_MINUS);
    check_key(0x31, VK_OEM_5);
    check_key(0x6f, VK_F20);
    check_key(0x4c, VK_DELETE, KEYEVENTF_EXTENDEDKEY);
    check_key(0xe4, VK_RCONTROL, KEYEVENTF_EXTENDEDKEY);
    check_key(0xe5, VK_RSHIFT);
    check_key(0x60, VK_NUMPAD8);
    check_key(0x54, VK_DIVIDE, KEYEVENTF_EXTENDEDKEY);
    check_key(0x80, VK_VOLUME_UP, KEYEVENTF_EXTENDEDKEY);
    check_key(0x28, VK_RETURN);
    check_key(0x58, 0, KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY);
    RWN_CHECK(make_windows_raw_key_input(0x58, true)->wScan == 0x1c);
    RWN_CHECK(make_windows_raw_key_input(0x58, false)->wScan == 0x1c);
    RWN_CHECK(!make_windows_raw_key_input(0, true));
    RWN_CHECK(!make_windows_raw_key_input(0xffff, false));
    for (std::uint16_t vk = 1; vk < 0xffU; ++vk) {
        for (const auto flags : {std::uint16_t{0}, std::uint16_t{RI_KEY_E0}}) {
            if (const auto usage = map(0, flags, vk)) {
                RWN_CHECK(make_windows_raw_key_input(*usage, true).has_value());
                RWN_CHECK(make_windows_raw_key_input(*usage, false).has_value());
            }
        }
    }
}

void windows_cng_verifies_rfc6979_p256_signature() {
    const auto public_key = bytes_from_hex(
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    const auto signature = bytes_from_hex(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
    const std::string payload = "sample";
    rwn::platform::windows::CngEcdsaP256UpdateVerifier verifier(public_key);
    RWN_CHECK(verifier.verify(std::as_bytes(std::span{payload}), signature));
    const auto der = rwn::core::ecdsa_p256_signature_der(signature);
    RWN_CHECK(der.size() == 72);
    RWN_CHECK(der.at(0) == std::byte{0x30});
    RWN_CHECK(der.at(1) == std::byte{0x46});
    RWN_CHECK(der.at(2) == std::byte{0x02});
    RWN_CHECK(der.at(3) == std::byte{0x21});
    RWN_CHECK(der.at(4) == std::byte{0x00});
    RWN_CHECK(der.at(5) == std::byte{0xef});

    auto tampered = signature;
    tampered.front() ^= std::byte{1};
    RWN_CHECK(!verifier.verify(
        std::as_bytes(std::span{payload}), tampered));
}
#endif

void preview_frames_scale_and_header_round_trip() {
    rwn::desktop::RawFrame source{
        .frame_id = 7,
        .captured_at_us = 9000,
        .width = 4,
        .height = 2,
        .row_stride = 16,
        .bgra = std::vector<std::byte>(32),
    };
    for (std::size_t index = 0; index < source.bgra.size(); ++index) {
        source.bgra.at(index) = static_cast<std::byte>(index);
    }
    const auto scaled = rwn::desktop::fit_preview_frame(source, 2, 2);
    RWN_CHECK(scaled.width == 2);
    RWN_CHECK(scaled.height == 1);
    RWN_CHECK(scaled.row_stride == 8);
    RWN_CHECK(scaled.bgra.size() == 8);
    RWN_CHECK(scaled.bgra.at(0) == source.bgra.at(0));
    RWN_CHECK(scaled.bgra.at(4) == source.bgra.at(8));

    const rwn::desktop::PreviewFrameHeader header{
        .frame_id = scaled.frame_id,
        .captured_at_us = scaled.captured_at_us,
        .width = scaled.width,
        .height = scaled.height,
        .payload_size = static_cast<std::uint32_t>(scaled.bgra.size()),
    };
    const auto wire = rwn::desktop::encode_preview_frame_header(header);
    RWN_CHECK(wire.size() == rwn::desktop::preview_frame_header_size);
    RWN_CHECK(rwn::desktop::decode_preview_frame_header(wire) == header);

    const rwn::desktop::EncodedPreviewFrameHeader encoded_header{
        .frame_id = 8,
        .captured_at_us = 9100,
        .width = 1920,
        .height = 1080,
        .payload_size = 48'000,
        .keyframe = true,
    };
    const auto encoded_wire =
        rwn::desktop::encode_encoded_preview_frame_header(encoded_header);
    RWN_CHECK(
        encoded_wire.size() ==
        rwn::desktop::encoded_preview_frame_header_size);
    RWN_CHECK(
        rwn::desktop::decode_encoded_preview_frame_header(encoded_wire) ==
        encoded_header);

    const rwn::desktop::VisualH264AccessUnit access_unit{
        .width = 1280,
        .height = 720,
        .encoded = std::vector<std::byte>(128, std::byte{0x65}),
    };
    const auto access_payload =
        rwn::desktop::encode_visual_h264_access_unit(access_unit);
    const rwn::desktop::VisualMessageHeader visual_header{
        .type = rwn::desktop::VisualMessageType::h264_access_unit,
        .flags = rwn::desktop::visual_flag_frame_final |
                 rwn::desktop::visual_flag_keyframe,
        .payload_size = static_cast<std::uint32_t>(access_payload.size()),
        .session_generation = 44,
        .representation_epoch = 1,
        .visual_sequence = 1,
        .frame_id = 9,
        .captured_at_us = 9200,
    };
    const auto visual_wire =
        rwn::desktop::encode_visual_message_header(visual_header);
    RWN_CHECK(
        visual_wire.size() == rwn::desktop::visual_message_header_size);
    RWN_CHECK(
        rwn::desktop::decode_visual_message_header(visual_wire) ==
        visual_header);
    rwn::desktop::validate_visual_message_payload(
        visual_header, access_payload);
    RWN_CHECK(
        rwn::desktop::decode_visual_h264_access_unit(access_payload) ==
        access_unit);

    const rwn::desktop::VisualCursorPosition cursor{
        .x = 640,
        .y = 360,
        .visible = true,
        .shape_id = 7,
    };
    const auto cursor_payload =
        rwn::desktop::encode_visual_cursor_position(cursor);
    const rwn::desktop::VisualMessageHeader cursor_header{
        .type = rwn::desktop::VisualMessageType::cursor_position,
        .payload_size = static_cast<std::uint32_t>(cursor_payload.size()),
        .session_generation = 44,
        .representation_epoch = 1,
        .visual_sequence = 2,
        .captured_at_us = 9250,
    };
    rwn::desktop::validate_visual_message_payload(
        cursor_header, cursor_payload);
    RWN_CHECK(
        rwn::desktop::decode_visual_cursor_position(cursor_payload) == cursor);

    const rwn::desktop::VisualCursorShape cursor_shape{
        .shape_id = 9,
        .width = 2,
        .height = 2,
        .hotspot_x = 1,
        .hotspot_y = 1,
        .bgra = std::vector<std::byte>(16, std::byte{0x7f}),
    };
    const auto cursor_shape_payload =
        rwn::desktop::encode_visual_cursor_shape(cursor_shape);
    const rwn::desktop::VisualMessageHeader cursor_shape_header{
        .type = rwn::desktop::VisualMessageType::cursor_shape,
        .payload_size = static_cast<std::uint32_t>(
            cursor_shape_payload.size()),
        .session_generation = 44,
        .representation_epoch = 1,
        .visual_sequence = 3,
        .captured_at_us = 9260,
    };
    rwn::desktop::validate_visual_message_payload(
        cursor_shape_header, cursor_shape_payload);
    RWN_CHECK(rwn::desktop::decode_visual_cursor_shape(
                  cursor_shape_payload) == cursor_shape);

    rwn::desktop::VisualSequenceTracker sequence;
    RWN_CHECK(
        sequence.receive(visual_header) ==
        rwn::desktop::VisualSequenceResult::new_generation);
    RWN_CHECK(
        sequence.receive(cursor_header) ==
        rwn::desktop::VisualSequenceResult::accepted);
    auto skipped = cursor_header;
    skipped.visual_sequence = 4;
    RWN_CHECK(
        sequence.receive(skipped) ==
        rwn::desktop::VisualSequenceResult::gap);
}

void media_frames_fragment_reassemble_and_drop_stale_frames() {
    rwn::desktop::VideoFrame source{
        .frame_id = 1,
        .captured_at_us = 1000,
        .width = 1920,
        .height = 1080,
        .codec = rwn::desktop::VideoCodec::h264,
        .keyframe = true,
        .encoded = std::vector<std::byte>(3000, std::byte{0x5a}),
    };
    const auto fragments = rwn::desktop::fragment_frame(source);
    RWN_CHECK(fragments.size() == 3);
    for (const auto& fragment : fragments) {
        const auto wire = rwn::desktop::encode_video_fragment(fragment);
        RWN_CHECK(wire.size() <= rwn::desktop::maximum_media_datagram_size);
        RWN_CHECK(rwn::desktop::decode_video_fragment(wire).payload == fragment.payload);
    }

    rwn::desktop::FrameReassembler reassembler;
    RWN_CHECK(!reassembler.receive(fragments.at(2)));
    RWN_CHECK(!reassembler.receive(fragments.at(0)));
    const auto complete = reassembler.receive(fragments.at(1));
    RWN_CHECK(complete.has_value());
    RWN_CHECK(complete->encoded == source.encoded);
    RWN_CHECK(!reassembler.keyframe_required());
    RWN_CHECK(!reassembler.receive(fragments.front()));

    reassembler.notify_loss();
    auto delta = source;
    delta.frame_id = 2;
    delta.keyframe = false;
    RWN_CHECK(!reassembler.receive(rwn::desktop::fragment_frame(delta).front()));
    RWN_CHECK(reassembler.keyframe_required());
    source.frame_id = 3;
    const auto recovery = rwn::desktop::fragment_frame(source);
    std::optional<rwn::desktop::VideoFrame> recovered;
    for (const auto& fragment : recovery) {
        recovered = reassembler.receive(fragment);
    }
    RWN_CHECK(recovered.has_value());

    rwn::desktop::LatestFrameQueue queue;
    source.frame_id = 10;
    queue.push(source);
    source.frame_id = 11;
    queue.push(source);
    RWN_CHECK(queue.dropped_frames() == 1);
    RWN_CHECK(queue.take()->frame_id == 11);
}

void audio_relay_reorders_packets_and_exposes_plc_telemetry() {
    using namespace std::chrono_literals;
    DeterministicOpusCodec codec;
    RecordingTransport transport;
    rwn::audio::AudioSender sender(transport, codec, desktop_authorization());
    const auto pcm = DeterministicOpusCodec::frame(
        rwn::audio::opus_frame_samples, 7);
    SingleFrameAudioCapture capture;
    capture.next = rwn::audio::CapturedPcmFrame{
        .frame = pcm, .captured_at_us = 1000};
    rwn::audio::AudioCaptureRelay capture_relay(capture, sender);
    RWN_CHECK(capture_relay.pump(250ms));
    RWN_CHECK(capture.last_timeout == 250ms);
    RWN_CHECK(!capture_relay.pump(250ms));
    sender.send(pcm, 21000);
    sender.send(pcm, 41000);
    RWN_CHECK(transport.datagrams.size() == 3);
    for (const auto& [channel, datagram] : transport.datagrams) {
        RWN_CHECK(channel == rwn::transport::DatagramChannel::audio);
        RWN_CHECK(datagram.size() <= rwn::audio::maximum_audio_datagram_size);
    }

    rwn::audio::AudioReceiver receiver(
        codec, desktop_authorization(), 2, 5);
    RecordingAudioPlayback playback;
    rwn::audio::AudioPlaybackRelay playback_relay(receiver, playback);
    RWN_CHECK(receiver.receive(transport.datagrams.at(1).second));
    RWN_CHECK(receiver.receive(transport.datagrams.at(0).second));
    RWN_CHECK(playback_relay.pump(false, 250ms));
    RWN_CHECK(playback_relay.pump(false, 250ms));
    RWN_CHECK(receiver.receive(transport.datagrams.at(2).second));
    RWN_CHECK(playback_relay.pump(false, 250ms));
    RWN_CHECK(playback.frames.size() == 3);
    RWN_CHECK(playback.frames.front().interleaved_samples.front() == 1);
    RWN_CHECK(playback.last_timeout == 250ms);

    const rwn::audio::AudioPacket packet4{
        .sequence = 4, .captured_at_us = 61000,
        .sample_rate = rwn::audio::opus_sample_rate,
        .channels = rwn::audio::opus_channels,
        .samples_per_channel = rwn::audio::opus_frame_samples,
        .opus = {std::byte{1}}};
    auto packet6 = packet4;
    packet6.sequence = 6;
    packet6.captured_at_us = 101000;
    RWN_CHECK(receiver.receive(rwn::audio::encode_packet(packet6)));
    RWN_CHECK(playback_relay.pump(true, 250ms));
    RWN_CHECK(playback.frames.back().interleaved_samples.front() == 0);
    RWN_CHECK(receiver.telemetry().plc_frames == 1);
    RWN_CHECK(codec.concealed == 1);
}

void audio_jitter_buffer_starts_at_target_and_rejects_duplicates() {
    auto packet = [](const std::uint64_t sequence) {
        return rwn::audio::AudioPacket{
            .sequence = sequence,
            .captured_at_us = sequence * 20000,
            .sample_rate = rwn::audio::opus_sample_rate,
            .channels = rwn::audio::opus_channels,
            .samples_per_channel = rwn::audio::opus_frame_samples,
            .opus = {std::byte{0x01}},
        };
    };
    rwn::audio::AudioJitterBuffer jitter(3, 5);
    RWN_CHECK(jitter.push(packet(11)));
    RWN_CHECK(jitter.push(packet(10)));
    RWN_CHECK(!jitter.pop());
    RWN_CHECK(!jitter.push(packet(10)));
    RWN_CHECK(jitter.push(packet(12)));
    RWN_CHECK(jitter.pop()->sequence == 10);
    RWN_CHECK(jitter.pop()->sequence == 11);
    RWN_CHECK(jitter.telemetry().duplicates == 1);
}

void resilient_transport_negotiates_migrates_and_falls_back() {
    using namespace std::chrono_literals;
    using enum rwn::transport::VideoFeature;
    const auto settings = rwn::transport::load_transport_settings(
        std::filesystem::path(RWN_SOURCE_DIR) / "config" /
        "transport.example.toml");
    RWN_CHECK(settings.alpn == "rwn/1");
    RWN_CHECK(settings.require_tls13);
    RWN_CHECK(settings.enable_datagrams);
    RWN_CHECK(settings.enable_connection_migration);
    RWN_CHECK(settings.enable_fallback);
    RWN_CHECK(settings.maximum_datagram_bytes == 1400);
    RWN_CHECK(settings.idle_timeout == 30s);
    RWN_CHECK(settings.keep_alive == 5s);
    RWN_CHECK(settings.primary_failures_before_fallback == 2);
    const auto negotiated = rwn::transport::negotiate_features(
        {.minimum_protocol_version = 1,
         .maximum_protocol_version = 3,
         .video_features = {h264, av1, resolution_4k, fps_120,
                            adaptive_bitrate},
         .maximum_width = 3840,
         .maximum_height = 2160,
         .maximum_frames_per_second = 120,
         .datagrams = true},
        {.minimum_protocol_version = 2,
         .maximum_protocol_version = 4,
         .video_features = {h264, hevc, adaptive_bitrate},
         .maximum_width = 2560,
         .maximum_height = 1440,
         .maximum_frames_per_second = 90,
         .datagrams = true});
    RWN_CHECK(negotiated.protocol_version == 3);
    const std::set expected_features{h264, adaptive_bitrate};
    RWN_CHECK(negotiated.video_features == expected_features);
    RWN_CHECK(negotiated.maximum_width == 1920);
    RWN_CHECK(negotiated.maximum_height == 1080);
    RWN_CHECK(negotiated.maximum_frames_per_second == 60);
    RWN_CHECK(negotiated.datagrams);

    const auto now = std::chrono::steady_clock::time_point{} + 1h;
    ScriptedTransportConnector connector;
    rwn::transport::ResilientTransport transport(
        connector, {.host = "mac-node.local", .port = 4433,
                    .path = rwn::transport::NetworkPath::lan},
        settings);
    transport.set_recovery_cursor({
        .session_id = "session-1",
        .workspace_id = "game",
        .workspace_revision = 42,
        .active_build_ids = {"build-42"},
        .audit_sequence = 9,
    });
    transport.connect(now);
    RWN_CHECK(transport.mode() == rwn::transport::TransportMode::quic);
    auto stream = transport.open_stream(
        rwn::transport::StreamPurpose::control);
    const std::array stream_bytes{std::byte{1}, std::byte{2}};
    stream->write(stream_bytes);
    const std::array datagram_bytes{std::byte{3}, std::byte{4}};
    transport.send_datagram(
        rwn::transport::DatagramChannel::audio,
        datagram_bytes);
    RWN_CHECK(connector.last_connection->streams.size() == 1);
    RWN_CHECK(connector.last_connection->datagrams.size() == 1);
    auto accepted = transport.accept_stream(1s);
    RWN_CHECK(accepted.purpose == rwn::transport::StreamPurpose::command);
    RWN_CHECK(accepted.stream != nullptr);
    const auto received = transport.receive_datagram(1s);
    RWN_CHECK(received.channel == rwn::transport::DatagramChannel::video);
    RWN_CHECK(received.payload ==
              std::vector<std::byte>({std::byte{5}, std::byte{6}}));
    RWN_CHECK(transport.telemetry().streams_accepted == 1);
    RWN_CHECK(transport.telemetry().datagrams_received == 1);
    RWN_CHECK(transport.telemetry().datagram_bytes_received == 2);
    transport.network_changed(
        {.host = "mac-node.vpn", .port = 4433,
         .path = rwn::transport::NetworkPath::vpn},
        now + 1s);
    RWN_CHECK(transport.state() ==
              rwn::transport::ConnectionState::ready);
    RWN_CHECK(transport.mode() == rwn::transport::TransportMode::quic);
    RWN_CHECK(transport.telemetry().migration_attempts == 1);
    RWN_CHECK(transport.telemetry().migration_failures == 0);
    RWN_CHECK(transport.recovery_cursor().workspace_revision == 42);
    RWN_CHECK(transport.recovery_cursor().active_build_ids ==
              std::vector<std::string>{"build-42"});

    ScriptedTransportConnector fallback_connector;
    fallback_connector.primary_failures_remaining = 2;
    rwn::transport::ResilientTransport fallback(
        fallback_connector,
        {.host = "mac-node.local", .port = 4433,
         .path = rwn::transport::NetworkPath::wifi},
        {.primary_failures_before_fallback = 2});
    fallback.set_recovery_cursor({
        .session_id = "session-2",
        .workspace_id = "game",
        .workspace_revision = 43,
        .active_build_ids = {"build-43"},
        .audit_sequence = 10,
    });
    rwn::test::require_throws<std::runtime_error>(
        [&] { fallback.connect(now + 2s); },
        "first QUIC failure before fallback threshold");
    fallback.connect(now + 3s);
    RWN_CHECK(fallback.mode() ==
              rwn::transport::TransportMode::tls_tcp_udp_fallback);
    RWN_CHECK(fallback.telemetry().primary_connection_failures == 2);
    RWN_CHECK(fallback.telemetry().fallback_connections == 1);
    RWN_CHECK(fallback.recovery_cursor().session_id == "session-2");
    fallback.network_changed(
        {.host = "mac-node.lan", .port = 4433,
         .path = rwn::transport::NetworkPath::lan},
        now + 4s);
    RWN_CHECK(fallback.mode() == rwn::transport::TransportMode::quic);
    RWN_CHECK(fallback.telemetry().reconnects == 1);
    RWN_CHECK(fallback.recovery_cursor().workspace_revision == 43);
    fallback.close(now + 5s);
    RWN_CHECK(fallback.state() ==
              rwn::transport::ConnectionState::closed);
}

void encrypted_fallback_binds_tls_and_dtls_to_one_peer() {
    using namespace std::chrono_literals;
    const rwn::transport::TransportEndpoint endpoint{
        .host = "mac-node.local",
        .port = 4433,
        .path = rwn::transport::NetworkPath::lan,
    };
    const rwn::transport::QuicTransportSettings settings{};
    RecordingFallbackProvider provider;
    rwn::transport::EncryptedFallbackConnector connector(provider);
    auto transport = connector.connect(
        rwn::transport::TransportMode::tls_tcp_udp_fallback,
        endpoint, settings);
    auto* duplex = dynamic_cast<rwn::transport::DuplexTransport*>(
        transport.get());
    RWN_CHECK(duplex != nullptr);
    RWN_CHECK(provider.tls_connections == 1);
    RWN_CHECK(provider.dtls_connections == 1);
    RWN_CHECK(provider.last_tls_endpoint.host == endpoint.host);
    RWN_CHECK(provider.last_dtls_endpoint.port == endpoint.port);

    auto stream = duplex->open_stream(
        rwn::transport::StreamPurpose::control);
    const std::array stream_payload{std::byte{0x21}, std::byte{0x22}};
    stream->write(stream_payload);
    RWN_CHECK(provider.reliable->opened.size() == 1);
    RWN_CHECK(provider.reliable->opened.front()->purpose ==
              rwn::transport::StreamPurpose::control);
    RWN_CHECK(provider.reliable->opened.front()->writes.front() ==
              std::vector<std::byte>(stream_payload.begin(),
                                     stream_payload.end()));

    const auto accepted = duplex->accept_stream(2s);
    RWN_CHECK(accepted.purpose ==
              rwn::transport::StreamPurpose::command);
    RWN_CHECK(accepted.stream != nullptr);
    RWN_CHECK(provider.reliable->last_accept_timeout == 2s);

    const std::array datagram_payload{
        std::byte{0x31}, std::byte{0x32}, std::byte{0x33}};
    duplex->send_datagram(
        rwn::transport::DatagramChannel::audio, datagram_payload);
    RWN_CHECK(provider.datagrams->sent.size() == 1);
    RWN_CHECK(provider.datagrams->sent.front().first ==
              rwn::transport::DatagramChannel::audio);
    const auto received = duplex->receive_datagram(3s);
    RWN_CHECK(received.channel ==
              rwn::transport::DatagramChannel::video);
    RWN_CHECK(received.payload == std::vector<std::byte>(
              {std::byte{0x51}, std::byte{0x52}}));
    RWN_CHECK(provider.datagrams->last_receive_timeout == 3s);

    ScriptedTransportConnector primary;
    RecordingFallbackProvider routed_provider;
    rwn::transport::EncryptedFallbackConnector routed_fallback(
        routed_provider);
    rwn::transport::RoutedTransportConnector routed(
        primary, routed_fallback);
    auto primary_transport = routed.connect(
        rwn::transport::TransportMode::quic, endpoint, settings);
    auto fallback_transport = routed.connect(
        rwn::transport::TransportMode::tls_tcp_udp_fallback,
        endpoint, settings);
    RWN_CHECK(primary.attempts ==
              std::vector<rwn::transport::TransportMode>{
                  rwn::transport::TransportMode::quic});
    RWN_CHECK(!routed.migrate(*fallback_transport, endpoint));
    RWN_CHECK(primary.migrations.empty());
    RWN_CHECK(routed.migrate(*primary_transport, endpoint));
    RWN_CHECK(primary.migrations.size() == 1);
}

void transport_verification_reports_impairment_and_correctness() {
    const std::string hash(64, 'a');
    const rwn::transport::CorrectnessEvidence evidence{
        .expected_sync_revision = 42,
        .observed_sync_revision = 42,
        .source_manifest_sha256 = hash,
        .mirror_manifest_sha256 = hash,
        .build_id = "build-42",
        .build_evidence_sha256 = std::string(64, 'b'),
        .build_exit_code = 0,
        .expected_artifact_sha256 = std::string(64, 'c'),
        .observed_artifact_sha256 = std::string(64, 'c'),
    };
    for (const std::string_view id : {
             "lan-baseline", "wifi-loss-reorder", "vpn-network-switch"}) {
        const auto scenario =
            rwn::transport::standard_impairment_scenario(id);
        const auto observations =
            rwn::transport::make_deterministic_observations(scenario);
        const auto report = rwn::transport::analyze_transport_verification(
            rwn::transport::VerificationMode::deterministic_model, scenario,
            evidence, observations);
        RWN_CHECK(report.scenario.id == id);
        RWN_CHECK(report.packets_sent == 10'000);
        RWN_CHECK(report.packets_delivered + report.packets_lost ==
                  report.packets_sent);
        RWN_CHECK(report.sync_correct);
        RWN_CHECK(report.build_correct);
        RWN_CHECK(report.migration_recovered);
        RWN_CHECK(report.passed);
        const auto json =
            rwn::transport::render_transport_verification_json(report);
        RWN_CHECK(json.find("\"mode\": \"deterministic_model\"") !=
                  std::string::npos);
        RWN_CHECK(json.find("\"build_evidence_sha256\"") !=
                  std::string::npos);
        RWN_CHECK(json.find("\"p95_latency_budget_us\"") !=
                  std::string::npos);
    }

    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-transport-report-unit";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root);
    const auto scenario =
        rwn::transport::standard_impairment_scenario("lan-baseline");
    const auto report = rwn::transport::analyze_transport_verification(
        rwn::transport::VerificationMode::deterministic_model, scenario,
        evidence, rwn::transport::make_deterministic_observations(scenario));
    const auto destination = root / "report.json";
    rwn::transport::write_transport_verification_report(destination, report);
    RWN_CHECK(std::filesystem::is_regular_file(destination));
    rwn::test::require_throws<std::invalid_argument>(
        [&] {
            rwn::transport::write_transport_verification_report(
                destination, report);
        },
        "immutable transport report");
    std::filesystem::remove_all(root, ignored);
}

void desktop_transport_routes_media_pointer_input_and_clipboard() {
    RecordingTransport transport;
    rwn::desktop::DesktopTransportSession session(
        transport, desktop_authorization());
    session.send_frame({
        .frame_id = 1,
        .captured_at_us = 100,
        .width = 1920,
        .height = 1080,
        .codec = rwn::desktop::VideoCodec::h264,
        .keyframe = true,
        .encoded = std::vector<std::byte>(2000, std::byte{0x01}),
    });
    session.request_keyframe({.after_frame_id = 1, .reason_code = "packet_loss"});
    session.send_input({
        .kind = rwn::desktop::InputKind::pointer_move,
        .sequence = 1,
        .occurred_at_us = 110,
        .value_a = 32767,
        .value_b = 32767,
        .text = {},
    });
    session.send_input({
        .kind = rwn::desktop::InputKind::pointer_button,
        .sequence = 2,
        .occurred_at_us = 120,
        .value_a = 1,
        .pressed = true,
        .text = {},
    });
    rwn::desktop::ClipboardSynchronizer clipboard("windows-client");
    const auto update = clipboard.make_update(
        "繁中 clipboard", 1, desktop_authorization());
    session.send_clipboard(update);

    RWN_CHECK(transport.datagrams.size() == 3);
    RWN_CHECK(transport.datagrams.at(0).first ==
              rwn::transport::DatagramChannel::video);
    RWN_CHECK(transport.datagrams.at(1).first ==
              rwn::transport::DatagramChannel::video);
    RWN_CHECK(transport.datagrams.at(2).first ==
              rwn::transport::DatagramChannel::pointer);
    RWN_CHECK(transport.streams.size() == 3);
    RWN_CHECK(transport.streams.at(0)->purpose ==
              rwn::transport::StreamPurpose::control);
    RWN_CHECK(rwn::desktop::decode_keyframe_request(
                  transport.streams.at(0)->writes.front()).reason_code ==
              "packet_loss");
    RWN_CHECK(transport.streams.at(1)->purpose ==
              rwn::transport::StreamPurpose::input);
    RWN_CHECK(rwn::desktop::decode_input_event(
                  transport.streams.at(1)->writes.front()).kind ==
              rwn::desktop::InputKind::pointer_button);
    RWN_CHECK(transport.streams.at(2)->purpose ==
              rwn::transport::StreamPurpose::clipboard);
    RWN_CHECK(rwn::desktop::decode_clipboard_update(
                  transport.streams.at(2)->writes.front()).utf8_text ==
              "繁中 clipboard");
}

void keyboard_state_reconciles_only_lost_releases() {
    using enum rwn::desktop::InputKind;
    RecordingInputBackend backend;
    rwn::desktop::InputReceiver receiver(backend);
    const auto authorization = desktop_authorization();
    // Viewer timestamps are a different clock; the local clock stamps holds.
    RWN_CHECK(receiver.receive(
        {.kind = raw_key, .sequence = 1, .occurred_at_us = 900000000,
         .value_a = 0xe1, .pressed = true, .text = {}}, true, authorization, 1000));
    RWN_CHECK(receiver.receive(
        {.kind = raw_key, .sequence = 2, .occurred_at_us = 900000001,
         .value_a = 0x07, .pressed = true, .text = {}}, true, authorization, 1000));
    RWN_CHECK(!receiver.keyboard_state_seen());

    rwn::desktop::KeyboardState state;
    state.set(0x07, true);
    state.set(0x08, true);  // Never pressed remotely: must not be synthesized.
    const auto wire = rwn::desktop::encode_keyboard_state(state);
    RWN_CHECK(wire.size() == 32U);
    RWN_CHECK(rwn::desktop::decode_keyboard_state(wire) == state);
    RWN_CHECK(receiver.reconcile_keys(state, 2000) == 1);  // Shift release was lost.
    RWN_CHECK(receiver.keyboard_state_seen());
    RWN_CHECK(backend.keys.size() == 3U);
    RWN_CHECK((backend.keys.back() == std::pair{std::uint32_t{0xe1}, false}));

    // D stays confirmed, so the backstop keeps it until confirmations stop.
    RWN_CHECK(receiver.reconcile_keys(state, 6000000) == 0);
    RWN_CHECK(receiver.release_stuck_keys(6500000, std::chrono::seconds{5}) == 0);
    RWN_CHECK(receiver.release_stuck_keys(11000001, std::chrono::seconds{5}) == 1);
    RWN_CHECK((backend.keys.back() == std::pair{std::uint32_t{0x07}, false}));
    RWN_CHECK(receiver.reconcile_keys({}, 12000000) == 0);

    bool rejected = false;
    try { state.set(0x02, true); } catch (const std::invalid_argument&) { rejected = true; }
    RWN_CHECK(rejected);
    rejected = false;
    try {
        static_cast<void>(rwn::desktop::decode_keyboard_state(
            std::vector<std::byte>(31U)));
    } catch (const std::invalid_argument&) { rejected = true; }
    RWN_CHECK(rejected);
    rejected = false;
    auto reserved = wire;
    reserved[0] = std::byte{0x01};
    try {
        static_cast<void>(rwn::desktop::decode_keyboard_state(reserved));
    } catch (const std::invalid_argument&) { rejected = true; }
    RWN_CHECK(rejected);

    const rwn::desktop::ReverseControlHeader header{
        .type = rwn::desktop::ReverseControlType::keyboard_state,
        .payload_size = 32U,
        .input_epoch = 1,
        .sequence = 1,
        .occurred_at_us = 1,
    };
    const auto decoded = rwn::desktop::decode_reverse_control_header(
        rwn::desktop::encode_reverse_control_header(header));
    RWN_CHECK(decoded == header);
    rwn::desktop::validate_reverse_control_payload(decoded, wire);
}

void input_conformance_handles_unicode_coordinates_and_stuck_keys() {
    using enum rwn::desktop::InputKind;
    RecordingInputBackend backend;
    rwn::desktop::InputReceiver receiver(backend);
    const auto authorization = desktop_authorization();
    RWN_CHECK(receiver.receive(
        {.kind = raw_key, .sequence = 10, .occurred_at_us = 1000000,
         .value_a = 0x04, .pressed = true, .text = {}}, true, authorization));
    const rwn::desktop::InputEvent text{
        .kind = text_commit,
        .sequence = 11,
        .occurred_at_us = 1100000,
        .text = "繁中🙂",
    };
    RWN_CHECK(rwn::desktop::decode_input_event(
                  rwn::desktop::encode_input_event(text)) == text);
    RWN_CHECK(receiver.receive(text, true, authorization));
    RWN_CHECK(receiver.receive(
        {.kind = pointer_button, .sequence = 12, .occurred_at_us = 1200000,
         .value_a = 1, .pressed = true, .text = {}}, true, authorization));
    RWN_CHECK(receiver.receive(
        {.kind = vertical_wheel, .sequence = 13,
         .occurred_at_us = 1220000, .value_a = 120, .text = {}},
        true, authorization));
    RWN_CHECK(receiver.receive(
        {.kind = pointer_move, .sequence = 50, .occurred_at_us = 1250000,
         .value_a = 32768, .value_b = 32768, .text = {}}, false, authorization));
    RWN_CHECK(receiver.release_stuck_keys(3000000, std::chrono::seconds{1}) == 1);
    RWN_CHECK(backend.keys.size() == 2);
    RWN_CHECK(!backend.keys.back().second);
    RWN_CHECK(backend.texts.front() == "繁中🙂");
    RWN_CHECK(backend.wheels.size() == 1);
    RWN_CHECK((backend.wheels.front() ==
               std::pair{std::int32_t{120}, false}));
    RWN_CHECK(receiver.release_all_input() == 1);
    RWN_CHECK(backend.buttons.size() == 2);
    RWN_CHECK(!backend.buttons.back().second);

    rwn::desktop::InputFocusReleaseGate focus_gate;
    RWN_CHECK(focus_gate.focus_lost());
    RWN_CHECK(!focus_gate.focus_lost());
    focus_gate.focus_acquired();
    RWN_CHECK(focus_gate.focus_lost());

    const auto control_payload = rwn::desktop::encode_input_event(text);
    const rwn::desktop::ReverseControlHeader control_header{
        .type = rwn::desktop::ReverseControlType::input_event,
        .payload_size = static_cast<std::uint32_t>(control_payload.size()),
        .input_epoch = 1,
        .sequence = 1,
        .occurred_at_us = 1100000,
    };
    const auto control_wire =
        rwn::desktop::encode_reverse_control_header(control_header);
    RWN_CHECK(rwn::desktop::decode_reverse_control_header(control_wire) ==
              control_header);
    rwn::desktop::validate_reverse_control_payload(
        control_header, control_payload);

    const auto center = rwn::desktop::map_pointer_to_surface(
        32768, 32768, {.width = 1000, .height = 1000},
        {.width = 1920, .height = 1080});
    RWN_CHECK(center.has_value());
    RWN_CHECK(center->x >= 959 && center->x <= 961);
    RWN_CHECK(center->y >= 539 && center->y <= 541);
    RWN_CHECK(!rwn::desktop::map_pointer_to_surface(
        32768, 0, {.width = 1000, .height = 1000},
        {.width = 1920, .height = 1080}));
}

void clipboard_loop_prevention_and_latency_adaptation_are_deterministic() {
    const auto authorization = desktop_authorization();
    rwn::desktop::ClipboardSynchronizer windows("windows");
    rwn::desktop::ClipboardSynchronizer mac("mac");
    const auto outbound = windows.make_update("文字🙂", 1, authorization);
    const auto wire = rwn::desktop::encode_clipboard_update(outbound);
    const auto decoded = rwn::desktop::decode_clipboard_update(wire);
    RWN_CHECK(mac.apply(decoded, authorization));
    RWN_CHECK(*mac.latest_text() == "文字🙂");
    RWN_CHECK(!mac.apply(decoded, authorization));
    RWN_CHECK(!windows.apply(decoded, authorization));

    const auto degraded = rwn::desktop::adapt_video_settings(
        {}, {.round_trip_ms = 90, .loss_basis_points = 600, .send_queue_ms = 70});
    RWN_CHECK(degraded.width == 1280);
    RWN_CHECK(degraded.height == 720);
    RWN_CHECK(degraded.frames_per_second == 45);
    RWN_CHECK(degraded.bitrate_kbps == 9000);
    const auto recovered = rwn::desktop::adapt_video_settings(
        degraded, {.round_trip_ms = 10, .loss_basis_points = 0, .send_queue_ms = 0});
    RWN_CHECK(recovered.width == 1920);
    RWN_CHECK(recovered.height == 1080);

    rwn::desktop::LatencyTelemetry latency;
    latency.record({.captured_at_us = 100, .encoded_at_us = 110,
                    .received_at_us = 120, .decoded_at_us = 130,
                    .displayed_at_us = 140});
    latency.record({.captured_at_us = 200, .encoded_at_us = 220,
                    .received_at_us = 240, .decoded_at_us = 260,
                    .displayed_at_us = 300});
    RWN_CHECK(latency.percentile_end_to_end(0.5) == 40);
    RWN_CHECK(latency.percentile_end_to_end(0.95) == 100);
}

void session_service_binds_mtls_policy_lease_and_audit() {
    using namespace std::chrono_literals;
    using enum rwn::core::Capability;
    constexpr auto fingerprint =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const auto now = rwn::core::WallClock::time_point{} + 200h;
    rwn::core::DeviceRegistry registry;
    rwn::core::PairingService pairing(registry);
    const auto challenge = pairing.begin(
        {.node_id = "mac-node",
         .node_name = "Mac node",
         .lan_endpoint = "192.168.1.8:4433",
         .fingerprint = fingerprint},
        "123456", now, 5min);
    const auto certificate = pairing.confirm(
        challenge, "123456", "windows-client", "Windows client", fingerprint,
        now, 24h);
    rwn::core::AuditLog audit;
    rwn::core::SessionService sessions(registry, audit);
    const rwn::core::Policy policy{
        .principal_id = "windows-client",
        .workspaces = {"game"},
        .allowed = {workspace_sync, artifact_download},
    };
    const auto authorization = sessions.open(
        {.session_id = "integrated-session",
         .peer = {.tls_1_3_negotiated = true,
                  .client_certificate_present = true,
                  .certificate_chain_valid = true,
                  .revocation_checked = true,
                  .certificate = certificate},
         .capabilities = {
             .principal = {.id = "windows-client",
                           .kind = rwn::core::PrincipalKind::device},
             .workspace = "game",
             .requested = {workspace_sync, artifact_download, command_exec}},
         .lease = 15min},
        policy, now);
    RWN_CHECK(authorization.permits(workspace_sync));
    RWN_CHECK(!authorization.permits(command_exec));
    RWN_CHECK(sessions.permits(
        "integrated-session", artifact_download, "game", now + 1min));
    RWN_CHECK(!sessions.permits(
        "integrated-session", artifact_download, "other", now + 1min));
    sessions.renew("integrated-session", now + 5min, 15min);
    sessions.close("integrated-session", now + 6min);
    RWN_CHECK(sessions.state("integrated-session") ==
              rwn::core::SessionState::closed);
    RWN_CHECK(audit.for_session("integrated-session").size() == 4);
}

void discovery_cache_expires_stale_mdns_observations() {
    using namespace std::chrono_literals;
    constexpr auto fingerprint =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const auto now = rwn::core::WallClock::time_point{} + 500h;
    rwn::core::DiscoveryCache discovery(30s);
    discovery.observe(
        {.node_id = "mac-node",
         .node_name = "Mac Node",
         .lan_endpoint = "192.168.1.8:4433",
         .fingerprint = fingerprint},
        now);
    RWN_CHECK(discovery.find("mac-node", now + 29s) != nullptr);
    RWN_CHECK(discovery.find("mac-node", now + 31s) == nullptr);
}

void strict_policy_file_is_readable_and_authorizes_by_intersection() {
    using enum rwn::core::Capability;
    const auto policy = rwn::core::load_policy_file(
        std::filesystem::path(RWN_SOURCE_DIR) / "config" /
        "access-policy.example.toml");
    const auto result = rwn::core::authorize(
        {.principal = {.id = "windows-client",
                       .kind = rwn::core::PrincipalKind::device},
         .workspace = "example-workspace",
         .requested = {workspace_sync, artifact_download, system_admin}},
        policy);
    RWN_CHECK(result.permits(workspace_sync));
    RWN_CHECK(result.permits(artifact_download));
    RWN_CHECK(!result.permits(system_admin));
}

void one_way_manifest_diff_handles_rename_and_resume() {
    constexpr auto content_hash =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const rwn::core::WorkspaceManifest mirror{.workspace_id = "game", .revision = 1,
        .entries = {{.path = "src/old.cpp", .kind = rwn::core::WorkspaceEntryKind::file, .size = 3, .content_hash = content_hash, .mode = 0, .symlink_target = {}}}};
    const rwn::core::WorkspaceManifest source{.workspace_id = "game", .revision = 2,
        .entries = {{.path = "src/new.cpp", .kind = rwn::core::WorkspaceEntryKind::file, .size = 3, .content_hash = content_hash, .mode = 0, .symlink_target = {}}}};
    const auto changes = rwn::core::diff_manifests(source, mirror);
    RWN_CHECK(changes.size() == 1 && changes.front().kind == rwn::core::WorkspaceChangeKind::rename);
    rwn::core::ChunkResumeLedger transfer(3);
    transfer.confirm(0, 16, "chunk-a"); transfer.confirm(2, 16, "chunk-c");
    RWN_CHECK(transfer.missing() == std::vector<std::size_t>{1});
}

// The CPU's SHA instructions, where there are any, and the portable rounds
// give the same digest, however the input is cut.
void sha256_is_the_same_everywhere() {
    const std::string million(1'000'000U, 'a');
    RWN_CHECK(rwn::core::sha256_hex(million) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    std::uint32_t random = 1;
    const auto next = [&] { return (random = random * 1664525U + 1013904223U) >> 8U; };
    for (unsigned i = 0; i < 300U; ++i) {
        std::vector<std::byte> bytes(next() % 700U);
        for (auto& byte : bytes) byte = static_cast<std::byte>(next());
        const auto expected = rwn::core::sha256_portable(bytes);
        RWN_CHECK(rwn::core::sha256(bytes) == expected);
        rwn::core::Sha256Accumulator parts;
        for (std::size_t at = 0; at < bytes.size();) {
            const auto size = std::min<std::size_t>(bytes.size() - at, 1U + next() % 200U);
            parts.update(std::span{bytes}.subspan(at, size));
            at += size;
        }
        RWN_CHECK(parts.bytes_received() == bytes.size() && parts.finish() == expected);
    }
}

void sha256_and_filesystem_manifest_are_content_authoritative() {
    constexpr auto abc_hash =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    RWN_CHECK(rwn::core::sha256_hex("abc") == abc_hash);
    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-workspace-manifest-unit";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root / "src");
    std::filesystem::create_directories(root / "build");
    {
        std::ofstream(root / "src" / "main.cpp", std::ios::binary) << "abc";
        std::ofstream(root / "src" / "run.sh", std::ios::binary) << "#!/bin/sh\n";
        std::ofstream(root / "build" / "ignored.obj", std::ios::binary) << "ignored";
    }
    const auto manifest = rwn::core::build_workspace_manifest(
        root,
        {.workspace_id = "game",
         .revision = 7,
         .ignore_rules = rwn::core::IgnoreRules::parse("build/\n"),
         .executable_paths = {"src/run.sh"}});
    RWN_CHECK(manifest.entries.size() == 3);
    const auto main_entry = std::ranges::find_if(
        manifest.entries, [](const rwn::core::WorkspaceEntry& entry) {
            return entry.path == "src/main.cpp";
        });
    RWN_CHECK(main_entry != manifest.entries.end());
    RWN_CHECK(main_entry->content_hash == abc_hash);
    const auto run_entry = std::ranges::find_if(
        manifest.entries, [](const rwn::core::WorkspaceEntry& entry) {
            return entry.path == "src/run.sh";
        });
    RWN_CHECK(run_entry != manifest.entries.end());
    RWN_CHECK(run_entry->mode == 0755U);
    RWN_CHECK(std::ranges::none_of(
        manifest.entries, [](const rwn::core::WorkspaceEntry& entry) {
            return entry.path.starts_with("build");
        }));
    std::filesystem::remove_all(root, ignored);
}

void git_index_stage_modes_supply_executable_metadata() {
    std::string stage_output;
    stage_output.append("100755 abcdef 0\tscripts/build.sh");
    stage_output.push_back('\0');
    stage_output.append("100644 123456 0\tsrc/main.cpp");
    stage_output.push_back('\0');
    const auto executable =
        rwn::core::parse_git_stage_executable_paths(stage_output);
    RWN_CHECK((executable ==
               std::set<std::string, std::less<>>{"scripts/build.sh"}));
}

void transfer_encoding_skips_already_compressed_content() {
    RWN_CHECK(rwn::core::choose_transfer_encoding("src/main.cpp", true) ==
              rwn::core::TransferEncoding::zstd);
    RWN_CHECK(rwn::core::choose_transfer_encoding("assets/image.PNG", true) ==
              rwn::core::TransferEncoding::identity);
    RWN_CHECK(rwn::core::choose_transfer_encoding("src/main.cpp", false) ==
              rwn::core::TransferEncoding::identity);
}

void watcher_events_are_debounced_as_triggers_only() {
    using namespace std::chrono_literals;
    const auto now = rwn::core::WallClock::time_point{} + 600h;
    rwn::core::ChangeDebouncer debounce(100ms);
    debounce.notify(
        {.kind = rwn::core::WorkspaceTriggerKind::added,
         .path = "src/main.cpp"},
        now);
    debounce.notify(
        {.kind = rwn::core::WorkspaceTriggerKind::modified,
         .path = "src/main.cpp"},
        now + 50ms);
    RWN_CHECK(debounce.take_ready(now + 149ms).empty());
    const auto ready = debounce.take_ready(now + 150ms);
    RWN_CHECK(ready.size() == 1);
    RWN_CHECK(ready.front().kind ==
              rwn::core::WorkspaceTriggerKind::modified);
}

std::string numbered_workspace_path(const std::size_t index) {
    std::ostringstream output;
    output << "src/file-" << std::setw(6) << std::setfill('0') << index << ".cpp";
    return output.str();
}

void hundred_thousand_entry_diff_reconciles_exactly() {
    constexpr std::size_t file_count = 100'000;
    rwn::core::WorkspaceManifest destination{
        .workspace_id = "large-workspace", .revision = 1, .entries = {}};
    destination.entries.reserve(file_count + 1);
    for (std::size_t index = 0; index < file_count; ++index) {
        const auto path = numbered_workspace_path(index);
        destination.entries.push_back({
            .path = path,
            .kind = rwn::core::WorkspaceEntryKind::file,
            .size = 1,
            .content_hash = rwn::core::sha256_hex(path),
            .mode = 0644U,
            .symlink_target = {},
        });
    }
    destination.entries.push_back({
        .path = "zz/link",
        .kind = rwn::core::WorkspaceEntryKind::symlink,
        .size = 0,
        .content_hash = {},
        .mode = 0777U,
        .symlink_target = "src/file-000000.cpp",
    });
    auto source = destination;
    source.revision = 2;
    source.entries.front().path = "src/renamed.cpp";
    source.entries.erase(source.entries.begin() + 1);
    source.entries[file_count - 2].content_hash =
        rwn::core::sha256_hex("one-byte-change");
    std::ranges::sort(source.entries, {}, &rwn::core::WorkspaceEntry::path);

    const auto changes = rwn::core::diff_manifests(source, destination);
    RWN_CHECK(changes.size() == 3);
    const auto applied =
        rwn::core::apply_manifest_diff(source, destination, changes);
    RWN_CHECK(applied.entries == source.entries);
    RWN_CHECK(rwn::core::manifest_content_hash(applied) ==
              rwn::core::manifest_content_hash(source));
}

void revision_history_requires_contiguous_verified_manifests() {
    constexpr auto hash =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    rwn::core::WorkspaceRevisionHistory history("game", 2);
    history.begin(1);
    history.commit({
        .workspace_id = "game",
        .revision = 1,
        .entries = {{.path = "src/main.cpp",
                     .kind = rwn::core::WorkspaceEntryKind::file,
                     .size = 3,
                     .content_hash = hash,
                     .mode = 0644U,
                     .symlink_target = {}}},
    });
    RWN_CHECK(history.current_revision() == 1);
    RWN_CHECK(history.state() == rwn::core::WorkspaceSyncState::synced);
    history.begin(2);
    history.fail("connection interrupted");
    RWN_CHECK(history.current_revision() == 1);
    RWN_CHECK(history.state() == rwn::core::WorkspaceSyncState::failed);
    RWN_CHECK(!history.failure_reason().empty());
    rwn::test::require_throws<std::logic_error>(
        [&] { history.begin(3); }, "non-contiguous revision");
}

#if defined(RWN_TEST_WINDOWS_PLATFORM)
void file_transfer_resumes_from_verified_staging_chunks_and_replaces_atomically() {
    const std::string first = "hello ";
    const std::string second = "world";
    const std::string complete = first + second;
    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-file-transfer-unit";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root);
    rwn::platform::windows::WindowsDurableFileSystem filesystem;
    const rwn::core::FileTransferPlan plan{
        .transfer_id = "transfer-1",
        .relative_path = "src/message.txt",
        .total_size = complete.size(),
        .sha256 = rwn::core::sha256_hex(complete),
        .chunks = {
            {.index = 0,
             .offset = 0,
             .size = first.size(),
             .sha256 = rwn::core::sha256_hex(first)},
            {.index = 1,
             .offset = first.size(),
             .size = second.size(),
             .sha256 = rwn::core::sha256_hex(second)},
        },
    };
    {
        rwn::core::FileTransfer transfer(
            rwn::core::WorkspaceScope(root), plan, filesystem);
        transfer.accept_chunk(0, bytes_of(first));
        RWN_CHECK(transfer.missing_chunks() == std::vector<std::size_t>{1});
        RWN_CHECK(!std::filesystem::exists(transfer.destination_path()));
    }
    {
        rwn::core::FileTransfer resumed(
            rwn::core::WorkspaceScope(root), plan, filesystem);
        RWN_CHECK(resumed.missing_chunks() == std::vector<std::size_t>{1});
        resumed.accept_chunk(1, bytes_of(second));
        resumed.finalize();
        RWN_CHECK(std::filesystem::exists(resumed.destination_path()));
        RWN_CHECK(!std::filesystem::exists(resumed.staging_path()));
    }
    std::ifstream input(root / "src" / "message.txt", std::ios::binary);
    const std::string written{
        std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    RWN_CHECK(written == complete);
    std::filesystem::remove_all(root, ignored);
}


void windows_directory_watcher_emits_trigger_for_real_change() {
    using namespace std::chrono_literals;
    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-directory-watcher-unit";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root);
    rwn::platform::windows::DirectoryWatcher watcher(root);
    std::jthread writer([root] {
        std::this_thread::sleep_for(50ms);
        std::ofstream(root / "created.txt", std::ios::binary) << "content";
    });
    const auto triggers = watcher.poll(2s);
    RWN_CHECK(std::ranges::any_of(
        triggers, [](const rwn::core::WorkspaceTrigger& trigger) {
            return trigger.path == "created.txt";
        }));
    writer.join();
    std::filesystem::remove_all(root, ignored);
}
#endif

#if defined(RWN_TEST_WINDOWS_PLATFORM)
void pinned_build_runs_process_and_reports_actual_exit_evidence() {
    using namespace std::chrono_literals;
    rwn::core::BuildQueue builds;
    builds.submit(
        {.id = "build-1",
         .workspace_id = "game",
         .pinned_revision = 2,
         .profile = "windows-fixture",
         .command = {.argv = {RWN_PROCESS_FIXTURE, "--fail"},
                     .working_directory = ".",
                     .timeout = 1min,
                     .environment = {}}},
        {});
    rwn::platform::windows::WindowsCommandExecutor executor(RWN_SOURCE_DIR);
    rwn::core::BuildRunner runner(builds, executor);
    const auto evidence = runner.run("build-1");
    RWN_CHECK(builds.state("build-1") == rwn::core::BuildState::failed);
    RWN_CHECK(evidence.exit_code == 7);
    RWN_CHECK(evidence.stdout_log == "failed-out\r\n" ||
              evidence.stdout_log == "failed-out\n");
    RWN_CHECK(evidence.stderr_log == "failed-err\r\n" ||
              evidence.stderr_log == "failed-err\n");
    RWN_CHECK(evidence.elapsed >= 0ms);
    RWN_CHECK(!evidence.timed_out);
    RWN_CHECK(!evidence.cancelled);
    RWN_CHECK(builds.evidence("build-1")->exit_code == evidence.exit_code);
}

void command_executor_captures_success_and_timeout() {
    using namespace std::chrono_literals;
    rwn::platform::windows::WindowsCommandExecutor executor(RWN_SOURCE_DIR);
    const auto success = executor.execute(
        {.argv = {RWN_PROCESS_FIXTURE, "--success"},
         .working_directory = ".",
         .timeout = 1min,
         .environment = {}});
    RWN_CHECK(success.exit_code == 0);
    RWN_CHECK(success.stdout_log == "fixture-out\r\n" ||
              success.stdout_log == "fixture-out\n");
    RWN_CHECK(success.stderr_log == "fixture-err\r\n" ||
              success.stderr_log == "fixture-err\n");

    const auto timed_out = executor.execute(
        {.argv = {RWN_PROCESS_FIXTURE, "--sleep", "2500"},
         .working_directory = ".",
         .timeout = 1s,
         .environment = {}});
    RWN_CHECK(timed_out.timed_out);
    RWN_CHECK(!timed_out.cancelled);
    RWN_CHECK(timed_out.exit_code != 0);
}

void command_cancel_kills_the_process_tree() {
    using namespace std::chrono_literals;
    const auto marker = std::filesystem::temp_directory_path() /
                        "rwn-command-child-survived.txt";
    std::error_code ignored;
    std::filesystem::remove(marker, ignored);
    rwn::platform::windows::WindowsCommandExecutor executor(RWN_SOURCE_DIR);
    rwn::core::CancellationSource cancellation;
    auto future = std::async(std::launch::async, [&] {
        return executor.execute(
            {.argv = {RWN_PROCESS_FIXTURE, "--spawn-child", marker.string()},
             .working_directory = ".",
             .timeout = 1min,
             .environment = {}},
            cancellation.token());
    });
    std::this_thread::sleep_for(100ms);
    cancellation.request_stop();
    const auto evidence = future.get();
    RWN_CHECK(evidence.cancelled);
    RWN_CHECK(!evidence.timed_out);
    std::this_thread::sleep_for(900ms);
    RWN_CHECK(!std::filesystem::exists(marker));
}

void successful_build_publishes_verified_resumable_immutable_artifact() {
    using namespace std::chrono_literals;
    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-artifact-flow";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root / "workspace/dist");
    std::filesystem::create_directories(root / "store");
    std::filesystem::create_directories(root / "download");
    const std::string content = "immutable-artifact-content";
    {
        std::ofstream(root / "workspace/dist/app.zip", std::ios::binary)
            << content;
    }
    rwn::core::BuildQueue builds;
    builds.submit(
        {.id = "build-artifact",
         .workspace_id = "game",
         .pinned_revision = 9,
         .profile = "macos-release",
         .command = {.argv = {"/usr/bin/true"},
                     .working_directory = ".",
                     .timeout = 1min,
                     .environment = {}}},
        {});
    builds.start("build-artifact");
    builds.finish(
        "build-artifact",
        {.exit_code = 0,
         .stdout_log = "built",
         .stderr_log = {},
         .elapsed = 1ms,
         .timed_out = false,
         .cancelled = false,
         .stdout_truncated = false,
         .stderr_truncated = false});
    rwn::platform::windows::WindowsDurableFileSystem filesystem;
    rwn::core::DurableAuditFileSink audit_sink(
        root / "audit", "events.jsonl", filesystem);
    rwn::core::AuditLog audit({}, &audit_sink);
    rwn::core::ArtifactStore store(
        builds, root / "workspace", root / "store", filesystem, audit);
    const auto artifact = store.publish(
        {.id = "artifact-1",
         .build_id = "build-artifact",
         .source_revision = 9,
         .name = "app.zip",
         .platform = "macos",
         .architecture = "arm64",
         .source_relative_path = "dist/app.zip",
         .principal_id = "human-1",
         .device_id = "windows-1",
         .session_id = "session-1",
         .occurred_at = rwn::core::WallClock::now()});
    RWN_CHECK(artifact.sha256 == rwn::core::sha256_hex(content));
    RWN_CHECK(artifact.size == content.size());
    RWN_CHECK(store.verify("artifact-1"));
    RWN_CHECK(std::filesystem::is_regular_file(
        root / "store/metadata/artifact-1.toml"));

    rwn::core::ArtifactStore reloaded(
        builds, root / "workspace", root / "store", filesystem, audit);
    RWN_CHECK(reloaded.metadata("artifact-1") == artifact);
    RWN_CHECK(reloaded.verify("artifact-1"));

    const auto plan = reloaded.download_plan(
        "artifact-1", "download-1", "received/app.zip", 8);
    RWN_CHECK(plan.chunks.size() > 1);
    std::ifstream object(reloaded.object_path("artifact-1"), std::ios::binary);
    const std::string stored{
        std::istreambuf_iterator<char>(object),
        std::istreambuf_iterator<char>()};
    rwn::core::FileTransfer first(
        rwn::core::WorkspaceScope(root / "download"), plan, filesystem);
    const auto& second_chunk = plan.chunks.at(1);
    first.accept_chunk(
        1, std::as_bytes(std::span{
               stored.data() + static_cast<std::ptrdiff_t>(second_chunk.offset),
               second_chunk.size}));
    rwn::core::FileTransfer resumed(
        rwn::core::WorkspaceScope(root / "download"), plan, filesystem);
    const auto missing = resumed.missing_chunks();
    RWN_CHECK(std::ranges::find(missing, 1U) == missing.end());
    for (const auto index : missing) {
        const auto& chunk = plan.chunks.at(index);
        resumed.accept_chunk(
            index, std::as_bytes(std::span{
                       stored.data() + static_cast<std::ptrdiff_t>(chunk.offset),
                       chunk.size}));
    }
    resumed.finalize();
    std::ifstream downloaded(
        root / "download/received/app.zip", std::ios::binary);
    const std::string received{
        std::istreambuf_iterator<char>(downloaded),
        std::istreambuf_iterator<char>()};
    RWN_CHECK(received == content);
    std::filesystem::remove_all(root, ignored);
}

void deployment_activates_healthy_artifact_and_rolls_back_failed_health() {
    using namespace std::chrono_literals;
    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-deployment-flow";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root / "workspace/dist");
    std::filesystem::create_directories(root / "store");
    std::filesystem::create_directories(root / "runtime/bin");
    std::ofstream(root / "workspace/dist/v1.bin", std::ios::binary)
        << "release-v1";
    std::ofstream(root / "workspace/dist/v2.bin", std::ios::binary)
        << "release-v2-bad";
    std::ofstream(root / "runtime/bin/current.bin", std::ios::binary)
        << "release-v0";

    rwn::core::BuildQueue builds;
    const auto successful_build = [&](const std::string& id,
                                      const std::uint64_t revision) {
        builds.submit(
            {.id = id,
             .workspace_id = "game",
             .pinned_revision = revision,
             .profile = "macos-release",
             .command = {.argv = {"/usr/bin/true"},
                         .working_directory = ".",
                         .timeout = 1min,
                         .environment = {}}},
            {});
        builds.start(id);
        builds.finish(
            id,
            {.exit_code = 0,
             .stdout_log = "built",
             .stderr_log = {},
             .elapsed = 1ms,
             .timed_out = false,
             .cancelled = false,
             .stdout_truncated = false,
             .stderr_truncated = false});
    };
    successful_build("build-v1", 21);
    successful_build("build-v2", 22);
    rwn::platform::windows::WindowsDurableFileSystem filesystem;
    rwn::core::DurableAuditFileSink audit_sink(
        root / "audit", "events.jsonl", filesystem);
    rwn::core::AuditLog audit({}, &audit_sink);
    const auto publication_time = rwn::core::WallClock::now();
    rwn::core::ArtifactStore artifacts(
        builds, root / "workspace", root / "store", filesystem, audit);
    const auto v1 = artifacts.publish(
        {.id = "artifact-v1",
         .build_id = "build-v1",
         .source_revision = 21,
         .name = "v1.bin",
         .platform = "macos",
         .architecture = "arm64",
         .source_relative_path = "dist/v1.bin",
         .principal_id = "human-1",
         .device_id = "windows-1",
         .session_id = "session-1",
         .occurred_at = publication_time});
    const auto v2 = artifacts.publish(
        {.id = "artifact-v2",
         .build_id = "build-v2",
         .source_revision = 22,
         .name = "v2.bin",
         .platform = "macos",
         .architecture = "arm64",
         .source_relative_path = "dist/v2.bin",
         .principal_id = "human-1",
         .device_id = "windows-1",
         .session_id = "session-1",
         .occurred_at = publication_time + 1ms});
    rwn::platform::windows::WindowsCommandExecutor executor(root / "runtime");
    const auto command = [](std::vector<std::string> argv) {
        return rwn::core::CommandSpec{
            .argv = std::move(argv),
            .working_directory = ".",
            .timeout = std::chrono::minutes(1),
            .environment = {},
        };
    };
    const rwn::core::AuthorizationResult deploy_authorization{
        .principal_matched = true,
        .workspace_allowed = true,
        .granted = {rwn::core::Capability::deploy_execute},
        .denied = {},
    };
    const auto now = publication_time + 1s;
    rwn::core::FileDeploymentBackend healthy_backend(
        root / "runtime", "bin/current.bin", executor, filesystem,
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--success"}));
    rwn::core::DeploymentService healthy_service(
        artifacts, healthy_backend, audit);
    const auto active = healthy_service.deploy(
        {.deployment_id = "deploy-v1",
         .artifact_id = v1.id,
         .principal_id = "human-1",
         .device_id = "windows-1",
         .session_id = "session-1",
         .workspace_id = "game",
         .authorization = deploy_authorization,
         .occurred_at = now});
    RWN_CHECK(active.status == rwn::core::DeploymentStatus::active);
    RWN_CHECK(active.workspace_revision == 21);
    RWN_CHECK(active.evidence.size() == 5);
    RWN_CHECK(active.evidence.front().process.stdout_log.find("fixture-out") !=
              std::string::npos);
    RWN_CHECK(rwn::core::sha256_file(healthy_backend.active_path()) == v1.sha256);

    const auto health_marker = root / "runtime/health-failed-once";
    rwn::core::FileDeploymentBackend failing_backend(
        root / "runtime", "bin/current.bin", executor, filesystem,
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--fail-once", health_marker.string()}));
    rwn::core::DeploymentService failing_service(
        artifacts, failing_backend, audit);
    const auto rolled_back = failing_service.deploy(
        {.deployment_id = "deploy-v2",
         .artifact_id = v2.id,
         .principal_id = "human-1",
         .device_id = "windows-1",
         .session_id = "session-1",
         .workspace_id = "game",
         .authorization = deploy_authorization,
         // The first one ended when it began plus the time it really took:
         // on a busy computer longer than any fixed margin.
         .occurred_at = active.completed_at + 1s});
    RWN_CHECK(rolled_back.status ==
              rwn::core::DeploymentStatus::rolled_back);
    RWN_CHECK(rolled_back.workspace_revision == 22);
    RWN_CHECK(rolled_back.evidence.size() == 9);
    RWN_CHECK(!rolled_back.evidence.at(4).succeeded);
    RWN_CHECK(rolled_back.evidence.back().succeeded);
    RWN_CHECK(rwn::core::sha256_file(failing_backend.active_path()) == v1.sha256);
    RWN_CHECK(std::filesystem::is_regular_file(
        root / "runtime/failed/deploy-v2.failed"));

    const auto lineage = audit.for_artifact(v2.id);
    RWN_CHECK(lineage.size() == 3);
    RWN_CHECK(lineage.front().action ==
              rwn::core::AuditAction::artifact_published);
    RWN_CHECK(lineage.front().build_id == "build-v2");
    RWN_CHECK(lineage.front().source_revision == 22);
    RWN_CHECK(lineage.front().artifact_sha256 == v2.sha256);
    RWN_CHECK(lineage.back().action ==
              rwn::core::AuditAction::deployment_rolled_back);
    const auto exported = audit.export_json_lines(
        {.deployment_id = "deploy-v2"});
    RWN_CHECK(exported.find("\"build_id\":\"build-v2\"") !=
              std::string::npos);
    RWN_CHECK(exported.find(v2.sha256) != std::string::npos);
    const auto manual = healthy_service.rollback(
        {.deployment_id = "deploy-v1",
         .principal_id = "human-1",
         .device_id = "windows-1",
         .session_id = "session-1",
         .authorization = deploy_authorization,
         .occurred_at = rolled_back.completed_at + 1s});
    RWN_CHECK(manual.status == rwn::core::DeploymentStatus::rolled_back);
    RWN_CHECK(manual.failure_reason == "manual_rollback");
    RWN_CHECK(manual.evidence.size() == 9);
    RWN_CHECK(rwn::core::sha256_file(healthy_backend.active_path()) ==
              rwn::core::sha256_hex("release-v0"));
    const auto v1_lineage = audit.for_artifact(v1.id);
    RWN_CHECK(v1_lineage.size() == 4);
    RWN_CHECK(v1_lineage.back().action ==
              rwn::core::AuditAction::deployment_rolled_back);
    std::ifstream journal(audit_sink.journal_path(), std::ios::binary);
    const std::string journal_text{
        std::istreambuf_iterator<char>(journal),
        std::istreambuf_iterator<char>()};
    RWN_CHECK(std::ranges::count(journal_text, '\n') == 7);
    RWN_CHECK(journal_text.find("deployment.rolled_back") !=
              std::string::npos);
    RWN_CHECK(journal_text.find(v2.sha256) != std::string::npos);
    const auto journal_rows = rwn::core::query_audit_journal(
        audit_sink.journal_path(), {
            .field = "deployment_id", .identifier = "deploy-v2", .limit = 10});
    RWN_CHECK(journal_rows.size() == 2);
    RWN_CHECK(journal_rows.back().find("deployment.rolled_back") !=
              std::string::npos);
    std::filesystem::remove_all(root, ignored);
}

#if defined(RWN_TEST_WINDOWS_PLATFORM)
void release_update_preserves_state_and_records_real_rollback_evidence() {
    using namespace std::chrono_literals;
    const auto make_tree = [](const std::filesystem::path& root) {
        std::filesystem::create_directories(root / "install/bin");
        std::filesystem::create_directories(root / "state/pairing");
        std::filesystem::create_directories(root / "state/workspaces");
        std::filesystem::create_directories(root / "state/audit");
        std::filesystem::create_directories(root / "transactions");
        std::ofstream(root / "install/bin/current.package", std::ios::binary)
            << "installed-v0";
        std::ofstream(root / "state/pairing/device.key", std::ios::binary)
            << "pairing-key-material";
        std::ofstream(root / "state/workspaces/catalog.json", std::ios::binary)
            << "workspace-metadata";
        std::ofstream(root / "state/audit/events.jsonl", std::ios::binary)
            << "audit-chain-entry";
        std::ofstream(root / "candidate.package", std::ios::binary)
            << "installed-v1";
    };
    const auto command = [](std::vector<std::string> argv) {
        return rwn::core::CommandSpec{
            .argv = std::move(argv),
            .working_directory = ".",
            .timeout = 1min,
            .environment = {},
        };
    };
    const auto verified_candidate = [](const std::filesystem::path& package) {
        const auto policy = rwn::core::load_release_compatibility(
            std::filesystem::path(RWN_SOURCE_DIR) /
            "config/version-compatibility.toml");
        rwn::core::UpdateManifest manifest{
            .version = rwn::core::parse_semantic_version("0.1.0"),
            .minimum_installed_version =
                rwn::core::parse_semantic_version("0.0.1"),
            .platform = "windows",
            .architecture = "amd64",
            .package_sha256 = rwn::core::sha256_file(package),
            .package_size = std::filesystem::file_size(package),
            .state_schema = 1,
            .package_schema = 1,
            .signature_algorithm = "ecdsa-p256-sha256",
            .signature_hex = std::string(128, '1'),
        };
        BoundUpdateSignatureVerifier verifier;
        return rwn::core::verify_update_candidate(
            manifest, rwn::core::parse_semantic_version("0.0.1"), policy,
            "windows", "amd64", package, verifier);
    };

    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-release-update-flow";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    make_tree(root);
    const auto state_before =
        rwn::core::capture_protected_state(root / "state");
    const auto old_package_hash =
        rwn::core::sha256_file(root / "install/bin/current.package");
    const auto candidate = verified_candidate(root / "candidate.package");
    rwn::platform::windows::WindowsDurableFileSystem filesystem;
    rwn::platform::windows::WindowsCommandExecutor executor(root / "install");
    rwn::core::FileReleaseUpdateBackend backend(
        root / "install", "bin/current.package", root / "state",
        root / "transactions", executor, filesystem,
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--success"}));
    rwn::core::ReleaseUpdateService service(backend);
    const auto active = service.apply(
        "update-v1", rwn::core::parse_semantic_version("0.0.1"), candidate);
    RWN_CHECK(active.status == rwn::core::ReleaseUpdateStatus::active);
    RWN_CHECK(active.evidence.size() == 8);
    RWN_CHECK(active.evidence.at(2).runtime.stdout_log.find("fixture-out") !=
              std::string::npos);
    RWN_CHECK(active.protected_state_before_sha256 ==
              state_before.inventory_sha256);
    RWN_CHECK(active.protected_state_after_sha256 ==
              state_before.inventory_sha256);
    RWN_CHECK(rwn::core::capture_protected_state(root / "state") ==
              state_before);
    RWN_CHECK(rwn::core::sha256_file(backend.active_path()) ==
              candidate.manifest().package_sha256);

    const auto manual = service.rollback("update-v1");
    RWN_CHECK(manual.status == rwn::core::ReleaseUpdateStatus::rolled_back);
    RWN_CHECK(manual.failure_reason == "manual_rollback");
    RWN_CHECK(manual.evidence.size() == 16);
    RWN_CHECK(rwn::core::sha256_file(backend.active_path()) ==
              old_package_hash);
    RWN_CHECK(rwn::core::capture_protected_state(root / "state") ==
              state_before);

    const auto failing_root = std::filesystem::temp_directory_path() /
                              "rwn-release-update-rollback-flow";
    std::filesystem::remove_all(failing_root, ignored);
    make_tree(failing_root);
    const auto failing_state_before =
        rwn::core::capture_protected_state(failing_root / "state");
    const auto failing_old_hash = rwn::core::sha256_file(
        failing_root / "install/bin/current.package");
    const auto failing_candidate =
        verified_candidate(failing_root / "candidate.package");
    rwn::platform::windows::WindowsCommandExecutor failing_executor(
        failing_root / "install");
    rwn::core::FileReleaseUpdateBackend failing_backend(
        failing_root / "install", "bin/current.package",
        failing_root / "state", failing_root / "transactions",
        failing_executor, filesystem,
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--success"}),
        command({RWN_PROCESS_FIXTURE, "--mutate-fail-once",
                 (failing_root / "health-failed-once").string(),
                 (failing_root / "state/pairing/device.key").string()}));
    rwn::core::ReleaseUpdateService failing_service(failing_backend);
    const auto rolled_back = failing_service.apply(
        "update-bad", rwn::core::parse_semantic_version("0.0.1"),
        failing_candidate);
    RWN_CHECK(rolled_back.status ==
              rwn::core::ReleaseUpdateStatus::rolled_back);
    RWN_CHECK(rolled_back.failure_reason == "update_health_check_failed");
    RWN_CHECK(rolled_back.protected_state_before_sha256 ==
              failing_state_before.inventory_sha256);
    RWN_CHECK(rolled_back.protected_state_after_sha256 ==
              failing_state_before.inventory_sha256);
    RWN_CHECK(rwn::core::sha256_file(failing_backend.active_path()) ==
              failing_old_hash);
    RWN_CHECK(rwn::core::capture_protected_state(failing_root / "state") ==
              failing_state_before);
    RWN_CHECK(std::filesystem::is_regular_file(
        failing_root / "install/failed/update-bad.failed"));
    RWN_CHECK(rolled_back.evidence.back().step ==
              rwn::core::ReleaseUpdateStep::rollback_state_verify);
    RWN_CHECK(rolled_back.evidence.back().succeeded);

    std::filesystem::remove_all(root, ignored);
    std::filesystem::remove_all(failing_root, ignored);
}

void release_diagnostics_emit_typed_redacted_immutable_bundle() {
    using namespace std::chrono_literals;
    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-release-diagnostics-flow";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root / "state/pairing");
    std::filesystem::create_directories(root / "state/workspaces");
    std::filesystem::create_directories(root / "state/audit");
    std::filesystem::create_directories(root / "output");
    std::ofstream(root / "state/pairing/device.key", std::ios::binary)
        << "pairing-secret-not-for-diagnostics";

    const auto policy = rwn::core::load_release_compatibility(
        std::filesystem::path(RWN_SOURCE_DIR) /
        "config/version-compatibility.toml");
    const auto state = rwn::core::capture_protected_state(root / "state");
    const rwn::core::BuildEvidence runtime{
        .exit_code = 0,
        .stdout_log = "Authorization: Bearer secret-token clipboard-private",
        .stderr_log = "C:\\Users\\private-user\\secret.txt",
        .elapsed = 17ms,
        .timed_out = false,
        .cancelled = false,
        .stdout_truncated = false,
        .stderr_truncated = false,
    };
    const std::string package_hash(64, 'a');
    const rwn::core::ReleaseUpdateRecord update{
        .id = "update-diagnostic",
        .installed_before = rwn::core::parse_semantic_version("0.0.1"),
        .target_version = rwn::core::parse_semantic_version("0.1.0"),
        .package_sha256 = package_hash,
        .status = rwn::core::ReleaseUpdateStatus::active,
        .protected_state_before_sha256 = state.inventory_sha256,
        .protected_state_after_sha256 = state.inventory_sha256,
        .failure_reason = {},
        .evidence = {{
            .step = rwn::core::ReleaseUpdateStep::health_check,
            .succeeded = true,
            .runtime = runtime,
            .state_inventory_sha256 = {},
            .reason_code = {},
        }},
    };
    const rwn::core::ReleaseDiagnosticBundle bundle{
        .schema_version = 1,
        .bundle_id = "diagnostic-flow-1",
        .product_version = rwn::core::parse_semantic_version("0.1.0"),
        .platform = "windows",
        .architecture = "amd64",
        .generated_at_unix_ms = 1'700'000'000'000ULL,
        .compatibility = rwn::core::summarize_compatibility(policy),
        .protected_state = rwn::core::summarize_protected_state(state),
        .update = rwn::core::summarize_release_update(update),
        .checks = {
            rwn::core::make_runtime_diagnostic(
                rwn::core::DiagnosticComponent::node,
                rwn::core::DiagnosticOperation::self_check, runtime),
            rwn::core::make_boolean_diagnostic(
                rwn::core::DiagnosticComponent::compatibility,
                rwn::core::DiagnosticOperation::compatibility_load, true),
            rwn::core::make_boolean_diagnostic(
                rwn::core::DiagnosticComponent::protected_state,
                rwn::core::DiagnosticOperation::state_inventory, true),
        },
    };
    const auto json = rwn::core::render_release_diagnostic_json(bundle);
    RWN_CHECK(json.find(
                  "\"stdout_bytes\": " +
                  std::to_string(runtime.stdout_log.size())) !=
              std::string::npos);
    RWN_CHECK(json.find("secret-token") == std::string::npos);
    RWN_CHECK(json.find("clipboard-private") == std::string::npos);
    RWN_CHECK(json.find("private-user") == std::string::npos);
    RWN_CHECK(json.find("pairing-secret") == std::string::npos);
    RWN_CHECK(json.find(state.inventory_sha256) != std::string::npos);
    RWN_CHECK(json.find("\"protected_state_preserved\": true") !=
              std::string::npos);

    rwn::platform::windows::WindowsDurableFileSystem filesystem;
    const auto destination = root / "output/diagnostic.json";
    rwn::core::write_release_diagnostic_bundle(
        destination, bundle, filesystem);
    std::ifstream input(destination, std::ios::binary);
    const std::string stored{
        std::istreambuf_iterator<char>(input),
        std::istreambuf_iterator<char>()};
    RWN_CHECK(stored == json);
    rwn::test::require_throws<std::invalid_argument>(
        [&] {
            rwn::core::write_release_diagnostic_bundle(
                destination, bundle, filesystem);
        },
        "immutable diagnostic destination");
    std::filesystem::remove_all(root, ignored);
}
#endif

void agent_runtime_repairs_build_and_binds_every_claim_to_evidence() {
    using namespace std::chrono_literals;
    const auto root = std::filesystem::temp_directory_path() /
                      "rwn-agent-runtime-flow";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root / "src");
    std::filesystem::create_directories(root / "dist");
    std::filesystem::create_directories(root / "artifacts");
    std::ofstream(root / "src/fix.cpp", std::ios::binary) << "broken\n";

    rwn::platform::windows::WindowsCommandExecutor executor(root);
    const auto git_init = executor.execute({
        .argv = {RWN_GIT_EXECUTABLE, "init", "--quiet"},
        .working_directory = ".",
        .timeout = 30s,
        .environment = {},
    });
    RWN_CHECK(git_init.exit_code == 0);
    rwn::platform::windows::WindowsDurableFileSystem filesystem;
    rwn::core::BuildQueue builds;
    rwn::core::AuditLog audit;
    rwn::core::ArtifactStore artifacts(
        builds, root, root / "artifacts", filesystem, audit);
    const rwn::core::CommandSpec success_command{
        .argv = {RWN_PROCESS_FIXTURE, "--success"},
        .working_directory = ".",
        .timeout = 30s,
        .environment = {},
    };
    const rwn::core::CommandSpec failing_command{
        .argv = {RWN_PROCESS_FIXTURE, "--fail"},
        .working_directory = ".",
        .timeout = 30s,
        .environment = {},
    };
    rwn::core::RemoteWorkspaceConfig config{
        .workspace_id = "game",
        .workspace_name = "Game",
        .source = "windows",
        .mirror = "macos",
        .sync_direction = "windows_to_macos",
        .sync_excludes = {},
        .profiles = {
            {"agent-build",
             {.name = "agent-build", .node = "mac-node",
              .command = success_command, .environment_allowlist = {},
              .artifacts = {.paths = {"dist/repair.bin"},
                            .platform = "macos", .architecture = "arm64",
                            .archive_app_bundles = true}}},
            {"agent-test",
             {.name = "agent-test", .node = "mac-node",
              .command = success_command, .environment_allowlist = {},
              .artifacts = {.paths = {}, .platform = "macos",
                            .architecture = "arm64",
                            .archive_app_bundles = true}}},
            {"agent-test-fail",
             {.name = "agent-test-fail", .node = "mac-node",
              .command = failing_command, .environment_allowlist = {},
              .artifacts = {.paths = {}, .platform = "macos",
                            .architecture = "arm64",
                            .archive_app_bundles = true}}},
        },
    };
    rwn::core::AgentRuntime runtime(
        root, config, builds, executor, filesystem, &artifacts, audit,
        RWN_GIT_EXECUTABLE, {"agent-build"},
        {"agent-test", "agent-test-fail"});
    const rwn::core::AuthorizationResult authorization{
        .principal_matched = true,
        .workspace_allowed = true,
        .granted = {
            rwn::core::Capability::agent_run,
            rwn::core::Capability::workspace_read,
            rwn::core::Capability::workspace_write,
            rwn::core::Capability::build_submit,
            rwn::core::Capability::test_run,
            rwn::core::Capability::artifact_read,
            rwn::core::Capability::git_status,
            rwn::core::Capability::git_diff},
        .denied = {},
    };
    const auto now = rwn::core::WallClock::now();
    runtime.create_job({
        .job_id = "repair-macos",
        .principal_id = "coding-agent",
        .device_id = "windows-1",
        .session_id = "session-1",
        .workspace_id = "game",
        .principal_kind = rwn::core::PrincipalKind::agent,
        .source_revision = 42,
        .authorization = authorization,
        .occurred_at = now,
    });
    const auto read = runtime.execute("repair-macos", {
        .tool = rwn::core::AgentTool::workspace_read,
        .relative_path = "src/fix.cpp",
        .expected_sha256 = {},
        .replacement = {},
        .profile = {},
        .operation_id = {},
        .artifact_id = {},
        .maximum_bytes = 1024,
        .occurred_at = now + 1s,
    });
    RWN_CHECK(read.succeeded);
    RWN_CHECK(read.stdout_log == "broken\n");
    RWN_CHECK(runtime.verify_claim(
        read.id, rwn::core::AgentClaim::tool_succeeded));

    rwn::test::require_throws<std::logic_error>(
        [&] {
            static_cast<void>(runtime.execute("repair-macos", {
                .tool = rwn::core::AgentTool::workspace_patch,
                .relative_path = "src/fix.cpp",
                .expected_sha256 = read.after_sha256,
                .replacement = "fixed\n",
                .profile = {},
                .operation_id = {},
                .artifact_id = {},
                .maximum_bytes = 0,
                .occurred_at = now + 2s,
            }));
        },
        "patch review required");
    RWN_CHECK(runtime.job("repair-macos").state ==
              rwn::core::AgentJobState::waiting_review);
    RWN_CHECK(rwn::core::sha256_file(root / "src/fix.cpp") ==
              read.after_sha256);
    runtime.approve_patch("repair-macos", {
        .reviewer_id = "human-1",
        .device_id = "windows-1",
        .session_id = "session-1",
        .reviewer_kind = rwn::core::PrincipalKind::human,
        .authorization = {
            .principal_matched = true,
            .workspace_allowed = true,
            .granted = {rwn::core::Capability::workspace_write},
            .denied = {},
        },
        .occurred_at = now + 3s,
    });
    const auto patch_evidence = runtime.execute("repair-macos", {
        .tool = rwn::core::AgentTool::workspace_patch,
        .relative_path = "src/fix.cpp",
        .expected_sha256 = read.after_sha256,
        .replacement = "fixed\n",
        .profile = {},
        .operation_id = {},
        .artifact_id = {},
        .maximum_bytes = 0,
        .occurred_at = now + 4s,
    });
    RWN_CHECK(runtime.verify_claim(
        patch_evidence.id, rwn::core::AgentClaim::patch_applied));
    RWN_CHECK(rwn::core::sha256_file(root / "src/fix.cpp") ==
              patch_evidence.after_sha256);

    const auto build = runtime.execute("repair-macos", {
        .tool = rwn::core::AgentTool::build_submit,
        .relative_path = {},
        .expected_sha256 = {},
        .replacement = {},
        .profile = "agent-build",
        .operation_id = "agent-build-42",
        .artifact_id = {},
        .maximum_bytes = 0,
        .occurred_at = now + 5s,
    });
    RWN_CHECK(build.succeeded);
    RWN_CHECK(build.exit_code == 0);
    RWN_CHECK(build.stdout_log.find("fixture-out") != std::string::npos);
    RWN_CHECK(runtime.verify_claim(
        build.id, rwn::core::AgentClaim::build_succeeded));

    std::ofstream(root / "dist/repair.bin", std::ios::binary) << "fixed-app";
    const auto artifact = artifacts.publish({
        .id = "agent-artifact-42",
        .build_id = "agent-build-42",
        .source_revision = 42,
        .name = "repair.bin",
        .platform = "macos",
        .architecture = "arm64",
        .source_relative_path = "dist/repair.bin",
        .principal_id = "human-1",
        .device_id = "windows-1",
        .session_id = "session-1",
        .occurred_at = now + 6s,
    });
    const auto inspected = runtime.execute("repair-macos", {
        .tool = rwn::core::AgentTool::artifact_inspect,
        .relative_path = {},
        .expected_sha256 = {},
        .replacement = {},
        .profile = {},
        .operation_id = {},
        .artifact_id = artifact.id,
        .maximum_bytes = 0,
        .occurred_at = now + 7s,
    });
    RWN_CHECK(inspected.artifact_sha256 == artifact.sha256);
    RWN_CHECK(runtime.verify_claim(
        inspected.id, rwn::core::AgentClaim::artifact_verified));
    RWN_CHECK(rwn::core::render_agent_evidence(inspected).find(
                  "artifact_sha256=" + artifact.sha256) != std::string::npos);

    const auto test = runtime.execute("repair-macos", {
        .tool = rwn::core::AgentTool::test_run,
        .relative_path = {},
        .expected_sha256 = {},
        .replacement = {},
        .profile = "agent-test",
        .operation_id = "agent-test-42",
        .artifact_id = {},
        .maximum_bytes = 0,
        .occurred_at = now + 8s,
    });
    RWN_CHECK(runtime.verify_claim(
        test.id, rwn::core::AgentClaim::test_succeeded));
    const auto status = runtime.execute("repair-macos", {
        .tool = rwn::core::AgentTool::git_status,
        .relative_path = {},
        .expected_sha256 = {},
        .replacement = {},
        .profile = {},
        .operation_id = {},
        .artifact_id = {},
        .maximum_bytes = 0,
        .occurred_at = now + 9s,
    });
    RWN_CHECK(status.succeeded);
    runtime.complete_job("repair-macos", now + 10s);
    RWN_CHECK(runtime.job("repair-macos").state ==
              rwn::core::AgentJobState::succeeded);
    RWN_CHECK(runtime.job("repair-macos").evidence_ids.size() == 6);

    const auto exported = audit.export_json_lines({
        .agent_job_id = "repair-macos"});
    RWN_CHECK(exported.find("agent.tool_completed") != std::string::npos);
    RWN_CHECK(exported.find("workspace.patch") != std::string::npos);
    RWN_CHECK(exported.find("fixed-app") == std::string::npos);
    RWN_CHECK(exported.find("fixed\\n") == std::string::npos);

    runtime.create_job({
        .job_id = "failed-tests",
        .principal_id = "coding-agent",
        .device_id = "windows-1",
        .session_id = "session-1",
        .workspace_id = "game",
        .principal_kind = rwn::core::PrincipalKind::agent,
        .source_revision = 42,
        .authorization = authorization,
        .occurred_at = now + 11s,
    });
    const auto failed_test = runtime.execute("failed-tests", {
        .tool = rwn::core::AgentTool::test_run,
        .relative_path = {},
        .expected_sha256 = {},
        .replacement = {},
        .profile = "agent-test-fail",
        .operation_id = "agent-test-failed-42",
        .artifact_id = {},
        .maximum_bytes = 0,
        .occurred_at = now + 12s,
    });
    RWN_CHECK(!failed_test.succeeded);
    RWN_CHECK(failed_test.exit_code == 7);
    RWN_CHECK(failed_test.stdout_log.find("failed-out") != std::string::npos);
    RWN_CHECK(failed_test.stderr_log.find("failed-err") != std::string::npos);
    RWN_CHECK(!runtime.verify_claim(
        failed_test.id, rwn::core::AgentClaim::test_succeeded));
    RWN_CHECK(rwn::core::render_agent_evidence(failed_test).find(
                  "exit_code=7") != std::string::npos);
    runtime.complete_job("failed-tests", now + 13s);
    RWN_CHECK(runtime.job("failed-tests").state ==
              rwn::core::AgentJobState::failed);
    std::filesystem::remove_all(root, ignored);
}
#endif

void build_profiles_create_fixed_revision_pinned_requests() {
    const auto config = rwn::core::load_remote_workspace_config(
        std::filesystem::path(RWN_SOURCE_DIR) / "remote-workspace.toml");
    const auto request = config.make_build_request(
        "build-profile-1", 42, "macos-debug", {{"SDKROOT", "macosx"}});
    RWN_CHECK(request.workspace_id == "example-workspace");
    RWN_CHECK(request.pinned_revision == 42);
    RWN_CHECK(request.profile == "macos-debug");
    RWN_CHECK(request.command.argv.front() == "/opt/homebrew/bin/cmake");
    RWN_CHECK(request.command.environment.at("SDKROOT") == "macosx");

    const auto examples = rwn::core::load_remote_workspace_config(
        std::filesystem::path(RWN_SOURCE_DIR) /
        "config/remote-workspace.example.toml");
    RWN_CHECK(examples.profiles.size() == 5);
    RWN_CHECK(examples.profile("cmake-debug").artifacts.platform == "macos");
    RWN_CHECK(examples.profile("cargo-release").command.argv.at(1) == "build");
    RWN_CHECK(examples.profile("npm-test").command.argv.front().ends_with("npm"));
    RWN_CHECK(examples.profile("xcode-release").command.argv.front() ==
              "/usr/bin/xcodebuild");
    RWN_CHECK(examples.profile("godot-export").artifacts.archive_app_bundles);
}

void build_artifact_discovery_matches_only_bounded_outputs() {
    const auto root = std::filesystem::temp_directory_path() /
        "rwn-artifact-discovery";
    std::error_code ignored;
    std::filesystem::remove_all(root, ignored);
    std::filesystem::create_directories(root / "dist/Product.app/Contents");
    std::ofstream(root / "dist/product.zip", std::ios::binary) << "zip";
    std::ofstream(root / "dist/notes.txt", std::ios::binary) << "notes";
    std::ofstream(root / "dist/Product.app/Contents/info", std::ios::binary)
        << "bundle";
    const rwn::core::BuildProfile profile{
        .name = "release",
        .node = "mac",
        .command = {.argv = {"/usr/bin/true"}, .working_directory = ".",
                    .timeout = std::chrono::seconds{1}, .environment = {}},
        .environment_allowlist = {},
        .artifacts = {.paths = {"dist/*.zip", "dist/Product.app"},
                      .platform = "macos", .architecture = "arm64",
                      .archive_app_bundles = true},
    };
    const auto artifacts = rwn::core::discover_build_artifacts(root, profile);
    RWN_CHECK((artifacts == std::vector<std::filesystem::path>{
        "dist/Product.app", "dist/product.zip"}));
    std::filesystem::remove_all(root, ignored);
}

void terminal_api_opens_resizes_streams_and_closes() {
    using namespace std::chrono_literals;
    RecordingTerminalBackend backend;
    backend.output = {std::byte{'o'}, std::byte{'k'}};
    rwn::core::TerminalSession terminal(
        "terminal-1",
        {.principal_matched = true,
         .workspace_allowed = true,
         .granted = {rwn::core::Capability::terminal_open},
         .denied = {}},
        RWN_SOURCE_DIR, backend);
    terminal.open(
        {.argv = {RWN_PROCESS_FIXTURE, "--success"},
         .working_directory = ".",
         .timeout = 1min,
         .environment = {}},
        {}, {.columns = 120, .rows = 40});
    RWN_CHECK(terminal.state() == rwn::core::TerminalState::open);
    RWN_CHECK(backend.opened);
    terminal.resize({.columns = 132, .rows = 50});
    RWN_CHECK(terminal.size().columns == 132);
    const std::array input{std::byte{'p'}, std::byte{'w'}, std::byte{'d'}};
    RWN_CHECK(terminal.write(input) == input.size());
    const std::vector expected_output{std::byte{'o'}, std::byte{'k'}};
    RWN_CHECK(terminal.read(2) == expected_output);
    terminal.close();
    RWN_CHECK(backend.closed);
    RWN_CHECK(terminal.state() == rwn::core::TerminalState::closed);
}

#if defined(RWN_TEST_WINDOWS_PLATFORM)
void windows_nv12_repack_preserves_padded_chroma_origin() {
    constexpr std::uint32_t width = 4;
    constexpr std::uint32_t height = 4;
    constexpr std::uint32_t stride = 8;
    constexpr std::uint32_t padded_luma_rows = 8;
    std::vector<std::byte> source(
        static_cast<std::size_t>(stride) *
        (padded_luma_rows + height / 2U), std::byte{0xee});
    for (std::uint32_t row = 0; row < height; ++row) {
        for (std::uint32_t column = 0; column < width; ++column) {
            source[static_cast<std::size_t>(row) * stride + column] =
                static_cast<std::byte>(row * 16U + column);
        }
    }
    const auto uv_offset =
        static_cast<std::size_t>(stride) * padded_luma_rows;
    for (std::uint32_t row = 0; row < height / 2U; ++row) {
        for (std::uint32_t column = 0; column < width; ++column) {
            source[uv_offset + static_cast<std::size_t>(row) * stride + column] =
                static_cast<std::byte>(0x80U + row * 16U + column);
        }
    }
    const auto packed = rwn::platform::windows::repack_padded_nv12(
        source, width, height, stride, padded_luma_rows);
    RWN_CHECK(packed.size() == width * height * 3U / 2U);
    RWN_CHECK(packed[0] == std::byte{0});
    RWN_CHECK(packed[15] == std::byte{0x33});
    RWN_CHECK(packed[16] == std::byte{0x80});
    RWN_CHECK(packed[23] == std::byte{0x93});
}

void schannel_fallback_accepts_explicit_paired_identities() {
    const auto client =
        rwn::platform::windows::parse_schannel_sha1_thumbprint(
            "00112233445566778899AABBCCDDEEFF10203040");
    const auto server =
        rwn::platform::windows::parse_schannel_sha256_fingerprint(
            "00112233445566778899aabbccddeeff"
            "102030405060708090a0b0c0d0e0f001");
    RWN_CHECK(client.front() == 0x00U);
    RWN_CHECK(client.back() == 0x40U);
    RWN_CHECK(server.front() == 0x00U);
    RWN_CHECK(server.back() == 0x01U);

    const auto options =
        rwn::platform::windows::SchannelFallbackClientOptions{
            .client_certificate_sha1 = client,
            .allowed_server_certificate_sha256 = {server},
        };
    rwn::platform::windows::validate_schannel_fallback_client_options(
        options);
    auto provider =
        rwn::platform::windows::SchannelFallbackClientProvider(options);
    static_cast<void>(provider);
}
#endif

#if defined(RWN_TEST_MSQUIC_PROVIDER)
void msquic_runtime_loads_versioned_api_from_explicit_package() {
    const auto info = rwn::transport::probe_msquic_runtime(
        std::filesystem::path(RWN_TEST_MSQUIC_DLL));
    RWN_CHECK(info.loaded_library.is_absolute());
    RWN_CHECK(info.loaded_library.filename() == "msquic.dll");
    RWN_CHECK(info.library_version[0] == 2);
    RWN_CHECK(info.library_version[1] == 5);
    RWN_CHECK(info.library_version[2] == 7);

    const auto server_certificate = rwn::transport::parse_sha1_thumbprint(
        "00112233445566778899AABBCCDDEEFF10203040");
    const auto client_fingerprint =
        rwn::transport::parse_sha256_fingerprint(
            "00112233445566778899aabbccddeeff"
            "102030405060708090a0b0c0d0e0f001");
    RWN_CHECK(rwn::transport::client_certificate_allowed(
        std::span{&client_fingerprint, 1}, client_fingerprint));
    rwn::transport::validate_msquic_client_options({
        .runtime_library = std::filesystem::path(RWN_TEST_MSQUIC_DLL),
        .client_certificate_sha1 = server_certificate,
        .allowed_server_certificate_sha256 = {client_fingerprint},
        .connect_timeout = std::chrono::milliseconds{30'000},
        .stream_read_timeout = std::chrono::milliseconds{30'000},
    });
    rwn::transport::validate_msquic_server_options({
        .runtime_library = std::filesystem::path(RWN_TEST_MSQUIC_DLL),
        .server_certificate_sha1 = server_certificate,
        .allowed_client_certificate_sha256 = {client_fingerprint},
        .listen_port = 4433,
        .certificate_in_machine_store = true,
        .stream_read_timeout = std::chrono::milliseconds{30'000},
        .maximum_pending_connections = 64,
    });
}
#endif

void visual_lifecycle_trace_observes_tail_progress_without_scheduling() {
    using rwn::desktop::VisualLifecycleDomain;
    using rwn::desktop::VisualLifecycleStage;
    using rwn::desktop::VisualSckStatus;
    using rwn::desktop::VisualTraceEvent;
    using rwn::desktop::VisualTraceHost;

    rwn::desktop::VisualTraceQueue queue(8);
    rwn::desktop::VisualLifecycleTracker tracker(
        VisualTraceHost::mac, 77, &queue);
    tracker.record(
        VisualLifecycleStage::sck_callback, 100, 1'000,
        VisualTraceEvent{
            .callback_sequence = 1,
            .sck_status = VisualSckStatus::complete,
            .valid_image = true,
            .content_width = 1280,
            .content_height = 720,
            .sck_dirty_rect_count = 2,
            .sck_dirty_union_area = 10'000,
            .sck_dirty_ratio_ppm = 10'850,
        });
    tracker.record(VisualLifecycleStage::latest_publish, 100, 1'010);
    tracker.record(VisualLifecycleStage::vt_submit, 100, 1'020);
    tracker.record(VisualLifecycleStage::vt_output, 100, 1'030);
    tracker.record(
        VisualLifecycleStage::wire_write_complete, 100, 1'040);
    const auto snapshot = tracker.snapshot();
    RWN_CHECK(snapshot.source_generation == 100);
    RWN_CHECK(snapshot.published_generation == 100);
    RWN_CHECK(snapshot.submitted_generation == 100);
    RWN_CHECK(snapshot.encoded_generation == 100);
    RWN_CHECK(snapshot.written_generation == 100);

    const auto first = queue.wait_pop(std::chrono::milliseconds{0});
    RWN_CHECK(first.has_value());
    const auto json = rwn::desktop::render_visual_trace_json(*first);
    RWN_CHECK(rwn::desktop::decode_visual_trace_json(json) == *first);

    auto identity_event = *first;
    identity_event.stage = VisualLifecycleStage::representation_state;
    identity_event.latest_source_frame_id = 445;
    identity_event.latest_content_frame_id = 432;
    identity_event.exact_base_frame_id = 432;
    identity_event.exact_base_content_frame_id = 432;
    const auto identity_json = rwn::desktop::render_visual_trace_json(identity_event);
    RWN_CHECK(rwn::desktop::decode_visual_trace_json(identity_json) == identity_event);
    // Diagnostic metadata must not manufacture forward progress.
    RWN_CHECK(tracker.snapshot() == snapshot);
    for (const auto version : {4U, 5U}) {
        auto legacy = identity_json;
        const auto suffix = legacy.find(version == 5U
            ? ",\"latest_source_frame_id\":" : ",\"input_correlation_id\":");
        RWN_CHECK(suffix != std::string::npos);
        legacy.erase(suffix);
        legacy += '}';
        const auto version_offset = legacy.find("\"schema_version\":6");
        RWN_CHECK(version_offset != std::string::npos);
        legacy.replace(version_offset, std::string("\"schema_version\":6").size(),
                       "\"schema_version\":" + std::to_string(version));
        const auto parsed = rwn::desktop::decode_visual_trace_json(legacy);
        RWN_CHECK(parsed.schema_version == version);
        RWN_CHECK(parsed.latest_source_frame_id == 0);
        RWN_CHECK(parsed.latest_content_frame_id == 0);
        RWN_CHECK(parsed.exact_base_frame_id == 0);
        RWN_CHECK(parsed.exact_base_content_frame_id == 0);
        RWN_CHECK(rwn::desktop::render_visual_trace_json(parsed) == legacy);
        RWN_CHECK(rwn::desktop::decode_visual_trace_json(
                      rwn::desktop::render_visual_trace_json(parsed)) == parsed);
    }

    rwn::desktop::VisualTraceQueue ack_queue(16);
    rwn::desktop::VisualLifecycleTracker ack_tracker(
        VisualTraceHost::windows, 77, &ack_queue);
    const VisualTraceEvent ack_metadata{
        .representation_epoch = 9,
    };
    ack_tracker.record(
        VisualLifecycleStage::framebuffer_commit, 105, 2'000,
        ack_metadata);
    ack_tracker.record(
        VisualLifecycleStage::ack_created, 105, 2'003, ack_metadata);
    ack_tracker.record(
        VisualLifecycleStage::ack_enqueued, 105, 2'005, ack_metadata);
    ack_tracker.record(
        VisualLifecycleStage::ack_write_complete, 105, 2'009,
        ack_metadata);
    for (const auto expected_stage : {
             VisualLifecycleStage::framebuffer_commit,
             VisualLifecycleStage::ack_created,
             VisualLifecycleStage::ack_enqueued,
             VisualLifecycleStage::ack_write_complete}) {
        const auto event = ack_queue.wait_pop(std::chrono::milliseconds{0});
        RWN_CHECK(event.has_value());
        RWN_CHECK(event->stage == expected_stage);
        RWN_CHECK(event->frame_id == 105);
        RWN_CHECK(event->representation_epoch == 9);
        RWN_CHECK(rwn::desktop::decode_visual_trace_json(
                      rwn::desktop::render_visual_trace_json(*event)) ==
                  *event);
    }

    rwn::desktop::VisualTraceQueue ack_receive_queue(16);
    rwn::desktop::VisualLifecycleTracker ack_receive_tracker(
        VisualTraceHost::mac, 77, &ack_receive_queue);
    ack_receive_tracker.record(
        VisualLifecycleStage::frame_commit_write_complete, 105, 3'000,
        ack_metadata);
    ack_receive_tracker.record(
        VisualLifecycleStage::ack_bytes_received, 105, 3'020,
        ack_metadata);
    ack_receive_tracker.record(
        VisualLifecycleStage::ack_parsed, 105, 3'022, ack_metadata);
    ack_receive_tracker.record(
        VisualLifecycleStage::ack_accepted, 105, 3'025, ack_metadata);
    for (const auto expected_stage : {
             VisualLifecycleStage::frame_commit_write_complete,
             VisualLifecycleStage::ack_bytes_received,
             VisualLifecycleStage::ack_parsed,
             VisualLifecycleStage::ack_accepted}) {
        const auto event = ack_receive_queue.wait_pop(
            std::chrono::milliseconds{0});
        RWN_CHECK(event.has_value());
        RWN_CHECK(event->stage == expected_stage);
        RWN_CHECK(event->representation_epoch == 9);
    }

    rwn::desktop::VisualTraceQueue bounded(1);
    RWN_CHECK(bounded.try_push(*first));
    RWN_CHECK(!bounded.try_push(*first));
    RWN_CHECK(bounded.dropped_events() == 1);

    rwn::desktop::VisualLivenessWatchdog watchdog(
        VisualLifecycleDomain::windows);
    rwn::desktop::VisualLifecycleSnapshot windows{
        .received_generation = 105,
    };
    RWN_CHECK(!watchdog.poll(windows, 10'000).has_value());
    const auto stalled = watchdog.poll(windows, 60'000);
    RWN_CHECK(stalled.has_value());
    RWN_CHECK(stalled->stalled);
    RWN_CHECK(stalled->related_stage == VisualLifecycleStage::mf_output);
    RWN_CHECK(stalled->frame_id == 105);
    RWN_CHECK(!watchdog.poll(windows, 110'000).has_value());
    RWN_CHECK(watchdog.hard_timeout_active());
    windows.decoded_generation = 105;
    windows.committed_generation = 105;
    windows.present_submitted_generation = 105;
    const auto recovered = watchdog.poll(windows, 120'000);
    RWN_CHECK(recovered.has_value());
    RWN_CHECK(recovered->recovered);
    RWN_CHECK(recovered->related_stage == VisualLifecycleStage::mf_output);
    RWN_CHECK(recovered->frame_id == 105);
    RWN_CHECK(!watchdog.poll(windows, 130'000).has_value());

    rwn::desktop::VisualTailRefreshBudget refresh(5, 20'000);
    refresh.publish_visual(100, 1'000);
    RWN_CHECK(!refresh.repeat_due(20'999));
    RWN_CHECK(refresh.repeat_due(21'000));
    for (int count = 0; count < 5; ++count) {
        RWN_CHECK(refresh.repeat_due(21'000));
        refresh.repeat_completed(100);
    }
    RWN_CHECK(!refresh.repeat_due(21'000));
    RWN_CHECK(refresh.remaining() == 0);
    refresh.publish_visual(101, 30'000);
    RWN_CHECK(!refresh.repeat_due(49'999));
    RWN_CHECK(refresh.repeat_due(50'000));

    // A failed encoder submission must not consume the tail budget.  This is
    // the deterministic model for VT capacity being temporarily unavailable.
    RWN_CHECK(refresh.remaining() == 5);
    RWN_CHECK(refresh.repeat_due(50'001));
    RWN_CHECK(refresh.remaining() == 5);
    refresh.repeat_completed(101);
    RWN_CHECK(refresh.remaining() == 4);

    // Motion may supersede intermediate visual states, but silence must arm a
    // complete drain budget for the final published generation.
    for (std::uint64_t frame_id = 102; frame_id <= 105; ++frame_id) {
        refresh.publish_visual(frame_id, frame_id * 1'000);
    }
    RWN_CHECK(!refresh.repeat_due(124'999));
    RWN_CHECK(refresh.repeat_due(125'000));
    for (int count = 0; count < 5; ++count) {
        refresh.repeat_completed(105);
    }
    RWN_CHECK(refresh.remaining() == 0);
    RWN_CHECK(!refresh.repeat_due(200'000));

}

void hybrid_visual_protocol_tracks_exact_state_and_epochs() {
    using namespace rwn::desktop;

    const VisualFullSnapshotChunk snapshot{
        .surface_width = 4,
        .surface_height = 2,
        .row_stride = 16,
        .pixel_format = CanonicalPixelFormat::bgra8_premultiplied_srgb,
        .total_bytes = 32,
        .chunk_offset = 3,
        .chunk = std::vector<std::byte>(5, std::byte{0x31}),
    };
    const auto snapshot_wire = encode_visual_full_snapshot_chunk(snapshot);
    RWN_CHECK(decode_visual_full_snapshot_chunk(snapshot_wire) == snapshot);
    RWN_CHECK(snapshot.chunk_offset == 3);
    RWN_CHECK(snapshot.chunk.size() == 5);

    const VisualRawRect rect{
        .base_frame_id = 10,
        .surface_width = 4,
        .surface_height = 2,
        .x = 1,
        .y = 0,
        .width = 2,
        .height = 1,
        .row_stride = 8,
        .pixel_format = CanonicalPixelFormat::bgra8_premultiplied_srgb,
        .bgra = std::vector<std::byte>(8, std::byte{0xa5}),
    };
    RWN_CHECK(decode_visual_raw_rect(encode_visual_raw_rect(rect)) == rect);
    RWN_CHECK(decode_visual_frame_commit(
                  encode_visual_frame_commit({.base_frame_id = 10})) ==
              VisualFrameCommit{.base_frame_id = 10});
    RWN_CHECK(decode_visual_state_reset(encode_visual_state_reset({
                  .reason = VisualStateResetReason::base_mismatch})) ==
              VisualStateReset{.reason = VisualStateResetReason::base_mismatch});

    RWN_CHECK(maximum_raw_rect_protocol_bytes >
              default_raw_rect_selector_bytes);
    RWN_CHECK(default_raw_rect_selector_bytes == 128U * 1024U);
    RWN_CHECK(maximum_snapshot_wire_chunk_bytes <
              maximum_snapshot_total_bytes);

    CanonicalFramebufferState state;
    std::array<std::byte, 32> canonical_digest{};
    canonical_digest.fill(std::byte{0x5a});
    RWN_CHECK(state.enter_representation(VisualRepresentation::video, 1));
    RWN_CHECK(state.commit_video(1, 10));
    RWN_CHECK(state.quality() == FramebufferQuality::lossy);
    RWN_CHECK(!state.take_commit_ack(99, canonical_digest).has_value());

    RWN_CHECK(state.enter_representation(VisualRepresentation::snapshot, 2));
    RWN_CHECK(state.commit_snapshot(2, 10));
    RWN_CHECK(state.quality() == FramebufferQuality::exact);
    const auto snapshot_ack = state.take_commit_ack(99, canonical_digest);
    RWN_CHECK(snapshot_ack.has_value());
    RWN_CHECK(snapshot_ack->representation_epoch == 2);
    RWN_CHECK(snapshot_ack->frame_id == 10);
    RWN_CHECK(snapshot_ack->canonical_sha256 == canonical_digest);
    RWN_CHECK(state.present_submitted_frame_id() == 0);
    RWN_CHECK(decode_frame_commit_ack(
                  encode_frame_commit_ack(*snapshot_ack)) == *snapshot_ack);

    const std::array rectangles{rect};
    const auto rect_digest = advance_canonical_rect_digest(
        canonical_digest, 11, rectangles);
    RWN_CHECK(rect_digest != canonical_digest);
    auto changed_rect = rect;
    changed_rect.bgra.back() ^= std::byte{0x01};
    const std::array changed_rectangles{changed_rect};
    RWN_CHECK(advance_canonical_rect_digest(
        canonical_digest, 11, changed_rectangles) != rect_digest);

    RawRectTransactionGuard rect_guard;
    const VisualMessageHeader rect_header{
        .type = VisualMessageType::raw_rect,
        .session_generation = 99,
        .representation_epoch = 3,
        .visual_sequence = 1,
        .frame_id = 11,
        .captured_at_us = 2'000,
    };
    RWN_CHECK(rect_guard.accept(rect_header, rect));
    auto overlapping = rect;
    overlapping.x = 2;
    overlapping.width = 1;
    overlapping.row_stride = 4;
    overlapping.bgra.resize(4);
    RWN_CHECK(!rect_guard.accept(rect_header, overlapping));
    auto commit_header = rect_header;
    commit_header.type = VisualMessageType::frame_commit;
    RWN_CHECK(rect_guard.ready_to_commit(
        commit_header, {.base_frame_id = 10}));
    RWN_CHECK(rect_guard.rectangle_count() == 1);
    RWN_CHECK(rect_guard.packed_bytes() == rect.bgra.size());

    RWN_CHECK(state.enter_representation(VisualRepresentation::rect, 3));
    RWN_CHECK(!state.begin_rect(2, 10, 11));
    RWN_CHECK(state.begin_rect(3, 10, 11));
    RWN_CHECK(state.commit_rect(3, 10, 11));
    RWN_CHECK(state.committed_frame_id() == 11);
    RWN_CHECK(state.quality() == FramebufferQuality::exact);
    const auto rect_ack = state.take_commit_ack(99, rect_digest);
    RWN_CHECK(rect_ack.has_value());
    RWN_CHECK(rect_ack->frame_id == 11);
    RWN_CHECK(rect_ack->canonical_sha256 == rect_digest);
    state.present_submitted(11);
    RWN_CHECK(state.present_submitted_frame_id() == 11);

    RWN_CHECK(state.enter_representation(VisualRepresentation::video, 4));
    RWN_CHECK(!state.enter_representation(VisualRepresentation::rect, 3));
    RWN_CHECK(!state.commit_rect(3, 11, 12));
    RWN_CHECK(state.commit_video(4, 12));
    RWN_CHECK(state.quality() == FramebufferQuality::lossy);
    rect_guard.cancel();
    RWN_CHECK(!rect_guard.active());
}

void exact_only_visual_mode_has_no_codec_messages() {
    using rwn::desktop::VisualMessageType;
    using rwn::desktop::VisualRuntimeMode;

    for (const auto type : {
             VisualMessageType::full_snapshot,
             VisualMessageType::raw_rect,
             VisualMessageType::frame_commit,
             VisualMessageType::state_reset,
             VisualMessageType::cursor_position,
             VisualMessageType::cursor_shape}) {
        RWN_CHECK(rwn::desktop::visual_message_allowed(
            VisualRuntimeMode::exact_only, type));
    }
    RWN_CHECK(!rwn::desktop::visual_message_allowed(
        VisualRuntimeMode::exact_only,
        VisualMessageType::h264_access_unit));
    RWN_CHECK(!rwn::desktop::visual_message_allowed(
        VisualRuntimeMode::exact_only, VisualMessageType::lz4_rect));
    RWN_CHECK(!rwn::desktop::visual_message_allowed(
        VisualRuntimeMode::exact_only, VisualMessageType::copy_rect));
}

void input_epoch_release_invalidates_only_when_explicit() {
    RecordingInputBackend backend;
    rwn::desktop::InputReceiver receiver(backend);
    const auto authorization = desktop_authorization();
    RWN_CHECK(receiver.accept_input_epoch(1, false));
    RWN_CHECK(receiver.receive(
        {.kind = rwn::desktop::InputKind::raw_key,
         .sequence = 1,
         .occurred_at_us = 100,
         .value_a = 0x04,
         .pressed = true,
         .text = {}},
        true, authorization));
    rwn::test::require_throws<std::invalid_argument>(
        [&] { static_cast<void>(receiver.accept_input_epoch(2, false)); },
        "new input epoch without release");
    RWN_CHECK(receiver.accept_input_epoch(2, true));
    RWN_CHECK(receiver.input_epoch() == 2);
    RWN_CHECK(backend.keys.size() == 2);
    RWN_CHECK(!backend.keys.back().second);
    RWN_CHECK(!receiver.accept_input_epoch(1, false));
}

void full_snapshot_transactions_are_exact_atomic_and_recoverable() {
    using namespace rwn::desktop;
    constexpr std::uint32_t width = 64;
    constexpr std::uint32_t height = 32;
    constexpr std::uint32_t stride = width * 4U;
    std::vector<std::byte> source(
        static_cast<std::size_t>(stride) * height);
    for (std::size_t index = 0; index < source.size(); ++index) {
        source[index] = static_cast<std::byte>(
            (index * 131U + index / stride * 17U) & 0xffU);
    }
    const auto expected_digest = rwn::core::sha256(source);
    const VisualMessageHeader first_header{
        .type = VisualMessageType::full_snapshot,
        .payload_size = 0,
        .session_generation = 77,
        .representation_epoch = 2,
        .visual_sequence = 2,
        .frame_id = 101,
        .captured_at_us = 1'000,
    };
    FullSnapshotAssemblyGuard guard;
    rwn::core::Sha256Accumulator streaming_digest;
    std::vector<std::byte> assembled;
    for (std::size_t offset = 0; offset < source.size(); offset += stride * 5U) {
        const auto size = std::min<std::size_t>(
            stride * 5U, source.size() - offset);
        VisualFullSnapshotChunk chunk{
            .surface_width = width,
            .surface_height = height,
            .row_stride = stride,
            .pixel_format = CanonicalPixelFormat::bgra8_premultiplied_srgb,
            .total_bytes = static_cast<std::uint32_t>(source.size()),
            .chunk_offset = static_cast<std::uint32_t>(offset),
            .chunk = std::vector<std::byte>(
                source.begin() + static_cast<std::ptrdiff_t>(offset),
                source.begin() + static_cast<std::ptrdiff_t>(offset + size)),
        };
        const auto decoded = decode_visual_full_snapshot_chunk(
            encode_visual_full_snapshot_chunk(chunk));
        if (offset == 0) {
            RWN_CHECK(guard.begin(first_header, decoded));
        } else {
            RWN_CHECK(guard.accept(first_header, decoded));
        }
        assembled.insert(
            assembled.end(), decoded.chunk.begin(), decoded.chunk.end());
        streaming_digest.update(decoded.chunk);
    }
    const auto commit_payload = VisualFrameCommit{.base_frame_id = 0};
    auto commit_header = first_header;
    commit_header.type = VisualMessageType::frame_commit;
    commit_header.visual_sequence = 20;
    RWN_CHECK(guard.ready_to_commit(commit_header, commit_payload));
    RWN_CHECK(assembled == source);
    RWN_CHECK(rwn::core::sha256(assembled) == expected_digest);
    RWN_CHECK(streaming_digest.bytes_received() == source.size());
    RWN_CHECK(streaming_digest.finish() == expected_digest);
    rwn::test::require_throws<std::logic_error>(
        [&] { streaming_digest.update(source); },
        "snapshot digest update after finish");
    rwn::test::require_throws<std::logic_error>(
        [&] { static_cast<void>(streaming_digest.finish()); },
        "snapshot digest finish twice");

    auto altered_source = source;
    altered_source.back() ^= std::byte{0x01};
    rwn::core::Sha256Accumulator altered_digest;
    const auto altered_bytes = std::span{altered_source};
    altered_digest.update(altered_bytes.first(altered_source.size() / 2U));
    altered_digest.update(altered_bytes.last(
        altered_source.size() - altered_source.size() / 2U));
    RWN_CHECK(altered_digest.finish() != expected_digest);

    FullSnapshotAssemblyGuard incomplete;
    const auto first = decode_visual_full_snapshot_chunk(
        encode_visual_full_snapshot_chunk({
            .surface_width = width,
            .surface_height = height,
            .row_stride = stride,
            .total_bytes = static_cast<std::uint32_t>(source.size()),
            .chunk_offset = 0,
            .chunk = std::vector<std::byte>(
                source.begin(), source.begin() + stride),
        }));
    RWN_CHECK(incomplete.begin(first_header, first));
    RWN_CHECK(!incomplete.ready_to_commit(commit_header, commit_payload));
    auto wrong_session = first_header;
    wrong_session.session_generation = 78;
    auto second = first;
    second.chunk_offset = stride;
    RWN_CHECK(!incomplete.accept(wrong_session, second));
    second.chunk_offset = 0;
    RWN_CHECK(!incomplete.accept(first_header, second));
    incomplete.cancel();
    RWN_CHECK(!incomplete.active());

    CanonicalFramebufferState state;
    RWN_CHECK(state.enter_representation(VisualRepresentation::video, 1));
    RWN_CHECK(state.commit_video(1, 100));
    RWN_CHECK(state.enter_representation(VisualRepresentation::snapshot, 2));
    RWN_CHECK(state.commit_snapshot(2, 101));
    const auto ack = state.take_commit_ack(77, expected_digest);
    RWN_CHECK(ack.has_value());
    RWN_CHECK(ack->canonical_sha256 == expected_digest);
    RWN_CHECK(frame_commit_ack_matches(
        *ack, 77, 2, 101, expected_digest));
    RWN_CHECK(!frame_commit_ack_matches(
        *ack, 78, 2, 101, expected_digest));
    RWN_CHECK(!frame_commit_ack_matches(
        *ack, 77, 3, 101, expected_digest));
    auto wrong_digest = expected_digest;
    wrong_digest.front() ^= std::byte{0xff};
    RWN_CHECK(!frame_commit_ack_matches(
        *ack, 77, 2, 101, wrong_digest));
    RWN_CHECK(state.enter_representation(VisualRepresentation::video, 3));
    RWN_CHECK(!state.commit_snapshot(2, 102));
    RWN_CHECK(state.commit_video(3, 102));
    RWN_CHECK(state.quality() == FramebufferQuality::lossy);
    RWN_CHECK(state.enter_representation(VisualRepresentation::snapshot, 4));
    RWN_CHECK(state.enter_representation(VisualRepresentation::video, 5));
    RWN_CHECK(state.commit_video(5, 103));
    RWN_CHECK(state.quality() == FramebufferQuality::lossy);
    RWN_CHECK(state.enter_representation(VisualRepresentation::snapshot, 6));
    RWN_CHECK(state.commit_snapshot(6, 104));
    RWN_CHECK(state.quality() == FramebufferQuality::exact);
    RWN_CHECK(!state.enter_representation(VisualRepresentation::video, 5));

    for (std::uint64_t cycle = 0; cycle < 32; ++cycle) {
        const auto video_epoch = 7U + cycle * 2U;
        const auto snapshot_cycle_epoch = video_epoch + 1U;
        const auto video_frame = 200U + cycle * 2U;
        const auto snapshot_frame = video_frame + 1U;
        RWN_CHECK(state.enter_representation(
            VisualRepresentation::video, video_epoch));
        RWN_CHECK(state.commit_video(video_epoch, video_frame));
        RWN_CHECK(state.quality() == FramebufferQuality::lossy);
        RWN_CHECK(!state.commit_snapshot(
            snapshot_cycle_epoch - 1U, snapshot_frame));
        RWN_CHECK(state.enter_representation(
            VisualRepresentation::snapshot, snapshot_cycle_epoch));

        FullSnapshotAssemblyGuard transaction;
        auto cycle_header = first_header;
        cycle_header.representation_epoch = snapshot_cycle_epoch;
        cycle_header.frame_id = snapshot_frame;
        const VisualFullSnapshotChunk whole{
            .surface_width = width,
            .surface_height = height,
            .row_stride = stride,
            .pixel_format =
                CanonicalPixelFormat::bgra8_premultiplied_srgb,
            .total_bytes = static_cast<std::uint32_t>(source.size()),
            .chunk_offset = 0,
            .chunk = source,
        };
        RWN_CHECK(transaction.begin(cycle_header, whole));
        auto cycle_commit_header = cycle_header;
        cycle_commit_header.type = VisualMessageType::frame_commit;
        RWN_CHECK(transaction.ready_to_commit(
            cycle_commit_header, {.base_frame_id = 0}));
        RWN_CHECK(state.commit_snapshot(
            snapshot_cycle_epoch, snapshot_frame));
        const auto cycle_ack = state.take_commit_ack(77, expected_digest);
        RWN_CHECK(cycle_ack.has_value());
        RWN_CHECK(frame_commit_ack_matches(
            *cycle_ack, 77, snapshot_cycle_epoch,
            snapshot_frame, expected_digest));

        transaction.cancel();
        RWN_CHECK(!transaction.ready_to_commit(
            cycle_commit_header, {.base_frame_id = 0}));
        RWN_CHECK(state.quality() == FramebufferQuality::exact);
        RWN_CHECK(!state.commit_snapshot(
            snapshot_cycle_epoch - 1U, snapshot_frame + 1U));
    }
}

void snapshot_wire_drain_is_bounded_and_converges_to_latest() {
    using namespace rwn::desktop;
    constexpr std::uint32_t stride = 1920U * 4U;
    constexpr std::uint32_t total = stride * 1080U;
    SnapshotWireDrainPlan drain;
    RWN_CHECK(drain.begin(100, total, stride));
    std::uint32_t emitted{};
    std::size_t bursts{};
    while (!drain.complete()) {
        const auto ranges = drain.take_burst();
        RWN_CHECK(!ranges.empty());
        std::uint32_t burst_bytes{};
        for (const auto& range : ranges) {
            RWN_CHECK(range.offset == emitted);
            RWN_CHECK(range.size <= maximum_snapshot_wire_chunk_bytes);
            RWN_CHECK(range.size % stride == 0);
            emitted += range.size;
            burst_bytes += range.size;
            RWN_CHECK(range.final == (emitted == total));
        }
        RWN_CHECK(burst_bytes <= 512U * 1024U);
        ++bursts;
        if (bursts == 2) {
            drain.observe_latest_source(101);
            drain.observe_latest_source(103);
            drain.observe_latest_source(103);
            RWN_CHECK(drain.superseded());
        }
    }
    RWN_CHECK(emitted == total);
    RWN_CHECK(bursts > 1);
    RWN_CHECK(drain.source_frame_id() == 100);
    RWN_CHECK(drain.latest_source_frame_id() == 103);
    RWN_CHECK(drain.superseded_sources() == 2);
    RWN_CHECK(drain.take_burst().empty());
    drain.cancel();
    RWN_CHECK(!drain.active());

    RWN_CHECK(!drain.begin(0, total, stride));
    RWN_CHECK(!drain.begin(100, total - 1U, stride));
    RWN_CHECK(!drain.begin(100, total, stride, stride - 1U));
    RWN_CHECK(!drain.begin(
        100, total, stride,
        static_cast<std::uint32_t>(maximum_snapshot_wire_chunk_bytes + 1U)));
}

void visual_evidence_compares_latency_quality_and_exact_residency() {
    using namespace rwn::desktop;
    std::vector<VisualTraceEvent> baseline;
    std::vector<VisualTraceEvent> hybrid;
    for (std::uint64_t frame = 1; frame <= 40; ++frame) {
        const auto mac_time = 1'000U + frame * 20'000U;
        const auto windows_time = 2'000U + frame * 20'000U;
        baseline.push_back({
            .host = VisualTraceHost::mac,
            .session_generation = 1,
            .representation_epoch = 1,
            .event_sequence = frame * 2U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::sck_callback,
            .local_monotonic_us = mac_time,
            .sck_status = VisualSckStatus::complete,
            .valid_image = true,
        });
        baseline.push_back({
            .host = VisualTraceHost::mac,
            .session_generation = 1,
            .representation_epoch = 1,
            .event_sequence = frame * 2U + 1U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::wire_write_complete,
            .local_monotonic_us = mac_time + 8'000U,
        });
        baseline.push_back({
            .host = VisualTraceHost::windows,
            .session_generation = 1,
            .representation_epoch = 1,
            .event_sequence = frame * 2U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::wire_receive,
            .local_monotonic_us = windows_time,
        });
        baseline.push_back({
            .host = VisualTraceHost::windows,
            .session_generation = 1,
            .representation_epoch = 1,
            .event_sequence = frame * 2U + 1U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::present_submitted,
            .local_monotonic_us = windows_time + 1'000U,
        });

        hybrid.push_back({
            .host = VisualTraceHost::mac,
            .session_generation = 2,
            .representation_epoch = 7,
            .event_sequence = frame * 3U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::sck_callback,
            .local_monotonic_us = mac_time,
            .sck_status = VisualSckStatus::complete,
            .valid_image = true,
        });
        hybrid.push_back({
            .host = VisualTraceHost::mac,
            .session_generation = 2,
            .representation_epoch = 7,
            .event_sequence = frame * 3U + 1U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::raw_rect_write_complete,
            .local_monotonic_us = mac_time + 2'000U,
        });
        hybrid.push_back({
            .host = VisualTraceHost::mac,
            .session_generation = 2,
            .representation_epoch = 7,
            .event_sequence = frame * 3U + 2U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::ack_accepted,
            .local_monotonic_us = mac_time + 3'000U,
        });
        hybrid.push_back({
            .host = VisualTraceHost::windows,
            .session_generation = 2,
            .representation_epoch = 7,
            .event_sequence = frame * 3U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::raw_rect_receive,
            .local_monotonic_us = windows_time,
        });
        hybrid.push_back({
            .host = VisualTraceHost::windows,
            .session_generation = 2,
            .representation_epoch = 7,
            .event_sequence = frame * 3U + 1U,
            .frame_id = frame,
            .stage = VisualLifecycleStage::present_submitted,
            .local_monotonic_us = windows_time + 500U,
        });
    }
    hybrid.push_back({
        .host = VisualTraceHost::windows,
        .session_generation = 2,
        .representation_epoch = 7,
        .event_sequence = 500,
        .frame_id = 40,
        .stage = VisualLifecycleStage::gpu_exact_verify,
        .local_monotonic_us = 999'000,
        .stage_duration_us = 900,
        .payload_bytes = 16'384,
    });
    hybrid.push_back({
        .host = VisualTraceHost::windows,
        .session_generation = 2,
        .representation_epoch = 7,
        .event_sequence = 501,
        .frame_id = 40,
        .stage = VisualLifecycleStage::h264_quality_compare,
        .local_monotonic_us = 999'100,
        .payload_bytes = 8'294'400,
        .verification_mismatches = 300,
        .absolute_error_sum = 900,
        .squared_error_sum = 3'300,
    });
    hybrid.push_back({
        .host = VisualTraceHost::mac,
        .session_generation = 2,
        .representation_epoch = 7,
        .event_sequence = 502,
        .frame_id = 40,
        .stage = VisualLifecycleStage::representation_state,
        .local_monotonic_us = 999'200,
        .representation_mode = VisualRepresentationMode::rect_exact,
        .fallback_reason = VisualFallbackReason::dirty_ratio,
        .exact_residency_ratio_ppm = 875'000,
        .representation_switches = 4,
        .rect_superseded_sources = 12,
    });

    const auto comparison = compare_visual_evidence(
        baseline, hybrid, "typing", 30, 200'000);
    RWN_CHECK(comparison.latency_gate_has_enough_samples);
    RWN_CHECK(comparison.latency_gate_passed);
    RWN_CHECK(comparison.correctness_gate_passed);
    RWN_CHECK(comparison.quality_gate_has_evidence);
    RWN_CHECK(comparison.quality_gate_passed);
    RWN_CHECK(comparison.baseline.h264_local_pipeline.p95_us == 9'000U);
    RWN_CHECK(comparison.hybrid.raw_local_pipeline.p95_us == 2'500U);
    RWN_CHECK(comparison.hybrid.raw_ack_round_trip.p95_us == 1'000U);
    RWN_CHECK(comparison.hybrid.exact_residency_ratio_ppm == 875'000U);
    RWN_CHECK(comparison.hybrid.quality_mismatched_bytes == 300U);
    RWN_CHECK(comparison.hybrid.exact_mismatched_bytes == 0U);
    RWN_CHECK(comparison.hybrid.fallbacks.size() == 1U);
    const auto json = render_visual_evidence_json(comparison);
    RWN_CHECK(json.find("\"latency_passed\":true") != std::string::npos);
    RWN_CHECK(json.find("\"dirty_ratio\"") != std::string::npos);
    // Anti-correlated host costs: p95(A)+p95(B)=1800, but p95(A+B)=1000.
    auto anti = baseline;
    for (auto& event : anti) {
        const auto mac_duration = event.frame_id <= 20 ? 100U : 900U;
        const auto win_duration = 1000U - mac_duration;
        const auto time = event.frame_id * 20'000U;
        if (event.host == VisualTraceHost::mac)
            event.local_monotonic_us = time + 1'000U +
                (event.stage == VisualLifecycleStage::wire_write_complete ? mac_duration : 0U);
        else
            event.local_monotonic_us = time + 100'000'000U +
                (event.stage == VisualLifecycleStage::present_submitted ? win_duration : 0U);
    }
    const auto paired = analyze_visual_evidence(anti);
    RWN_CHECK(paired.h264_local_pipeline.count == 40);
    RWN_CHECK(paired.h264_local_pipeline.p95_us == 1000);
    for (auto& event : anti)
        if (event.host == VisualTraceHost::windows) event.session_generation = 999;
    RWN_CHECK(analyze_visual_evidence(anti).h264_local_pipeline.count == 0);
    const auto missing_raw = compare_visual_evidence(baseline, {}, "missing-raw");
    RWN_CHECK(missing_raw.raw_p95_improvement_ppm == 0);
    RWN_CHECK(!missing_raw.latency_gate_has_enough_samples);
    RWN_CHECK(!missing_raw.promotion_gate_passed);
}

}  // namespace

int main([[maybe_unused]] const int argc, [[maybe_unused]] char** argv) {
    rwn::test::Runner runner;
#if defined(RWN_TEST_WINDOWS_PLATFORM)
    // Machine-scope stores need an administrator. ctest reports exit 77 as
    // skipped (SKIP_RETURN_CODE), so an unelevated run is never a silent pass.
    if (argc == 2 && std::string_view(argv[1]) == "--machine-scope") {
        if (!process_is_elevated()) {
            std::cout << "[SKIP] enrollment_journal_at_machine_scope_dacl: "
                         "requires an elevated (administrator) process\n";
            return 77;
        }
        runner.run("enrollment journal at machine scope has SYSTEM and Administrators DACL",
                   enrollment_journal_at_machine_scope_dacl);
        runner.run("machine-scope saves keep their protected DACL", machine_scope_saves_keep_protection);
        return runner.exit_code();
    }
#endif
    runner.run("pairing requires both confirmations and durable completion", pairing_consent_tests::workflow);
    runner.run("pairing consent takes interleaved callers out of order",
               pairing_consent_tests::interleaved_callers);
    runner.run("independent TCP channels bind and revoke together", channel_tests::workflow);
    runner.run("text clipboard epoch and concurrent copy convergence",text_clipboard_tests::workflow);
    runner.run("long clipboard texts go in bounded parts",text_clipboard_tests::parts_workflow);
    runner.run("desktop sound outlives a lost output device",pcm_stream_tests::capture_comes_back);
    runner.run("desktop sound stays live after a stall",pcm_stream_tests::playout_stays_live);
    runner.run("desktop sound returns with its speaker",pcm_stream_tests::speaker_comes_back);
    runner.run("bidirectional clipboard sidecars require opt in and suppress echoes",text_clipboard_tests::pump_workflow);
    runner.run("a clipboard that cannot be used is told once",text_clipboard_tests::refused_workflow);
    runner.run("snapshot GPU batch remains row aligned independent of wire chunks", [] {
        constexpr std::size_t budget = 1024U * 1024U;
        for (const std::size_t width : {1920U, 1919U, 1280U, 1U}) {
            const auto stride = width * 4;
            const auto limit = rwn::desktop::snapshot_upload_batch_size(stride, budget);
            rwn::test::require(limit <= budget && limit % stride == 0 && limit > 0,
                               "bounded whole-row batches");
            for (const std::size_t wire : {65536U, 32771U, 7001U}) {
                const auto total = stride * 1080;
                std::size_t pending{}, uploaded{};
                for (std::size_t offset = 0; offset < total;) {
                    const auto chunk = std::min(wire, total - offset);
                    std::size_t consumed{};
                    while (consumed < chunk) {
                        const auto count = std::min(chunk - consumed, limit - pending);
                        consumed += count;
                        pending += count;
                        if (pending == limit || offset + consumed == total) {
                            rwn::test::require(uploaded % stride == 0 && pending % stride == 0,
                                               "every GPU offset and length row aligned");
                            uploaded += pending;
                            pending = 0;
                        }
                    }
                    offset += chunk;
                }
                rwn::test::require(uploaded == total && pending == 0, "all bytes drain exactly");
            }
        }
        rwn::test::require_throws<std::invalid_argument>([] {
            rwn::desktop::snapshot_upload_batch_size(0, budget);
        }, "zero stride rejected");
        rwn::test::require_throws<std::invalid_argument>([] {
            rwn::desktop::snapshot_upload_batch_size(budget + 1, budget);
        }, "oversized row rejected");
    });
    runner.run("pointer click pairs preserve multi-click and reset after drag", [] {
        rwn::desktop::PointerClickTracker clicks;
        const auto edge = [&](bool down, std::uint64_t time) {
            return clicks.button(1, down, 100, 100, time, 500'000);
        };
        rwn::test::require(edge(true, 1000) == 1, "first down");
        rwn::test::require(edge(false, 2000) == 1, "first up");
        rwn::test::require(edge(true, 100000) == 2, "double down");
        rwn::test::require(edge(false, 110000) == 2, "double up");
        rwn::test::require(edge(true, 200000) == 3, "triple down");
        rwn::test::require(edge(false, 210000) == 3, "triple up");
        rwn::test::require(edge(true, 900000) == 1, "timeout resets");
        clicks.move(120, 100);
        clicks.move(100, 100);
        rwn::test::require(edge(false, 910000) == 1, "drag up retains count");
        rwn::test::require(edge(true, 920000) == 1, "drag breaks next click chain");
        rwn::test::require(edge(false, 930000) == 1, "new click up");
        rwn::test::require(clicks.button(2, true, 100, 100, 940000, 500000) == 1, "other button starts single");
        rwn::test::require(clicks.button(2, false, 100, 100, 950000, 500000) == 1, "right up");
        rwn::test::require(edge(true, 960000) == 1, "button switch resets");
        rwn::test::require(edge(false, 970000) == 1, "left up");
        rwn::test::require(edge(true, 500) == 1, "clock regression resets");
        rwn::test::require_throws<std::invalid_argument>([&] {
            clicks.button(0, true, 0, 0, 1, 500000);
        }, "invalid button rejected");
    });
    runner.run("build and artifact wire round-trips evidence", build_and_artifact_control_wire_round_trips_evidence);
    runner.run("workspace control wire round-trips sync transaction", workspace_control_wire_round_trips_sync_transaction);
    runner.run("build stream binds Session revision and evidence", build_stream_binds_session_revision_and_runtime_evidence);
    runner.run("artifact stream resumes and verifies immutable download", artifact_stream_resumes_and_verifies_immutable_download);
    runner.run("deployment stream binds capability revision and evidence", deployment_stream_binds_capability_revision_and_evidence);
    runner.run("workspace mirror transaction applies verified revision", workspace_mirror_transaction_applies_verified_revision);
    runner.run("workspace stream services bind session and commit", workspace_stream_services_bind_session_and_commit);
    runner.run("product runtime configs are strict and complete", product_runtime_configs_are_strict_and_complete);
    runner.run("Node control stream opens policy-scoped session", node_control_stream_opens_policy_scoped_session);
    runner.run("Apple Network contract accepts explicit paired identities", apple_network_contract_accepts_explicit_paired_identities);
    runner.run("pairing selector round-trips and rejects bad magic", pairing_selector_round_trips_and_rejects_bad_magic);
    runner.run("trust registry round-trips devices", trust_registry_round_trips_devices);
    runner.run("trust registry rejects truncated file", trust_registry_rejects_truncated_file);
    runner.run("trust registry remove hides device", trust_registry_remove_hides_device);
    runner.run("trust registry missing file is empty", trust_registry_missing_file_is_empty);
    runner.run("trust registry defaults and name bounds", trust_registry_defaults_and_name_bounds);
    runner.run("trust registry load is strict", trust_registry_load_is_strict);
    runner.run("policy rejects second session as busy", policy_rejects_second_session_as_busy);
    runner.run("policy rejected device cools down 10s", policy_rejected_device_cools_down_10s);
    runner.run("policy grace admits reconnect within 2min without tray",
               policy_grace_admits_reconnect_within_2min_without_tray);
    runner.run("policy idle expiry cancels grace", policy_idle_expiry_cancels_grace);
    runner.run("policy host disconnect cools down 10s", policy_host_disconnect_cools_down_10s);
    runner.run("policy activity extends 15min", policy_activity_extends_15min);
    runner.run("keyboard state and acks are not activity", keyboard_state_and_acks_are_not_activity);
    runner.run("reverse control session_close round-trips", reverse_control_session_close_round_trips);
    runner.run("visual capability offer round-trips and is strict",
               visual_negotiation_tests::offer_round_trips_and_is_strict);
    runner.run("an unreadable visual offer is no offer", visual_negotiation_tests::unreadable_offer_is_no_offer);
    runner.run("hybrid: snapshot, exact, RAW_RECT and back to video", hybrid_visual_tests::moves_through_snapshot_exact_and_back_to_video);
    runner.run("hybrid: a change while quiescing cancels the snapshot", hybrid_visual_tests::a_change_while_quiescing_cancels_the_snapshot);
    runner.run("hybrid: the cooldown delays the next snapshot", hybrid_visual_tests::the_cooldown_delays_the_next_snapshot);
    runner.run("hybrid: recovery and timeouts return to video", hybrid_visual_tests::recovery_and_timeouts_return_to_video);
    runner.run("hybrid: a newer source supersedes the snapshot on the wire", hybrid_visual_tests::a_newer_source_supersedes_the_snapshot_on_the_wire);
    runner.run("hybrid: exact-only never uses video", hybrid_visual_tests::exact_only_never_uses_video);
    runner.run("hybrid: a RAW_RECT ACK with another digest resyncs", hybrid_visual_tests::a_rect_ack_with_another_digest_resyncs);
    runner.run("hybrid: a slow snapshot ACK is accepted", hybrid_visual_tests::a_slow_snapshot_ack_is_accepted);
    runner.run("hybrid: a Viewer that always answers late gets an exact picture",
               hybrid_visual_tests::a_viewer_that_always_answers_late_gets_an_exact_picture);
    runner.run("hybrid: the wait for a late answer is bounded",
               hybrid_visual_tests::the_wait_for_a_late_answer_is_bounded);
    runner.run("hybrid: the slow-link options are off by default", hybrid_visual_tests::the_slow_link_options_are_off_by_default);
    runner.run("hybrid: a small change keeps the snapshot", hybrid_visual_tests::a_small_change_keeps_the_snapshot);
    runner.run("hybrid: cancels back off the next snapshot", hybrid_visual_tests::cancels_back_off_the_next_snapshot);
    runner.run("hybrid: a blinking caret on a slow link", hybrid_visual_tests::a_blinking_caret_on_a_slow_link);
    runner.run("hybrid: one stall is not a slow link", hybrid_visual_tests::one_stall_is_not_a_slow_link);
    runner.run("hybrid: a link that became fast gets exact pixels again", hybrid_visual_tests::a_link_that_became_fast_gets_exact_pixels_again);
    runner.run("hybrid: the CPU source judges like the tile analyzer", hybrid_visual_tests::the_cpu_source_judges_like_the_tile_analyzer);
    runner.run("hybrid: dirty tiles merge into rectangles", hybrid_visual_tests::dirty_tiles_merge_into_rectangles);
    runner.run("progressive: video to exact through patches", hybrid_visual_tests::progressive_moves_from_video_to_exact_through_patches);
    runner.run("progressive: patches stay within the budget", hybrid_visual_tests::patches_stay_within_the_budget);
    runner.run("progressive: a wrong digest repaints everything", hybrid_visual_tests::a_wrong_digest_repaints_everything);
    runner.run("progressive: a large change keeps the mirror", hybrid_visual_tests::a_large_change_returns_to_video_and_keeps_the_mirror);
    runner.run("progressive: typing patches without video", hybrid_visual_tests::typing_in_exact_patches_without_video);
    runner.run("progressive: recovery repaints everything", hybrid_visual_tests::recovery_repaints_everything);
    runner.run("progressive: receipts for earlier video open the window", hybrid_visual_tests::receipts_for_earlier_video_open_the_window);
    runner.run("hybrid: capacity is learned while patching", hybrid_visual_tests::capacity_is_learned_while_patching);
    runner.run("hybrid: video receipts do not raise capacity", hybrid_visual_tests::video_receipts_do_not_raise_capacity);
    runner.run("hybrid: forget clears capacity", hybrid_visual_tests::forget_clears_capacity);
    runner.run("objects: a scroll is copied, not sent as video", hybrid_visual_tests::a_scroll_is_copied_not_sent_as_video);
    runner.run("objects: a drag uses the pointer hint", hybrid_visual_tests::a_drag_uses_the_pointer_hint);
    runner.run("objects: a drag released with its last move is copied", hybrid_visual_tests::a_drag_released_with_its_last_move_is_copied);
    runner.run("objects: no moves without objects", hybrid_visual_tests::no_moves_without_objects);
    runner.run("objects: no moves while detection is off", hybrid_visual_tests::no_moves_while_detection_is_off);
    runner.run("objects: a big residual still goes to video", hybrid_visual_tests::a_big_residual_still_goes_to_video);
    runner.run("objects: commits pipeline", hybrid_visual_tests::commits_pipeline_with_objects);
    runner.run("objects: a digest mismatch still starts over", hybrid_visual_tests::a_digest_mismatch_still_starts_over);
    runner.run("objects: slow links get coarse, then exact", hybrid_visual_tests::slow_links_get_coarse_then_exact);
    runner.run("objects: a full pipeline waits instead of video", hybrid_visual_tests::a_full_pipeline_waits_instead_of_video);
    runner.run("objects: a busy link stays a scroll", hybrid_visual_tests::a_busy_link_stays_a_scroll);
    runner.run("objects: a sideways scroll with late ACKs stays exact", hybrid_visual_tests::a_sideways_scroll_with_late_acks_stays_exact);
    runner.run("viewer: a skipped IDR still opened the epoch", video_epoch_gate_tests::a_skipped_idr_still_opened_the_epoch);
    runner.run("viewer: a P-frame cannot open an epoch", video_epoch_gate_tests::a_p_frame_cannot_open_an_epoch);
    runner.run("viewer: a new generation needs its own IDR", video_epoch_gate_tests::a_new_generation_needs_its_own_idr);
    runner.run("visual capability answer round-trips", visual_negotiation_tests::viewer_answer_round_trips);
    runner.run("visual negotiation takes the intersection",
               visual_negotiation_tests::negotiation_takes_the_intersection);
    runner.run("exact framebuffer base survives video", visual_negotiation_tests::exact_base_survives_video);
    runner.run("visual: both H.265 negotiates H.265", visual_negotiation_tests::both_h265_negotiates_hevc);
    runner.run("visual: no H.265 decoder takes H.264", visual_negotiation_tests::answer_without_h265_decoder_takes_h264);
    runner.run("visual: an old Viewer answer negotiates H.264", visual_negotiation_tests::an_old_viewer_answer_negotiates_h264);
    runner.run("visual: H.265 alone is a valid negotiation", visual_negotiation_tests::h265_only_is_a_valid_negotiation);
    runner.run("visual: no decoder answers zero", visual_negotiation_tests::no_decoder_answers_zero);
    runner.run("visual: H.265 units are allowed like H.264", visual_negotiation_tests::h265_message_is_allowed_like_h264);
    runner.run("lz4: blocks round-trip", lz4_block_tests::round_trips);
    runner.run("lz4: flat blocks compress", lz4_block_tests::compresses_flat_blocks);
    runner.run("lz4: malformed blocks are rejected", lz4_block_tests::rejects_malformed_blocks);
    runner.run("progressive: negotiated when both name it", visual_negotiation_tests::progressive_is_negotiated_when_both_name_it);
    runner.run("progressive: survives without video", visual_negotiation_tests::progressive_survives_without_video);
    runner.run("progressive: an old answer has none", visual_negotiation_tests::an_old_answer_has_no_progressive);
    runner.run("progressive: lz4_rect round-trips", visual_negotiation_tests::lz4_rect_round_trips);
    runner.run("progressive: lz4_rect payload limits", visual_negotiation_tests::lz4_rect_payload_limits);
    runner.run("progressive: exact_restore round-trips", visual_negotiation_tests::exact_restore_round_trips_and_limits);
    runner.run("progressive: visual_receipt is eight bytes", visual_negotiation_tests::visual_receipt_is_eight_bytes);
    runner.run("objects: surface_copy round-trips", visual_negotiation_tests::surface_copy_round_trips);
    runner.run("objects: surface_copy rejects the cache plane", visual_negotiation_tests::surface_copy_rejects_cache_surface);
    runner.run("objects: surface_copy is 28 bytes", visual_negotiation_tests::surface_copy_rejects_wrong_size);
    runner.run("objects: coarse rect round-trips and upscales", visual_negotiation_tests::coarse_rect_round_trips_and_upscales);
    runner.run("objects: objects need progressive", visual_negotiation_tests::objects_need_progressive);
    runner.run("objects: objects messages need objects", visual_negotiation_tests::objects_messages_need_objects);
    runner.run("flow: starts with 64 KiB", visual_flow_tests::starts_with_64_kib);
    runner.run("flow: in flight is written minus received", visual_flow_tests::in_flight_is_written_minus_received);
    runner.run("flow: budget follows rate and RTT", visual_flow_tests::budget_follows_rate_and_rtt);
    runner.run("flow: RTT is the minimum", visual_flow_tests::rtt_is_the_minimum);
    runner.run("flow: an idle link keeps its rate", visual_flow_tests::idle_link_keeps_its_rate);
    runner.run("flow: idle time is not transfer time", visual_flow_tests::idle_time_is_not_transfer_time);
    runner.run("flow: a short burst tells the rate", visual_flow_tests::a_short_burst_tells_the_rate);
    runner.run("activity: starts in work", activity_mode_tests::starts_in_work);
    runner.run("activity: playback after a second of video without input", activity_mode_tests::playback_after_a_second_of_video_without_input);
    runner.run("activity: pointer moves are not input", activity_mode_tests::pointer_moves_are_not_input);
    runner.run("activity: a key leaves playback at once", activity_mode_tests::a_key_leaves_playback_at_once);
    runner.run("activity: rapid needs input and a second of large changes", activity_mode_tests::rapid_needs_input_and_a_second_of_large_changes);
    runner.run("activity: a small change breaks the run", activity_mode_tests::a_small_change_breaks_the_run);
    runner.run("activity: a held button keeps input active", activity_mode_tests::a_held_button_keeps_input_active);
    runner.run("activity: release all clears held input", activity_mode_tests::release_all_clears_held_input);
    runner.run("activity: unbalanced releases do not wrap", activity_mode_tests::unbalanced_releases_do_not_wrap);
    runner.run("activity: older timestamps do not underflow", activity_mode_tests::older_timestamps_do_not_underflow);
    runner.run("activity: fewer than twenty frames a second is not continuous", activity_mode_tests::fewer_than_twenty_frames_a_second_is_not_continuous);
    runner.run("activity: pacing is sixty only with room", activity_mode_tests::pacing_is_sixty_only_with_room);
    runner.run("activity: repeated downs are one held key", activity_mode_tests::repeated_downs_are_one_held_key);
    runner.run("patcher: no mirror patches every block", progressive_patcher_tests::no_mirror_patches_every_block);
    runner.run("patcher: edge blocks are clipped", progressive_patcher_tests::edge_blocks_are_clipped);
    runner.run("patcher: an unchanged mirror only restores", progressive_patcher_tests::an_unchanged_mirror_only_restores);
    runner.run("patcher: patches only what differs", progressive_patcher_tests::patches_only_what_differs);
    runner.run("patcher: urgent first, then smallest", progressive_patcher_tests::urgent_blocks_come_first_then_smallest);
    runner.run("patcher: a size change invalidates the mirror", progressive_patcher_tests::size_change_invalidates_the_mirror);
    runner.run("patcher: judge matches the selector", progressive_patcher_tests::judge_matches_the_selector);
    runner.run("patcher: patches are the changed pixels only", progressive_patcher_tests::patches_are_the_changed_pixels_only);
    runner.run("patcher: a copy moves the mirror like the Viewer", progressive_patcher_tests::copy_moves_the_mirror_like_the_viewer);
    runner.run("patcher: copy then plan leaves the edge", progressive_patcher_tests::copy_then_plan_leaves_the_edge);
    runner.run("patcher: deferred blocks go coarse then exact", progressive_patcher_tests::deferred_blocks_go_coarse_then_exact);
    runner.run("patcher: coarse blocks leave the residual", progressive_patcher_tests::coarse_blocks_leave_the_residual);
    runner.run("patcher: copies defer only where stale pixels land", progressive_patcher_tests::copies_defer_only_where_stale_pixels_land);
    runner.run("patcher: coarse blocks are not shown", progressive_patcher_tests::coarse_blocks_are_not_shown);
    runner.run("moves: a vertical scroll", move_finder_tests::finds_a_vertical_scroll);
    runner.run("moves: a horizontal scroll", move_finder_tests::finds_a_horizontal_scroll);
    runner.run("moves: a drag from the hint", move_finder_tests::finds_a_drag_from_the_hint);
    runner.run("moves: a drag from its rows", move_finder_tests::finds_a_drag_from_its_rows);
    runner.run("moves: none for a new picture", move_finder_tests::no_move_for_a_new_picture);
    runner.run("moves: none when nothing changed", move_finder_tests::no_move_when_nothing_changed);
    runner.run("moves: a wrong hint is never taken", move_finder_tests::a_wrong_hint_is_never_taken);
    runner.run("moves: edges are found to the pixel", move_finder_tests::edges_are_found_to_the_pixel);
    runner.run("moves: pixels not moved are the new rows", move_finder_tests::pixels_not_moved_are_the_new_rows);
    runner.run("moves: a hint matching only white loses", move_finder_tests::a_hint_matching_only_white_loses);
    runner.run("packer: round trips", byte_packer_tests::round_trips);
    runner.run("packer: text packs below LZ4", byte_packer_tests::text_packs_below_lz4);
    runner.run("packer: long codes are limited", byte_packer_tests::one_symbol_and_skewed_streams_round_trip);
    runner.run("packer: damaged bytes are rejected", byte_packer_tests::damaged_bytes_are_rejected_or_sized);
    runner.run("batch: round trips", pixel_batch_tests::round_trips);
    runner.run("batch: bad geometry is rejected", pixel_batch_tests::bad_geometry_is_rejected);
    runner.run("batch: damaged batches are rejected", pixel_batch_tests::damaged_batches_are_rejected);
    runner.run("batch: batches need coded", pixel_batch_tests::batches_need_coded);
    runner.run("whole: with the last changed block", whole_picture_tests::a_picture_is_whole_with_its_last_changed_block);
    runner.run("whole: sharpening after video", whole_picture_tests::sharpening_after_video_is_whole_all_along);
    runner.run("whole: a restore", whole_picture_tests::a_restore_makes_the_picture_whole);
    runner.run("whole: a move with its edge", whole_picture_tests::a_moved_block_is_torn_until_its_edge_is_there);
    runner.run("whole: a change taken back", whole_picture_tests::a_change_taken_back_needs_nothing);
    runner.run("whole: missing blocks before sharpening", whole_picture_tests::missing_blocks_go_before_sharpening);
    runner.run("whole: every picture shown is one capture", whole_picture_tests::every_picture_shown_is_one_capture);
    runner.run("whole: a picture is finished before the next", whole_picture_tests::a_picture_is_finished_before_the_next);
    runner.run("whole: a slow picture gives way", whole_picture_tests::a_picture_that_takes_too_long_gives_way);
    runner.run("whole: a move that explains everything", whole_picture_tests::a_move_that_explains_everything_is_marked);
    runner.run("whole: nothing is marked for an older Viewer", whole_picture_tests::nothing_is_marked_for_an_older_viewer);
    runner.run("whole: a film without video goes on", whole_picture_tests::a_film_without_video_goes_on);
    runner.run("whole: a jump beside a film without video", whole_picture_tests::a_jump_beside_a_film_without_video_gets_sharp);
    runner.run("whole: a lost encoder after a jump", whole_picture_tests::a_lost_encoder_leaves_nothing_put_off);
    runner.run("whole: only with progressive patches", whole_picture_tests::whole_pictures_need_progressive);
    runner.run("whole: parts wait for the rest", whole_picture_tests::parts_wait_for_the_rest_of_the_picture);
    runner.run("whole: parts of an older host wait briefly", whole_picture_tests::parts_of_an_older_host_wait_briefly);
    runner.run("whole: an older host starts over", whole_picture_tests::an_older_host_that_starts_over_keeps_the_picture_moving);
    runner.run("cost: flat is free", coding_cost_tests::flat_is_free);
    runner.run("cost: text is cheap, photographs are not", coding_cost_tests::text_is_cheap_and_photographs_are_not);
    runner.run("cost: vector and scalar agree", coding_cost_tests::vector_and_scalar_agree);
    runner.run("coded: batches are bounded and not mixed", progressive_patcher_tests::batches_are_bounded_and_not_mixed);
    runner.run("coded: the cost of a change", progressive_patcher_tests::change_cost_counts_what_changed);
    runner.run("coded: a text page switch stays exact", hybrid_visual_tests::a_text_page_switch_stays_exact);
    runner.run("coded: a photo page still goes to video", hybrid_visual_tests::a_photo_page_still_goes_to_video);
    runner.run("coded: pages faster than the link go to video", hybrid_visual_tests::pages_turned_faster_than_the_link_go_to_video);
    runner.run("coded: a scroll is still copied", hybrid_visual_tests::a_scroll_is_still_copied_when_coded);
    runner.run("coded: a playing picture goes to video", hybrid_visual_tests::a_playing_picture_goes_to_video);
    runner.run("coded: one character is one small batch", hybrid_visual_tests::one_character_is_one_small_batch);
    runner.run("coded: eight commits wait for their ACKs", hybrid_visual_tests::eight_commits_wait_for_their_acks);
    runner.run("coded: a long scroll of text stays exact", hybrid_visual_tests::a_long_scroll_of_text_stays_exact);
    runner.run("coded: a scroll that uncovers a photo goes to video", hybrid_visual_tests::a_scroll_that_uncovers_a_photo_goes_to_video);
    runner.run("coded: a fast drag over a photo is copied", hybrid_visual_tests::a_fast_drag_over_a_photo_is_copied);
    runner.run("reverse control secure_attention round-trips",
               host_service_tests::reverse_control_secure_attention_round_trips);
    runner.run("trust registry hosting round-trips", host_service_tests::trust_registry_hosting_round_trips);
    runner.run("trust registry audio round-trips", host_service_tests::trust_registry_audio_round_trips);
    runner.run("helper wire round-trips and is strict", host_service_tests::helper_wire_round_trips_and_is_strict);
    runner.run("service core decides from the registry and logs each step",
               host_service_tests::service_core_decides_from_the_registry_and_logs_each_step);
    runner.run("service core keeps grace across a helper restart",
               host_service_tests::service_core_keeps_grace_across_a_helper_restart);
    runner.run("service core keeps an always accept session",
               host_service_tests::service_core_keeps_an_always_accept_session);
    runner.run("service core pairing gate survives and resets on helper loss",
               host_service_tests::service_core_pairing_gate_survives_and_resets_on_helper_loss);
    runner.run("service core writes the registry with events",
               host_service_tests::service_core_writes_the_registry_with_events);
    runner.run("service core sends secure attention only in an input session",
               host_service_tests::service_core_sends_secure_attention_only_in_an_input_session);
    runner.run("service core management commands", host_service_tests::service_core_management_commands);
    runner.run("management caller must be the console user",
               host_service_tests::management_caller_must_be_the_console_user);
    runner.run("helper backoff doubles to 30 s", host_service_tests::helper_backoff_doubles_to_30s);
    runner.run("helper restarts on console session changes",
               host_service_tests::helper_restarts_on_console_session_changes);
    runner.run("session event overflow forces a restart", host_service_tests::session_event_overflow_forces_a_restart);
    runner.run("hosting off ends the session without grace",
               host_service_tests::hosting_off_ends_the_session_without_grace);
    runner.run("consent outcomes are told apart", host_service_tests::consent_outcomes_are_told_apart);
    runner.run("remove forgets the pairing after revoking",
               host_service_tests::remove_forgets_the_pairing_after_revoking);
    runner.run("renewal retry backs off to 5 min", host_service_tests::renewal_retry_backs_off_to_5min);
    runner.run("renewal failure logs a warning", host_service_tests::renewal_failure_logs_a_warning);
    runner.run("helper failures report once per run", host_service_tests::helper_failures_report_once_per_run);
    runner.run("service start forgets unlisted pairings",
               host_service_tests::service_start_forgets_unlisted_pairings);
    runner.run("service core audio and code commands", host_service_tests::service_core_audio_and_code_commands);
    runner.run("service core log command", host_service_tests::service_core_log_command);
    runner.run("visual session end round-trips and rejects unknown reason",
               visual_session_end_round_trips_and_rejects_unknown_reason);
    runner.run("viewer reconnects only after ordinary session ends",
               viewer_reconnects_only_after_ordinary_session_ends);
    runner.run("pairing gate single flight and 60s cooldown", pairing_gate_single_flight_and_60s_cooldown);
    runner.run("pairing gate cooldowns are bounded", pairing_gate_cooldowns_are_bounded);
    runner.run("policy record table overflow fails closed", policy_record_table_overflow_fails_closed);
    runner.run("consent wire round-trips and bounds", consent_wire_round_trips_and_bounds);
    runner.run("envelope preserves unknown fields", envelope_round_trip_preserves_unknown_fields);
    runner.run("protocol and release security gates accept valid corpora", protocol_mutation_and_release_security_gates_pass_valid_corpora);
    runner.run("release compatibility verifies signed package binding", release_compatibility_and_signed_update_bind_real_package);
#if defined(RWN_TEST_WINDOWS_PLATFORM)
    runner.run("Winsock would-block retries preserve progress and deadline", socket_retry_preserves_progress_and_deadline);
    runner.run("Windows NV12 repack preserves padded chroma origin", windows_nv12_repack_preserves_padded_chroma_origin);
    runner.run("Windows Raw Input maps full standard keyboard", windows_raw_keyboard_maps_full_standard_layout);
    runner.run("Windows CNG verifies P-256 update signatures", windows_cng_verifies_rfc6979_p256_signature);
    runner.run("admissible source accepts any unicast IPv4", admissible_source_accepts_any_unicast_ipv4);
    runner.run("Mac host IPv4 is the Mac profile range", mac_host_ipv4_is_the_mac_profile_range);
    runner.run("accept gate caps in-flight and rate-limits sources", accept_gate_caps_in_flight_and_rate_limits_sources);
    runner.run("host directory orders candidates discovered then LAN then Tailscale",
               host_directory_orders_candidates_discovered_then_lan_then_tailscale);
    runner.run("host directory caps addresses at 8 most recent first",
               host_directory_caps_addresses_at_8_most_recent_first);
    runner.run("host directory file is strict and round-trips", host_directory_file_is_strict_and_round_trips);
    runner.run("DNS-SD discovery accepts only the host shape", dns_sd_discovery_accepts_only_the_host_shape);
    runner.run("host directory forged discovery keeps every stored route",
               host_directory_forged_discovery_keeps_every_stored_route);
    runner.run("host directory routes are any unicast IPv4", host_directory_routes_are_any_unicast_ipv4);
    runner.run("merge device lists deduplicates by device id", merge_device_lists_deduplicates_by_device_id);
    runner.run("merge device lists includes the Mac when its profile is present",
               merge_device_lists_includes_mac_when_profile_present);
    runner.run("merge device lists uses reachability for undiscovered hosts",
               merge_device_lists_uses_reachability_for_undiscovered_hosts);
    runner.run("reachability monitor rate limits and stops promptly",
               reachability_monitor_rate_limits_and_stops_promptly);
    runner.run("TCP reachability probe connects and closes", tcp_reachability_probe_connects_and_closes);
    runner.run("local address cache refreshes on age and change", local_address_cache_refreshes_on_age_and_change);
    runner.run("merge device lists excludes this computer", merge_device_lists_excludes_this_computer);
    runner.run("pairing address refuses outside the admissible ranges",
               pairing_address_refuses_outside_admissible_ranges);
    runner.run("promote paired host waits for the hosts.json lock", promote_paired_host_waits_for_the_hosts_file_lock);
    runner.run("host admin client parses list and rejects oversize", host_admin_client_parses_list_and_rejects_oversize);
    runner.run("connect first route retries only before the host is verified",
               connect_first_route_retries_only_before_the_host_is_verified);
    runner.run("connect first route looks for others only when needed",
               connect_first_route_looks_for_others_only_when_needed);
    runner.run("connect first route reports a changed identity", connect_first_route_reports_a_changed_identity);
    runner.run("connect first route prefers what a host answered", connect_first_route_prefers_what_a_host_answered);
    runner.run("only the issuing key may be in the TPM", only_the_issuing_key_may_be_in_the_tpm);
    runner.run("a Windows without TLS 1.3 is told apart", a_windows_without_tls13_is_told_apart);
    runner.run("a failed attempt is followed by the next",
               session_loop_tests::a_failed_attempt_is_followed_by_the_next);
    runner.run("an older host is not kept out of step", session_loop_tests::an_older_host_is_not_kept_out_of_step);
    runner.run("a computer that refuses for a minute is told",
               session_loop_tests::a_computer_that_refuses_for_a_minute_is_told);
    runner.run("a first connection that fails is final", session_loop_tests::a_first_connection_that_fails_is_final);
    runner.run("final ends stay final while reconnecting",
               session_loop_tests::final_ends_stay_final_while_reconnecting);
    runner.run("busy right after a drop is the own old session",
               session_loop_tests::busy_right_after_a_drop_is_the_own_old_session);
    runner.run("a lost picture gets a new session a few times",
               session_loop_tests::a_lost_picture_gets_a_new_session_a_few_times);
    runner.run("closing the window ends the waiting", session_loop_tests::closing_the_window_ends_the_waiting);
    runner.run("one session only without retry", session_loop_tests::one_session_only_without_retry);
    runner.run("a flapping connection waits longer", session_loop_tests::a_flapping_connection_waits_longer);
    runner.run("paired host routes reread the directory", paired_host_routes_reread_the_directory);
    runner.run("host directory save errors name the hosts file", host_directory_save_errors_name_the_hosts_file);
    runner.run("add host route adds only an admissible address", add_host_route_adds_only_an_admissible_address);
    runner.run("hosts.json changes wait for the named mutex", hosts_file_changes_wait_for_the_named_mutex);
    runner.run("forget paired host removes the record after its pairing",
               forget_paired_host_removes_the_record_after_its_pairing);
    runner.run("host storage rejects wider access, foreign owner and reparse points",
               host_storage_rejects_wider_access_foreign_owner_and_reparse_points);
    runner.run("trust registry save survives a briefly open target",
               trust_registry_save_survives_a_briefly_open_target);
    runner.run("trust registry save keeps a protected DACL", trust_registry_save_keeps_a_protected_dacl);
    runner.run("host program directory protection is checked", host_program_directory_protection_is_checked);
    runner.run("input desktop follower rate-limits and budgets failures",
               input_desktop_follower_rate_limits_and_budgets_failures);
    runner.run("following input never leaves input held", following_input_never_leaves_input_held);
    runner.run("pending reboot deletes of the program folder are detected",
               pending_reboot_deletes_of_the_program_folder_are_detected);
    runner.run("host device id is 32 lowercase hex and malformed is an error",
               host_device_id_is_32_lowercase_hex_and_malformed_is_an_error);
    runner.run("enrollment scopes keep user paths and fail closed unelevated",
               enrollment_scopes_keep_user_paths_and_fail_closed_unelevated);
    runner.run("a pairing in use is waited for", a_pairing_in_use_is_waited_for);
    runner.run("a pairing file that is briefly open is tried again", a_pairing_file_that_is_briefly_open_is_tried_again);
    if (!process_is_elevated())
        std::cout << "[SKIP] enrollment_journal_at_machine_scope_dacl: requires an elevated "
                     "process (ctest lanpilot-machine-scope-stores)\n";
#endif
    runner.run("preview frames scale and header round-trip", preview_frames_scale_and_header_round_trip);
    runner.run("visual lifecycle trace observes tail progress", visual_lifecycle_trace_observes_tail_progress_without_scheduling);
    runner.run("hybrid visual protocol tracks exact state and epochs", hybrid_visual_protocol_tracks_exact_state_and_epochs);
    runner.run("exact-only visual mode excludes codec messages", exact_only_visual_mode_has_no_codec_messages);
    runner.run("media fragments reassemble and stale frames drop", media_frames_fragment_reassemble_and_drop_stale_frames);
    runner.run("audio relay reorders and exposes PLC telemetry", audio_relay_reorders_packets_and_exposes_plc_telemetry);
    runner.run("audio jitter starts at target and rejects duplicates", audio_jitter_buffer_starts_at_target_and_rejects_duplicates);
    runner.run("resilient transport negotiates migration and fallback", resilient_transport_negotiates_migrates_and_falls_back);
    runner.run("encrypted fallback peer-binds TLS and DTLS", encrypted_fallback_binds_tls_and_dtls_to_one_peer);
    runner.run("transport verification reports impairment and correctness", transport_verification_reports_impairment_and_correctness);
    runner.run("desktop transport routes media and ordered control", desktop_transport_routes_media_pointer_input_and_clipboard);
    runner.run("input conformance handles Unicode and stuck keys", input_conformance_handles_unicode_coordinates_and_stuck_keys);
    runner.run("keyboard state reconciles only lost releases", keyboard_state_reconciles_only_lost_releases);
    runner.run("input epoch release invalidates only explicitly", input_epoch_release_invalidates_only_when_explicit);
    runner.run("full snapshot transactions are exact and recoverable", full_snapshot_transactions_are_exact_atomic_and_recoverable);
    runner.run("snapshot wire drain is bounded and converges to latest", snapshot_wire_drain_is_bounded_and_converges_to_latest);
    runner.run("visual evidence compares latency quality and exact residency", visual_evidence_compares_latency_quality_and_exact_residency);
    runner.run("clipboard loops and latency adaptation are deterministic", clipboard_loop_prevention_and_latency_adaptation_are_deterministic);
    runner.run("capabilities are policy intersection", capability_request_is_policy_intersection);
    runner.run("session lifecycle", authenticated_authorized_session_opens_and_closes);
    runner.run("unauthenticated open rejected", unauthenticated_session_cannot_open);
    runner.run("paired certificate opens renewable session", paired_certificate_opens_and_renews_a_session);
    runner.run("pairing state persists and revokes atomically", pairing_state_persists_and_revokes_atomically);
    runner.run("pairing control binds transport identity and persists device", pairing_control_binds_transport_identity_and_persists_device);
    runner.run("session service binds mTLS policy lease and audit", session_service_binds_mtls_policy_lease_and_audit);
    runner.run("mDNS discovery observations expire", discovery_cache_expires_stale_mdns_observations);
    runner.run("strict policy file is loaded", strict_policy_file_is_readable_and_authorizes_by_intersection);
    runner.run("one-way manifest rename and chunk resume", one_way_manifest_diff_handles_rename_and_resume);
    runner.run("SHA-256 manifest is content authoritative", sha256_and_filesystem_manifest_are_content_authoritative);
    runner.run("SHA-256 is the same with and without CPU instructions", sha256_is_the_same_everywhere);
    runner.run("Git stage supplies executable metadata", git_index_stage_modes_supply_executable_metadata);
    runner.run("transfer encoding skips compressed files", transfer_encoding_skips_already_compressed_content);
    runner.run("watcher events debounce before manifest scan", watcher_events_are_debounced_as_triggers_only);
    runner.run("100k-entry diff reconciles exactly", hundred_thousand_entry_diff_reconciles_exactly);
    runner.run("revision history is contiguous", revision_history_requires_contiguous_verified_manifests);
    runner.run("build profiles pin fixed commands to revisions", build_profiles_create_fixed_revision_pinned_requests);
    runner.run("build artifact discovery matches bounded outputs", build_artifact_discovery_matches_only_bounded_outputs);
    runner.run("terminal API controls open resize stream and close", terminal_api_opens_resizes_streams_and_closes);
#if defined(RWN_TEST_MSQUIC_PROVIDER)
    runner.run("MsQuic runtime loads pinned API", msquic_runtime_loads_versioned_api_from_explicit_package);
#endif
#if defined(RWN_TEST_WINDOWS_PLATFORM)
    runner.run("Schannel fallback accepts explicit paired identities", schannel_fallback_accepts_explicit_paired_identities);
    runner.run("file transfer resumes and atomically replaces", file_transfer_resumes_from_verified_staging_chunks_and_replaces_atomically);
    runner.run("Windows watcher emits real filesystem trigger", windows_directory_watcher_emits_trigger_for_real_change);
    runner.run("pinned build runs and preserves real exit evidence", pinned_build_runs_process_and_reports_actual_exit_evidence);
    runner.run("command executor captures success and timeout", command_executor_captures_success_and_timeout);
    runner.run("command cancellation kills process tree", command_cancel_kills_the_process_tree);
    runner.run("successful build publishes resumable immutable artifact", successful_build_publishes_verified_resumable_immutable_artifact);
    runner.run("deployment activates healthy artifact and rolls back failed health", deployment_activates_healthy_artifact_and_rolls_back_failed_health);
#if defined(RWN_TEST_WINDOWS_PLATFORM)
    runner.run("release update preserves state with runtime-backed rollback", release_update_preserves_state_and_records_real_rollback_evidence);
    runner.run("release diagnostics are typed redacted and immutable", release_diagnostics_emit_typed_redacted_immutable_bundle);
#endif
    runner.run("Agent repairs build with review and runtime evidence", agent_runtime_repairs_build_and_binds_every_claim_to_evidence);
#endif
    return runner.exit_code();
}
