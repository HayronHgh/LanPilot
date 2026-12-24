// Explicit isolated runtime probe. Synthetic comparison exists ONLY here;
// production native UIs never accept an auto-approve flag. The optional
// Windows stream probe discards captured pixels and never injects input.
#if defined(_WIN32)
// Winsock before any windows.h. This target is a fixture build
// (LANPILOT_TEST_FIXTURES), so the host session honours its fixture root.
#include "../desktop-agent/windows_host_session.hpp"
#endif
#include "rwn/platform/enrollment_tcp.hpp"
#include "enrollment_journal_fixture.hpp"
#include "rwn/core/enrollment_status.hpp"
#include "enrollment_status_fixture.hpp"
#include "enrollment_credential_fixture.hpp"
#include <source_location>
#include <iostream>
#include <fstream>
#include <future>
#include <thread>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#if defined(_WIN32)
#include "rwn/platform/windows/enrollment_key.hpp"
#include "rwn/platform/windows/enrollment_identity.hpp"
#include "rwn/platform/windows/enrollment_status.hpp"
#include "../desktop-agent/windows_lan_host.hpp"
#include "../viewer/tls_preview.hpp"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include "rwn/platform/macos/enrollment_key.hpp"
#include "rwn/platform/macos/enrollment_identity.hpp"
#include <unistd.h>
#include <fcntl.h>
#endif
namespace e=rwn::core::enrollment;namespace tcp=rwn::platform::enrollment;
namespace {
void check(bool b,const std::source_location where=std::source_location::current()){if(!b)throw std::runtime_error("isolated setup probe failed at line "+std::to_string(where.line()));}
template<class F>void reject(F f){bool failed=false;try{f();}catch(...){failed=true;}check(failed);}
struct NativeStores {
#if defined(_WIN32)
    HCERTSTORE certs{CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,CERT_STORE_CREATE_NEW_FLAG,nullptr)};
    NativeStores(){check(certs!=nullptr);}~NativeStores(){if(certs)CertCloseStore(certs,0);}
    auto keys(){return rwn::platform::windows::enrollment_key_store();}
    auto identities(){return rwn::platform::windows::enrollment_identity_store(certs);}
    auto verifier(){return rwn::platform::windows::enrollment_pairing_verifier();}
#else
    SecKeychainRef keychain{};std::filesystem::path root;
    NativeStores(){check(SecKeychainSetUserInteractionAllowed(false)==errSecSuccess);
        auto pattern=(std::filesystem::canonical(std::filesystem::temp_directory_path())/"lanpilot-setup-keychain-XXXXXX").string();check(mkdtemp(pattern.data())!=nullptr);root=pattern;
        std::array<std::byte,32> password{};tcp::secure_random(password);CFArrayRef before{};check(SecKeychainCopySearchList(&before)==errSecSuccess);
        const auto created=SecKeychainCreate((root/"fixture.keychain").c_str(),32,password.data(),false,nullptr,&keychain);
        const auto restored=SecKeychainSetSearchList(before);CFRelease(before);std::fill(password.begin(),password.end(),std::byte{});check(created==errSecSuccess && restored==errSecSuccess && keychain);
    }
    ~NativeStores(){if(keychain){SecKeychainDelete(keychain);CFRelease(keychain);}std::error_code error;std::filesystem::remove(root,error);}
    auto keys(){return rwn::platform::macos::enrollment_key_store(keychain);}
    auto identities(){return rwn::platform::macos::enrollment_identity_store(keychain);}
    auto verifier(){return rwn::platform::macos::enrollment_pairing_verifier();}
#endif
};
[[maybe_unused]] void ready_file(const std::filesystem::path& p,std::uint16_t port){
    check(p.is_absolute() && p==p.lexically_normal() && std::filesystem::canonical(p.parent_path())==p.parent_path());const auto text=std::to_string(port)+"\n";
#if defined(_WIN32)
    const auto file=CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);check(file!=INVALID_HANDLE_VALUE);DWORD n{};
    const bool good=WriteFile(file,text.data(),static_cast<DWORD>(text.size()),&n,nullptr) && n==text.size() && FlushFileBuffers(file);CloseHandle(file);check(good);
#else
    const auto file=open(p.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);check(file>=0);const auto n=write(file,text.data(),text.size());const bool good=n==static_cast<ssize_t>(text.size()) && fsync(file)==0;close(file);check(good);
#endif
}
void cleanup(const std::filesystem::path& root,e::KeyStore& keys,e::IdentityStore& identities,const e::PairProofVerifier& verifier){
    for(const auto* name:{"credential.current","credential.retired"})if(std::filesystem::exists(root/name)){
        const auto updated=e::decode_enrollment_record(rwn::fixture::status_bytes(root/name));
        for(const auto& key:updated.keys)check(key.existed); // Renewal never owns a private key.
        if(updated.phase!=e::EnrollmentPhase::keys && !updated.certificate_existed){const auto& cert=updated.role==e::PairRole::host?updated.bundle.server:updated.bundle.client;
            if(auto local=identities.locate(updated.keys.back().reference,cert,updated.server_ipv4)){local->created=true;check(identities.remove_created(*local));}
            check(identities.certificate_absent(cert));
        }
    }
    const auto path=root/"enrollment.pending";if(!std::filesystem::exists(path))return;
    check(std::filesystem::file_size(path)<=e::enrollment_storage_cap);std::ifstream f(path,std::ios::binary);std::vector<char> text((std::istreambuf_iterator<char>(f)),{});
    const auto bytes=std::as_bytes(std::span{text});e::EnrollmentRecord r;
    if(bytes.size()>=4 && bytes[3]==std::byte{1})r=e::decode_enrollment_record(bytes);else r=e::decode_enrollment_commit(bytes,verifier).staged;
    if(r.phase!=e::EnrollmentPhase::keys){const auto& cert=r.role==e::PairRole::host?r.bundle.server:r.bundle.client;
        if(auto identity=identities.locate(r.keys.back().reference,cert,r.server_ipv4)){identity->created=!r.certificate_existed;check(identities.remove_created(*identity));}}
    for(const auto& key:r.keys)if(!key.existed){auto actual=keys.open(key.reference);if(actual){const auto point=actual->public_key();actual.reset();check(keys.remove_if_matches(key.reference,point));}}
}
#if defined(_WIN32)
void verify_fixture_key_spec(const e::Bytes& native_reference, bool make_legacy = false) {
    struct LocalStore {
        HCERTSTORE value = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
            CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG, L"MY");
        ~LocalStore() { if (value) CertCloseStore(value, 0); }
    } store;
    check(store.value && native_reference.size() == 20);
    CRYPT_HASH_BLOB hash{20, reinterpret_cast<BYTE*>(const_cast<std::byte*>(native_reference.data()))};
    struct LocalCertificate {
        PCCERT_CONTEXT value;
        ~LocalCertificate() { if (value) CertFreeCertificateContext(value); }
    } cert{CertFindCertificateInStore(store.value, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hash, nullptr)};
    check(cert.value);
    DWORD size{};
    check(CertGetCertificateContextProperty(cert.value, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size) &&
        size >= sizeof(CRYPT_KEY_PROV_INFO) && size <= 16384);
    std::vector<std::byte> property(size);
    check(CertGetCertificateContextProperty(cert.value, CERT_KEY_PROV_INFO_PROP_ID, property.data(), &size));
    auto& info = *reinterpret_cast<CRYPT_KEY_PROV_INFO*>(property.data());
    if (info.dwProvType != 0 || info.dwKeySpec != 0)
        throw std::runtime_error("fixture certificate still has the legacy CNG key spec");
    if (make_legacy) {
        info.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
        check(CertSetCertificateContextProperty(cert.value, CERT_KEY_PROV_INFO_PROP_ID, 0, &info));
    }
}

void receive_first_windows_snapshot(rwn::viewer::TlsPreviewConnection& client) {
    using namespace rwn::desktop;
    VisualSequenceTracker tracker;
    std::optional<VisualMessageHeader> first;
    rwn::core::Sha256Accumulator digest;
    std::uint32_t offset{}, total{};
    for (unsigned count = 0; count < 600; ++count) {
        std::array<std::byte, visual_message_header_size> raw{};
        client.read(raw);
        const auto header = decode_visual_message_header(raw);
        check(tracker.receive(header) != VisualSequenceResult::gap);
        std::vector<std::byte> payload(header.payload_size);
        client.read(payload);
        validate_visual_message_payload(header, payload);
        if (count == 0) {
            check(header.type == VisualMessageType::state_reset);
            continue;
        }
        if (header.type == VisualMessageType::full_snapshot) {
            const auto chunk = decode_visual_full_snapshot_chunk(payload);
            if (!first) {
                first = header;
                total = chunk.total_bytes;
            }
            check(header.frame_id == first->frame_id &&
                header.session_generation == first->session_generation &&
                header.representation_epoch == first->representation_epoch &&
                chunk.total_bytes == total && chunk.chunk_offset == offset);
            digest.update(chunk.chunk);
            offset += static_cast<std::uint32_t>(chunk.chunk.size());
            continue;
        }
        check(header.type == VisualMessageType::frame_commit && first && offset == total);
        check(header.frame_id == first->frame_id &&
            header.representation_epoch == first->representation_epoch &&
            header.session_generation == first->session_generation &&
            decode_visual_frame_commit(payload).base_frame_id == 0);
        const auto ack = encode_frame_commit_ack({
            header.session_generation, header.representation_epoch, header.frame_id, digest.finish(),
        });
        const auto control = encode_reverse_control_header({
            .type = ReverseControlType::frame_commit_ack,
            .payload_size = static_cast<std::uint32_t>(ack.size()),
            .input_epoch = 1, .sequence = 1,
            .occurred_at_us = 1,
        });
        client.write(control);
        client.write(ack);
        return;
    }
    throw std::runtime_error("paired Windows snapshot exceeded the chunk budget");
}

// The probe Viewer's control sequence and its last acknowledged frame digest.
struct ProbeStream {
    std::uint64_t control{};
    std::array<std::byte, 32> digest{};
    bool answered{};  // the host's visual offer
};

void send_windows_control(rwn::viewer::TlsPreviewConnection& client, ProbeStream& stream,
                          const rwn::desktop::ReverseControlType type,
                          const std::span<const std::byte> payload = {}) {
    client.write(rwn::desktop::encode_reverse_control_header({
        .type = type, .payload_size = static_cast<std::uint32_t>(payload.size()),
        .input_epoch = 1, .sequence = ++stream.control, .occurred_at_us = 1,
    }));
    if (!payload.empty()) client.write(payload);
    if (type == rwn::desktop::ReverseControlType::visual_capabilities) stream.answered = true;
}

// Reads the stream as the Viewer does and acknowledges every committed frame.
// Returns the session_end reason, or nothing after the first commit when
// `first_commit_only` is set. An offer that was not answered yet gets the
// answer of a Viewer that has no decoder: exact pixels.
std::optional<std::uint8_t> pump_windows_stream(rwn::viewer::TlsPreviewConnection& client,
                                                ProbeStream& stream, const bool first_commit_only) {
    using namespace rwn::desktop;
    if (client.visual_offer() && !stream.answered)
        send_windows_control(client, stream, ReverseControlType::visual_capabilities, encode_visual_capabilities(0));
    std::optional<rwn::core::Sha256Accumulator> snapshot;
    std::vector<VisualRawRect> rectangles;
    for (unsigned count = 0; count < 20000; ++count) {
        std::array<std::byte, visual_message_header_size> raw{};
        client.read(raw, true);
        const auto header = decode_visual_message_header(raw);
        std::vector<std::byte> payload(header.payload_size);
        client.read(payload);
        validate_visual_message_payload(header, payload);
        if (header.type == VisualMessageType::session_end) return decode_visual_session_end(payload);
        if (header.type == VisualMessageType::full_snapshot) {
            if (!snapshot) snapshot.emplace();
            snapshot->update(decode_visual_full_snapshot_chunk(payload).chunk);
        } else if (header.type == VisualMessageType::raw_rect) {
            rectangles.push_back(decode_visual_raw_rect(payload));
        } else if (header.type == VisualMessageType::frame_commit) {
            stream.digest = snapshot ? snapshot->finish()
                                     : advance_canonical_rect_digest(stream.digest, header.frame_id, rectangles);
            snapshot.reset();
            rectangles.clear();
            const auto ack = encode_frame_commit_ack({
                header.session_generation, header.representation_epoch, header.frame_id, stream.digest,
            });
            send_windows_control(client, stream, ReverseControlType::frame_commit_ack, ack);
            if (first_commit_only) return std::nullopt;
        }
    }
    throw std::runtime_error("Windows stream sent no session end");
}

// Reads a session to its end on another thread. A check that fails meanwhile
// ends the connection; it does not wait for an end that never comes.
class SessionReader {
public:
    SessionReader(rwn::viewer::TlsPreviewConnection& client, ProbeStream& stream)
        : client_(client),
          end_(std::async(std::launch::async, [&] { return pump_windows_stream(client, stream, false); })) {}
    ~SessionReader() { client_.cancel(); }
    SessionReader(const SessionReader&) = delete;
    SessionReader& operator=(const SessionReader&) = delete;
    [[nodiscard]] std::optional<std::uint8_t> end() { return end_.get(); }

private:
    rwn::viewer::TlsPreviewConnection& client_;
    std::future<std::optional<std::uint8_t>> end_;
};

// Host side of the session-end probe: the decision per cycle, the activity
// hook, and how each served connection ended.
struct SessionEndProbe {
    std::atomic_uint cycle{};
    std::atomic_uint activity{};
    std::atomic_bool expire{};
    // The device was removed from the trust list while connected.
    std::atomic_bool revoke{};
    // The person at the host pressed the tray's Disconnect.
    std::atomic_bool disconnect{};
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<std::string> ended;
    void record(std::string value) {
        {
            std::lock_guard lock(mutex);
            ended.push_back(std::move(value));
        }
        changed.notify_all();
    }
    std::string take() {
        std::unique_lock lock(mutex);
        check(changed.wait_for(lock, std::chrono::seconds{10}, [&] { return !ended.empty(); }));
        auto value = std::move(ended.front());
        ended.pop_front();
        return value;
    }
};

int windows_pairing_test(bool stream, const std::array<std::byte,4>& ip) {
    using namespace std::chrono_literals;
    using Slot=rwn::platform::windows::EnrollmentSlot;
    struct Peer {
        rwn::fixture::JournalDirectory directory;
        NativeStores native;
        std::unique_ptr<e::FileEnrollmentJournal> file;
        std::unique_ptr<e::KeyStore> keys=native.keys();
        std::unique_ptr<e::IdentityStore> ids;
        std::unique_ptr<e::PairProofVerifier> verifier=native.verifier();
        bool finished{};
        Peer(Slot slot, bool stream)
            : ids(stream ? rwn::platform::windows::enrollment_identity_store() : native.identities()) {
            directory.slot=slot;file=directory.open();
        }
        ~Peer() {if(!finished)try{finish();}catch(const std::exception& error){std::cerr<<"fixture cleanup failed: "<<error.what()<<'\n';}}
        void finish() {
            if (!file) file=directory.open();
            cleanup(directory.root,*keys,*ids,*verifier);
            file.reset();
            finished=true;
        }
    } host(Slot::windows_host,stream),client(Slot::windows_client,stream);
    // The CI pairing fixture binds to loopback while signing an overlay
    // endpoint; the stream probe binds all sockets to the supplied address.
    const auto socket_ip = stream ? ip : tcp::parse_route_ipv4("127.0.0.1");
    auto listener=tcp::listen(socket_ip,0);
    const auto desktop_port = stream ? tcp::listen(ip,0)->port() : static_cast<std::uint16_t>(45443);
    const auto time=std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    std::atomic_bool stop{};
    e::EnrollmentSetupCallbacks cb;
    cb.random=tcp::secure_random;
    cb.show_comparison=[](auto model){
        check(model->local_decision(model->binding(),true,e::PairingSession::Clock::now()));
    };
    auto accept=[&] {
        const auto deadline=std::chrono::steady_clock::now()+10s;
        while(!stop && std::chrono::steady_clock::now()<deadline){
            if(auto channel=listener->accept(50ms))return channel;
        }
        throw std::runtime_error("isolated Windows pairing accept timed out");
    };
    auto worker=std::async(std::launch::async,[&]{
        auto channel=accept();
        (void)e::enroll_host(*channel,*host.file,*host.keys,*host.ids,*host.verifier,{ip,desktop_port},cb,stop);
        if (!stream) {
            channel=accept();
            e::serve_status(*channel,*host.file,*host.keys,*host.ids,*host.verifier,time,stop);
        }
    });
    try {
        auto channel=tcp::connect(socket_ip,listener->port(),3s,stop);
        (void)e::enroll_client(*channel,*client.file,*client.keys,*client.ids,*client.verifier,ip,cb,stop);
        if (!stream) {
            channel=tcp::connect(socket_ip,listener->port(),3s,stop);
            const auto status=e::fetch_status(*channel,*client.file,*client.ids,*client.verifier,time,stop);
            check(!status.bundle.crl.empty());
        }
        worker.get();
        for(auto* peer:{&host,&client}){
            const bool is_host=peer==&host;
            peer->file.reset();
            peer->file=peer->directory.open();
            const auto persisted=e::EnrollmentConfigurationHandoff::recover(
                *peer->file,*peer->keys,*peer->ids,*peer->verifier);
            check(persisted && !persisted->created);
            const auto bytes=rwn::fixture::status_bytes(peer->directory.root/(is_host?"host.json":"connection.json"));
            check(rwn::core::sha256(bytes)==persisted->profile_sha256);
            const std::string text(reinterpret_cast<const char*>(bytes.data()),bytes.size());
            check(text.find(is_host?"\"clientFingerprint\"":"\"visual\":\"exact-only\"")!=std::string::npos);
            check(!std::filesystem::exists(peer->directory.root/"connections"/"default.json"));
        }
        if (stream) {
            const auto client_status = [&] {
                const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
                return e::EnrollmentStatus::cached(*client.file, *client.ids, *client.verifier, now);
            };
            check(!client_status());
            const auto get_reference = [&](Peer& peer, const bool is_host) {
                const auto record = e::DurablePairing::inspect(*peer.file, *peer.verifier);
                check(record.has_value());
                const auto& bundle = record->staged.bundle;
                return peer.ids->describe(record->staged.keys.back().reference,
                    is_host ? bundle.server : bundle.client, ip);
            };
            const auto host_reference = get_reference(host, true);
            const auto client_reference = get_reference(client, false);
            verify_fixture_key_spec(host_reference, true);
            verify_fixture_key_spec(client_reference, true);
            host.file.reset();
            namespace win = rwn::platform::windows;
            const auto with_host = [&](const rwn::preview::ServeWindowsLanConnection& serve_one,
                                       const auto& body) {
                rwn::core::CancellationSource sharing;
                std::promise<std::uint16_t> ready;
                auto ready_port = ready.get_future();
                auto desktop = std::async(std::launch::async,[&] {
                    bool notified = false;
                    try {
                        return rwn::preview::stream_windows_lan_with_pairing(false, false, sharing.token(),
                            [&] { return host.directory.open(); }, 0, [&](std::string_view, std::uint16_t port) {
                                ready.set_value(port);
                                notified = true;
                            }, serve_one);
                    } catch (...) {
                        if (!notified) ready.set_exception(std::current_exception());
                        throw;
                    }
                });
                try {
                    check(ready_port.wait_for(10s) == std::future_status::ready);
                    body(ready_port.get());
                    sharing.request_stop();
                    check(desktop.get() == 0);
                } catch (...) {
                    sharing.request_stop();
                    if (desktop.valid()) desktop.wait();
                    throw;
                }
            };
            rwn::core::CancellationSource session;
            const auto connect = [&](const std::uint16_t status_port, const bool request_input,
                                     const bool accept_visual_offer = false) {
                // The Viewer opens its native stores per connection. The
                // old fixture handle can cache the pre-upgrade properties.
                client.ids = win::enrollment_identity_store();
                const auto connection = win::saved_windows_lan_connection(*client.file, *client.ids, *client.verifier);
                const auto active = win::refresh_native_credentials(connection.options, connection.endpoint,
                    *client.file, *client.keys, *client.ids, *client.verifier, status_port, session.token());
                check(client_status().has_value());
                verify_fixture_key_spec(client_reference);
                return std::make_unique<rwn::viewer::TlsPreviewConnection>(active, connection.endpoint, request_input,
                                                                           nullptr, accept_visual_offer);
            };
            // --host-windows as shipped: today's grants and the idle policy.
            // These Viewers do not read the H.264 offer, as an older Viewer.
            with_host({}, [&](const std::uint16_t status_port) {
                verify_fixture_key_spec(host_reference);
                for (unsigned cycle = 0; cycle < 2; ++cycle) {
                    auto viewer = connect(status_port, false);
                    receive_first_windows_snapshot(*viewer);
                }
                // A Viewer that takes the offer: the host may show video first,
                // and its exact frame still commits and is acknowledged.
                using namespace rwn::desktop;
                auto viewer = connect(status_port, false, true);
                const auto offer = viewer->visual_offer();
                // H.264 only: the shared hybrid policy refreshes with a full
                // snapshot after video, so it never asks for exact_restore.
                check(offer && (offer->capabilities & visual_capability_h264) != 0 &&
                      (offer->capabilities & visual_capability_exact_restore) == 0);
                ProbeStream wire;
                send_windows_control(*viewer, wire, ReverseControlType::visual_capabilities,
                    encode_visual_capabilities(visual_capability_h264 | visual_capability_exact_restore));
                check(!pump_windows_stream(*viewer, wire, true));
            });
            // Session end and activity, through the same stream with probe
            // hooks: cycle 0 has input and ends idle, cycle 1 is refused as
            // busy, cycle 2 is view-only and sends input.
            SessionEndProbe probe;
            const rwn::preview::ServeWindowsLanConnection serve_one =
                [&](win::SchannelDesktopListener& desktop_listener, rwn::core::CancellationToken sharing_stop) {
                    using rwn::host::EndReason;
                    try {
                        const auto reason = rwn::preview::serve_windows_lan_connection(desktop_listener,
                            [&](const rwn::transport::PairingTag&, bool) -> rwn::preview::WindowsLanAdmission {
                                switch (probe.cycle.load()) {
                                case 0: return rwn::preview::SessionGrants{.input = true, .audio = false};
                                case 1: return EndReason::busy;
                                default: return rwn::preview::SessionGrants{};
                                }
                            }, sharing_stop, 5s,
                            [&] { ++probe.activity; probe.expire = true; },
                            [&]() -> std::optional<EndReason> {
                                if (probe.disconnect) return EndReason::host_disconnect;
                                if (probe.revoke) return EndReason::revoked;
                                if (probe.expire) return EndReason::idle;
                                return std::nullopt;
                            });
                        probe.record("reason=" + std::to_string(static_cast<unsigned>(reason)));
                        return reason;
                    } catch (const rwn::transport::TlsTransportInterrupted& error) {
                        // An accept that saw no Viewer is not a session.
                        if (error.reason() != rwn::transport::TlsTransportInterrupted::Reason::timeout)
                            probe.record(error.what());
                        throw;
                    } catch (const std::exception& error) {
                        probe.record(error.what());
                        throw;
                    }
                };
            with_host(serve_one, [&](const std::uint16_t status_port) {
                using namespace rwn::desktop;
                probe.cycle = 0;
                {
                    auto viewer = connect(status_port, true);
                    ProbeStream wire;
                    check(!pump_windows_stream(*viewer, wire, true));
                    // The Viewer's 250 ms held-key report, a snapshot request
                    // and the ACKs above are not activity.
                    const auto keys = encode_keyboard_state({});
                    for (unsigned report = 0; report < 8; ++report)
                        send_windows_control(*viewer, wire, ReverseControlType::keyboard_state, keys);
                    send_windows_control(*viewer, wire, ReverseControlType::request_full_snapshot);
                    std::this_thread::sleep_for(1s);
                    check(probe.activity.load() == 0 && !probe.expire.load());
                    // Input is; the probe then expires the session.
                    send_windows_control(*viewer, wire, ReverseControlType::release_all_input);
                    check(pump_windows_stream(*viewer, wire, false) == visual_session_end_idle);
                    check(probe.activity.load() == 1);
                }
                check(probe.take() == "reason=1");
                probe.cycle = 1;
                probe.expire = false;
                {
                    auto viewer = connect(status_port, true);
                    ProbeStream wire;
                    check(pump_windows_stream(*viewer, wire, false) == visual_session_end_busy);
                    reject([&] { static_cast<void>(pump_windows_stream(*viewer, wire, false)); });
                }
                check(probe.take() == "reason=3");
                probe.cycle = 2;
                {
                    auto viewer = connect(status_port, false);
                    ProbeStream wire;
                    check(!pump_windows_stream(*viewer, wire, true));
                    send_windows_control(*viewer, wire, ReverseControlType::release_all_input);
                    reject([&] { static_cast<void>(pump_windows_stream(*viewer, wire, false)); });
                }
                check(probe.take() == "Windows desktop input unavailable");
                check(probe.activity.load() == 1 && !probe.expire.load());
                // Cycle 3: the device is revoked while its session runs. The
                // Viewer reads session_end(revoked), which never reconnects.
                probe.cycle = 3;
                {
                    auto viewer = connect(status_port, false);
                    ProbeStream wire;
                    check(!pump_windows_stream(*viewer, wire, true));
                    probe.revoke = true;
                    const auto reason = pump_windows_stream(*viewer, wire, false);
                    check(reason == visual_session_end_revoked);
                    check(!visual_session_end_allows_reconnect(*reason));
                    reject([&] { static_cast<void>(pump_windows_stream(*viewer, wire, false)); });
                }
                check(probe.take() == "reason=2");
                probe.revoke = false;
                // Cycle 4 (final review C1): the tray's Disconnect. The Viewer
                // reads session_end(host_disconnect), which never reconnects.
                probe.cycle = 4;
                {
                    auto viewer = connect(status_port, false);
                    ProbeStream wire;
                    check(!pump_windows_stream(*viewer, wire, true));
                    probe.disconnect = true;
                    const auto reason = pump_windows_stream(*viewer, wire, false);
                    check(reason == visual_session_end_host_disconnect);
                    check(!visual_session_end_allows_reconnect(*reason));
                    reject([&] { static_cast<void>(pump_windows_stream(*viewer, wire, false)); });
                }
                check(probe.take() == "reason=5");
                probe.disconnect = false;
            });
            // Grace through the owner's SessionPolicy, with no tray: outside a
            // grace every device that is not always-accept is rejected. The
            // first connection stands in for an accepted consent prompt. A
            // plain close is an unexpected drop that keeps the grace; only
            // session_close ends the session as viewer_closed and cancels it.
            rwn::host::SessionPolicy policy;
            std::atomic_bool consent{};
            std::atomic_uint consents{};
            SessionEndProbe grace;
            const rwn::preview::ServeWindowsLanConnection serve_with_policy =
                [&](win::SchannelDesktopListener& desktop_listener, rwn::core::CancellationToken sharing_stop) {
                    using rwn::host::Admission;
                    using rwn::host::EndReason;
                    using Clock = std::chrono::steady_clock;
                    bool started = false;
                    try {
                        const auto reason = rwn::preview::serve_windows_lan_connection(desktop_listener,
                            [&](const rwn::transport::PairingTag& tag, bool) -> rwn::preview::WindowsLanAdmission {
                                const rwn::host::TrustedDevice device{.tag = tag, .name = "Probe controller"};
                                const auto now = Clock::now();
                                auto admission = policy.decide(device, false, now);
                                if (admission == Admission::reject_no_tray && consent.exchange(false)) {
                                    policy.on_consent(tag, true, now);
                                    ++consents;
                                    admission = Admission::admit;
                                }
                                if (admission != Admission::admit) return EndReason::rejected;
                                policy.on_session_start(tag, now);
                                started = true;
                                return rwn::preview::SessionGrants{.input = true, .audio = false};
                            }, sharing_stop, 5s,
                            [&] { policy.on_activity(Clock::now()); },
                            [&]() -> std::optional<EndReason> {
                                if (policy.expired(Clock::now())) return EndReason::idle;
                                return std::nullopt;
                            });
                        policy.on_session_end(reason, Clock::now());
                        grace.record("reason=" + std::to_string(static_cast<unsigned>(reason)));
                        return reason;
                    } catch (const std::exception& error) {
                        // An accept that saw no Viewer is not a session.
                        const auto* interrupted = dynamic_cast<const rwn::transport::TlsTransportInterrupted*>(&error);
                        if (started) {
                            policy.on_session_lost(Clock::now());
                            grace.record("dropped");
                        } else if (!interrupted ||
                                   interrupted->reason() != rwn::transport::TlsTransportInterrupted::Reason::timeout) {
                            grace.record(error.what());
                        }
                        throw;
                    }
                };
            const auto expect_end = [&](const std::string_view expected) {
                const auto ended = grace.take();
                if (ended != expected) std::cerr << "grace probe: expected " << expected << ", got " << ended << '\n';
                check(ended == expected);
            };
            with_host(serve_with_policy, [&](const std::uint16_t status_port) {
                using namespace rwn::desktop;
                consent = true;
                {
                    auto viewer = connect(status_port, true);
                    ProbeStream wire;
                    check(!pump_windows_stream(*viewer, wire, true));
                }  // closed without session_close
                expect_end("dropped");
                {
                    // Within the grace: admitted again without consent.
                    auto viewer = connect(status_port, true);
                    ProbeStream wire;
                    check(!pump_windows_stream(*viewer, wire, true));
                    send_windows_control(*viewer, wire, ReverseControlType::session_close);
                    reject([&] { static_cast<void>(pump_windows_stream(*viewer, wire, false)); });
                }
                expect_end("reason=6");
                {
                    // session_close cancelled the grace: rejected, no prompt.
                    auto viewer = connect(status_port, true);
                    ProbeStream wire;
                    check(pump_windows_stream(*viewer, wire, false) == visual_session_end_rejected);
                }
                expect_end("reason=4");
                check(consents.load() == 1 && !consent.load());
            });
            host.file = host.directory.open();
            check(get_reference(host, true) == host_reference &&
                get_reference(client, false) == client_reference);
            verify_fixture_key_spec(host_reference);
            verify_fixture_key_spec(client_reference);
        }
        host.finish();
        client.finish();
        std::cout<<"windows_lan_pairing=PASS native_keys=1 saved_both=1 signed_status=1 installed_changes=0"
                 <<" snapshot_acks_sent="<<(stream?2:0)<<" repaired_legacy_bindings="<<(stream?2:0)<<" input_injected=0";
        if (stream)
            std::cout<<" session_end_idle=1 keyboard_state_activity=0 session_end_busy=1 view_only_input_rejected=1"
                     <<" session_end_revoked=1 session_end_host_disconnect=1 drop_keeps_grace=1"
                     <<" session_close_cancels_grace=1";
        std::cout<<'\n';
        return 0;
    }catch(...){stop=true;throw;}
}

// ---- --host-session-loopback ------------------------------------------------
// The unattended host's helper runs in this process on a fixture data root
// (LANPILOT_HOST_DATA_ROOT, honoured only because this probe is a fixture
// build), with current-user stores, loopback ports and a scripted tray on its
// consent pipe. Controllers pair and connect as the Viewer does, with their
// pairing selector.

// The user's side of the consent pipe: answers every request as scripted and
// records what the helper sent.
struct ScriptedTray {
    // hold: record the request and answer it only once the answer changes.
    enum class Answer { accept, accept_always, reject, hold };
    std::atomic<Answer> answer{Answer::accept};
    // The helper is expected to close the pipe (ruling 4): not a failure.
    std::atomic_bool drop_expected{};
    std::atomic_bool dropped{};
    // Set to press the bar's Disconnect once.
    std::atomic_bool press_disconnect{};
    // Runs in the tray just before it answers a desktop prompt.
    std::function<void()> before_reply;
    std::mutex mutex;
    std::vector<rwn::host::ConsentRequest> requests;
    std::vector<rwn::host::SessionNotice> notices;
    std::exception_ptr failure;
    std::promise<void> connected;
    std::jthread worker;

    void start(const std::wstring& pipe_name) {
        using namespace std::chrono_literals;
        auto ready = connected.get_future();
        worker = std::jthread([this, pipe_name](const std::stop_token stop) {
            bool signalled = false;
            try {
                auto pipe = rwn::platform::windows::connect_secure_pipe(pipe_name, 5s);
                check(pipe != nullptr);
                signalled = true;
                connected.set_value();
                std::vector<rwn::host::ConsentRequest> held;
                const auto reply = [&](const rwn::host::ConsentRequest& request, const Answer mode) {
                    if (!request.pairing) {
                        std::function<void()> hook;
                        {
                            std::lock_guard lock(mutex);
                            hook = before_reply;
                        }
                        if (hook) hook();
                    }
                    pipe->write(rwn::host::encode_consent_message(rwn::host::ConsentReply{
                        .id = request.id, .accept = mode != Answer::reject,
                        .always_accept = mode == Answer::accept_always && !request.pairing}));
                };
                while (!stop.stop_requested()) {
                    if (const auto mode = answer.load(); mode != Answer::hold) {
                        for (const auto& request : held) reply(request, mode);
                        held.clear();
                    }
                    // The bar's Disconnect button.
                    if (press_disconnect.exchange(false))
                        pipe->write(rwn::host::encode_consent_message(
                            rwn::host::ConsentReply{.id = 0, .accept = false, .always_accept = false}));
                    std::optional<std::vector<std::byte>> frame;
                    try {
                        frame = pipe->read(100ms);
                    } catch (const std::exception&) {
                        if (!drop_expected) throw;
                        dropped = true;
                        return;
                    }
                    if (!frame) continue;
                    const auto message = rwn::host::decode_consent_message(*frame);
                    if (const auto* request = std::get_if<rwn::host::ConsentRequest>(&message)) {
                        const auto mode = answer.load();
                        {
                            std::lock_guard lock(mutex);
                            requests.push_back(*request);
                        }
                        if (mode == Answer::hold)
                            held.push_back(*request);
                        else
                            reply(*request, mode);
                    } else if (const auto* notice = std::get_if<rwn::host::SessionNotice>(&message)) {
                        std::lock_guard lock(mutex);
                        notices.push_back(*notice);
                    } else {
                        throw std::runtime_error("the helper sent a consent reply");
                    }
                }
            } catch (...) {
                std::lock_guard lock(mutex);
                failure = std::current_exception();
                if (!signalled) connected.set_exception(failure);
            }
        });
        check(ready.wait_for(10s) == std::future_status::ready);
        ready.get();
        // The helper takes a new tray from its pipe server every 250 ms.
        std::this_thread::sleep_for(1s);
    }
    void stop() {
        worker.request_stop();
        if (worker.joinable()) worker.join();
        std::lock_guard lock(mutex);
        if (failure) std::rethrow_exception(failure);
        // The helper notices the closed pipe on its next 250 ms read.
        std::this_thread::sleep_for(std::chrono::seconds{1});
    }
    std::size_t count() {
        std::lock_guard lock(mutex);
        return requests.size();
    }
    rwn::host::ConsentRequest last() {
        std::lock_guard lock(mutex);
        check(!requests.empty());
        return requests.back();
    }
    // Waits until the helper has sent more than `before` requests.
    void wait_count(const std::size_t before) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{20};
        while (count() <= before) {
            check(std::chrono::steady_clock::now() < deadline);
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
    }
    std::vector<rwn::host::SessionNotice> notices_seen() {
        std::lock_guard lock(mutex);
        return notices;
    }
    // Waits until the helper has sent more than `before` notices; the last.
    rwn::host::SessionNotice wait_notice(const std::size_t before) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        for (;;) {
            {
                std::lock_guard lock(mutex);
                if (notices.size() > before) return notices.back();
            }
            check(std::chrono::steady_clock::now() < deadline);
            std::this_thread::sleep_for(std::chrono::milliseconds{20});
        }
    }
    ~ScriptedTray() {
        worker.request_stop();
    }
};

// One controller: its own fixture journal and the current user's stores, as
// the Viewer pairs and connects.
struct HostSessionController {
    rwn::fixture::JournalDirectory directory;
    std::unique_ptr<e::FileEnrollmentJournal> file;
    std::unique_ptr<e::KeyStore> keys = rwn::platform::windows::enrollment_key_store();
    std::unique_ptr<e::IdentityStore> ids = rwn::platform::windows::enrollment_identity_store();
    std::unique_ptr<e::PairProofVerifier> verifier = rwn::platform::windows::enrollment_pairing_verifier();
    rwn::core::PairingConsent::Binding binding{};
    HostSessionController() {
        directory.slot = rwn::platform::windows::EnrollmentSlot::windows_client;
        file = directory.open();
    }
    ~HostSessionController() {
        try {
            if (!file) file = directory.open();
            cleanup(directory.root, *keys, *ids, *verifier);
            file.reset();
        } catch (const std::exception& error) {
            std::cerr << "fixture cleanup failed: " << error.what() << '\n';
        }
    }
    rwn::transport::PairingTag tag() const {
        const auto record = e::DurablePairing::inspect(*file, *verifier);
        check(record.has_value());
        return rwn::transport::pairing_tag(record->staged.bundle.root);
    }
};

// A pairing-port connection from `source` (a loopback address) to the host.
std::unique_ptr<e::EnrollmentChannel> connect_pairing_port(const char* source, const std::uint16_t port) {
    const auto socket_value = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    check(socket_value != INVALID_SOCKET);
    auto channel = std::make_unique<rwn::preview::detail::HostSocketChannel>(socket_value);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    check(InetPtonA(AF_INET, source, &local.sin_addr) == 1);
    check(::bind(socket_value, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0);
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(port);
    check(InetPtonA(AF_INET, "127.0.0.1", &remote.sin_addr) == 1);
    check(::connect(socket_value, reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) == 0);
    u_long nonblocking = 1;
    check(ioctlsocket(socket_value, FIONBIO, &nonblocking) == 0);
    return channel;
}

// True when the host closes the connection without sending a byte.
bool closed_without_reply(e::EnrollmentChannel& channel) {
    std::array<std::byte, 64> buffer{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{6};
    while (std::chrono::steady_clock::now() < deadline) {
        try {
            const auto read = channel.read(buffer, std::chrono::milliseconds{100});
            if (read.bytes != 0) return false;
            if (read.eof) return true;
        } catch (const std::exception&) {
            return true;  // reset
        }
    }
    return false;
}

// How the host ended a raw pairing-port connection from `source` that sent
// `bytes`: a graceful close after reading them, or a reset before reading.
enum class PortClose { graceful, reset, open };
PortClose pairing_port_close(const char* source, const std::uint16_t port, const std::string_view bytes) {
    const auto socket_value = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    check(socket_value != INVALID_SOCKET);
    struct Close {
        SOCKET value;
        ~Close() { closesocket(value); }
    } owned{socket_value};
    sockaddr_in local{};
    local.sin_family = AF_INET;
    check(InetPtonA(AF_INET, source, &local.sin_addr) == 1);
    check(::bind(socket_value, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0);
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(port);
    check(InetPtonA(AF_INET, "127.0.0.1", &remote.sin_addr) == 1);
    check(::connect(socket_value, reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) == 0);
    const DWORD timeout = 6000;
    check(setsockopt(socket_value, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
                     sizeof(timeout)) == 0);
    if (::send(socket_value, bytes.data(), static_cast<int>(bytes.size()), 0) == SOCKET_ERROR) return PortClose::reset;
    char buffer[64];
    const auto received = ::recv(socket_value, buffer, sizeof(buffer), 0);
    if (received == 0) return PortClose::graceful;
    if (received == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET) return PortClose::reset;
    return PortClose::open;
}

int host_session_loopback(const bool capture) {
    using namespace std::chrono_literals;
    namespace win = rwn::platform::windows;
    using namespace rwn::desktop;
    const auto root = std::filesystem::canonical(std::filesystem::temp_directory_path()) /
        ("lanpilot-host-session-" + rwn::fixture::unique_directory_suffix());
    check(std::filesystem::create_directory(root));
    struct RemoveRoot {
        std::filesystem::path root;
        ~RemoveRoot() {
            // What the host and the Viewers here logged last, when a check failed.
            if (std::uncaught_exceptions() > 0)
                std::cout << win::read_log_part(root / "probe.log", 0, 6000).text << std::flush;
            std::error_code error;
            std::filesystem::remove_all(root, error);
        }
    } remove_root{root};
    static_cast<void>(win::start_debug_log(root, L"probe"));
    // Fix M4: remembering Always accept writes only that flag, into the
    // registry as it is now. An entry edited meanwhile keeps the edits, and
    // one removed meanwhile stays removed.
    {
        const auto path = root / "policy-registry.json";
        rwn::host::TrustedDevice device{.tag = {}, .name = "Probe X", .always_accept = false, .allow_input = true,
                                        .allow_audio = false,
                                        .paired_at = std::chrono::floor<std::chrono::seconds>(
                                            std::chrono::system_clock::now())};
        tcp::secure_random(device.tag);
        rwn::host::TrustRegistry registry;
        registry.upsert(device);
        registry.save(path);
        auto policy = rwn::preview::make_in_process_policy(path);
        auto edited = device;
        edited.name = "Edited X";
        edited.allow_input = false;
        registry.upsert(edited);
        registry.save(path);
        check(policy->remember_always_accept(device.tag));
        const auto remembered = rwn::host::TrustRegistry::load(path);
        const auto* entry = remembered.find_by_tag(device.tag);
        check(entry && entry->always_accept && entry->name == "Edited X" && !entry->allow_input);
        check(registry.remove(device.tag));
        registry.save(path);
        check(!policy->remember_always_accept(device.tag));
        check(rwn::host::TrustRegistry::load(path).devices().empty());
        std::filesystem::remove(path);
    }
    // Re-review follow-up: how an admitted session's end reaches the
    // policy. The tray's Disconnect counts even when the session then
    // throws (an ACK timeout, a transport error) before should_end is
    // polled: host_disconnect (no grace, the 10 s cooldown), not a drop.
    std::size_t disconnect_survives_throw{};
    {
        struct Recording final : rwn::preview::HostPolicyChannel {
            std::vector<std::string> calls;
            rwn::host::Admission decide(const rwn::host::TrustedDevice&, bool) override {
                return rwn::host::Admission::ask;
            }
            void on_consent(const rwn::transport::PairingTag&, rwn::host::ConsentOutcome) override {}
            void on_session_start(const rwn::transport::PairingTag&) override {}
            void on_activity() override {}
            bool expired() override { return false; }
            void on_session_end(const rwn::host::EndReason reason) override {
                calls.push_back("end " + std::to_string(static_cast<unsigned>(reason)));
            }
            void on_session_lost() override { calls.push_back("lost"); }
            void upsert_device(rwn::host::TrustedDevice) override {}
            bool remember_always_accept(const rwn::transport::PairingTag&) override { return false; }
            bool pairing_begin(rwn::host::PairingGate::Source) override { return false; }
            void pairing_end(rwn::host::PairingGate::Source, bool) override {}
            bool secure_attention() override { return false; }
            void renewal_failed(const rwn::transport::PairingTag&) override {}
        };
        using rwn::host::EndReason;
        const auto recorded = [](const std::optional<EndReason> reason, const bool by_user, const bool stopping) {
            Recording policy;
            rwn::preview::detail::record_session_end(policy, reason, by_user, stopping);
            check(policy.calls.size() == 1U);
            return policy.calls.front();
        };
        // Disconnect while the same device was taking its session over.
        check(recorded(EndReason::busy, true, false) == "end 5");
        check(recorded(EndReason::idle, true, false) == "end 5");
        check(recorded(EndReason::busy, false, false) == "end 3");
        // The session threw (no reason) after the tray's Disconnect.
        check(recorded(std::nullopt, true, false) == "end 5");
        check(recorded(std::nullopt, true, true) == "end 5");
        // It threw with no Disconnect: an unexpected drop keeps the grace.
        check(recorded(std::nullopt, false, false) == "lost");
        // Ended through should_end, as before.
        check(recorded(EndReason::host_disconnect, true, false) == "end 5");
        check(recorded(EndReason::idle, false, false) == "end 1");
        check(recorded(EndReason::viewer_closed, false, false) == "end 6");
        // The helper stopping (logoff, restart) is not a Disconnect.
        check(recorded(EndReason::host_disconnect, false, true) == "lost");
        check(recorded(EndReason::host_disconnect, true, true) == "end 5");
        // The same through the service's policy: the cooldown is set at once.
        const auto policy_root = root / "disconnect-throw";
        std::filesystem::create_directories(policy_root);
        rwn::host::TrustRegistry registry;
        rwn::host::TrustedDevice device{.tag = {}, .name = "Probe", .always_accept = true, .allow_input = true,
                                        .allow_audio = false,
                                        .paired_at = std::chrono::sys_seconds{std::chrono::seconds{1766140800}}};
        device.tag[0] = std::byte{7};
        registry.upsert(device);
        registry.save(policy_root / "trusted-devices.json");
        for (const bool by_user : {true, false}) {
            auto policy = rwn::preview::make_in_process_policy(policy_root / "trusted-devices.json");
            check(policy->decide(device, true) == rwn::host::Admission::admit);
            policy->on_session_start(device.tag);
            rwn::preview::detail::record_session_end(*policy, std::nullopt, by_user, false);
            // After the Disconnect even an always-accept device is refused
            // for 10 s; after a plain drop it is admitted again.
            check(policy->decide(device, true) ==
                  (by_user ? rwn::host::Admission::reject_cooldown : rwn::host::Admission::admit));
        }
        std::filesystem::remove_all(policy_root);
        ++disconnect_survives_throw;
        // Who takes the place of a running session: the same device at any
        // time, and one that may come in unasked once nobody has used the
        // session for the idle time. A device that has to ask never does, and
        // neither does a window that comes back by itself.
        using rwn::preview::detail::earlier_session;
        using rwn::preview::detail::EarlierSession;
        auto other = device;
        other.tag[0] = std::byte{8};
        for (const bool returning : {false, true})
            check(earlier_session(device.tag, 0s, device, returning, 15min) == EarlierSession::replaced);
        check(earlier_session(device.tag, 14min + 59s, other, false, 15min) == EarlierSession::stays);
        check(earlier_session(device.tag, 15min, other, false, 15min) == EarlierSession::unattended);
        check(earlier_session(device.tag, 48h, other, true, 15min) == EarlierSession::stays);
        other.always_accept = false;
        check(earlier_session(device.tag, 48h, other, false, 15min) == EarlierSession::stays);
        // A session that somebody starts is in use; one whose window is back
        // by itself was used when its device's last one was, if ever.
        using rwn::preview::detail::last_used_at_start;
        const auto now = std::chrono::steady_clock::now();
        check(last_used_at_start(false, now - 1h, now, 15min) == now);
        check(last_used_at_start(true, now - 1min, now, 15min) == now - 1min);
        check(last_used_at_start(true, now - 1h, now, 15min) == now - 1h);
        check(last_used_at_start(true, std::nullopt, now, 15min) == now - 15min);
    }
    std::size_t bar_replayed{};
    // Final review C2: a tray that connects while a session is already
    // running (the tray started late, or the helper restarted) is sent the
    // "being controlled" bar at once; one that connects with no session is
    // sent nothing.
    {
        rwn::preview::HostSessionSettings bar;
        DWORD own{};
        check(ProcessIdToSessionId(GetCurrentProcessId(), &own));
        bar.session_id = own;
        bar.require_console_session = false;
        bar.consent_pipe = L"\\\\.\\pipe\\LanPilot.Consent.Fixture.Bar." + std::to_wstring(GetCurrentProcessId());
        bar.consent_clients.push_back(rwn::platform::windows::OwnedSid::current_user());
        rwn::preview::detail::ConsentBroker broker(bar);
        rwn::core::CancellationSource broker_stop;
        std::jthread broker_thread([&] { broker.run(broker_stop.token()); });
        struct StopBroker {
            rwn::core::CancellationSource& stop;
            ~StopBroker() { stop.request_stop(); }
        } stop_broker{broker_stop};
        broker.notice({.device_name = "Probe bar", .started = true});
        {
            ScriptedTray late;
            late.start(bar.consent_pipe);
            const auto shown = late.wait_notice(0);
            check(shown.started && shown.device_name == "Probe bar");
            broker.notice({.device_name = "Probe bar", .started = false});
            const auto hidden = late.wait_notice(1);
            check(!hidden.started && late.notices_seen().size() == 2U);
            late.stop();
        }
        {
            ScriptedTray idle;
            idle.start(bar.consent_pipe);
            check(idle.notices_seen().empty());
            // Final review m1: a session that starts cancels the open
            // prompt; the waiting connection gets busy (not the user's
            // answer, so no cooldown), well before the prompt's timeout.
            idle.answer = ScriptedTray::Answer::hold;
            auto asked = std::async(std::launch::async, [&] {
                return broker.ask({.id = 0, .device_name = "Probe asked", .wants_input = true, .pairing = false,
                                   .comparison = {}},
                                  broker_stop.token());
            });
            idle.wait_count(0);
            const auto cancelled_at = std::chrono::steady_clock::now();
            broker.cancel_prompts();
            check(asked.wait_for(5s) == std::future_status::ready);
            check(asked.get() == rwn::preview::detail::ConsentAnswer::busy);
            check(std::chrono::steady_clock::now() - cancelled_at < 2s);
            idle.answer = ScriptedTray::Answer::accept;  // the late answer is ignored
            idle.stop();
        }
        ++bar_replayed;
    }
    check(_wputenv_s(L"LANPILOT_HOST_DATA_ROOT", root.c_str()) == 0);
    auto settings = rwn::preview::host_session_settings();
    check(settings.fixture && settings.data_root == root && settings.bind_ipv4 == "127.0.0.1");
    const auto registry_path = root / "trusted-devices.json";

    std::mutex reload_mutex;
    std::condition_variable reloaded;
    std::optional<std::size_t> served;
    std::size_t reloads{};
    settings.reloaded = [&](const std::size_t devices) {
        {
            std::lock_guard lock(reload_mutex);
            served = devices;
            ++reloads;
        }
        reloaded.notify_all();
    };
    const auto wait_served = [&](const std::size_t devices) {
        std::unique_lock lock(reload_mutex);
        check(reloaded.wait_for(lock, 15s, [&] { return served == devices; }));
    };
    const auto reload_count = [&] {
        std::lock_guard lock(reload_mutex);
        return reloads;
    };
    // Waits for a reload after `before` and returns how many it served.
    const auto wait_reload = [&](const std::size_t before) {
        std::unique_lock lock(reload_mutex);
        check(reloaded.wait_for(lock, 15s, [&] { return reloads > before; }));
        return *served;
    };
    // Ruling 4 in the fixture: the console session is scripted.
    const DWORD own_session = settings.session_id;
    std::atomic<DWORD> console{own_session};
    settings.require_console_session = true;
    settings.console_session = [&] { return console.load(); };
    // Final review m10: the input desktop (Default, or the lock screen /
    // Winlogon) is scripted too.
    std::atomic_bool desktop_locked{};
    settings.input_desktop_is_default = [&] { return !desktop_locked.load(); };
    // The product's prompt timeouts, shortened with the same order: a pairing
    // comparison waits longer than a desktop prompt.
    check(rwn::preview::HostSessionSettings{}.consent_prompt_timeout == rwn::host::consent_prompt_timeout &&
          rwn::preview::HostSessionSettings{}.pairing_prompt_timeout == rwn::host::pairing_prompt_timeout &&
          rwn::host::consent_prompt_timeout == 30s && rwn::host::pairing_prompt_timeout == 120s);
    // How long a session has had no input when another device may take its
    // place: the idle time of a device that has to ask, also shortened.
    constexpr auto unattended_after = 3s;
    check(rwn::preview::HostSessionSettings{}.unattended_after == rwn::host::session_idle_timeout);
    settings.unattended_after = unattended_after;
    settings.consent_prompt_timeout = 4s;
    settings.pairing_prompt_timeout = 10s;
    std::promise<std::pair<std::uint16_t, std::uint16_t>> ready;
    auto ports_ready = ready.get_future();
    settings.ready = [&](const std::uint16_t desktop, const std::uint16_t pairing) {
        ready.set_value({desktop, pairing});
    };
    const auto pipe_name = settings.consent_pipe;
    // Host pairings keep their keys and certificates in the current user's
    // stores in this fixture. Runs after the host below has stopped.
    struct RemoveHostPairings {
        std::filesystem::path pairings;
        ~RemoveHostPairings() {
            try {
                if (!std::filesystem::is_directory(pairings)) return;
                auto keys = rwn::platform::windows::enrollment_key_store();
                auto ids = rwn::platform::windows::enrollment_identity_store();
                auto verifier = rwn::platform::windows::enrollment_pairing_verifier();
                for (const auto& entry : std::filesystem::directory_iterator(pairings))
                    cleanup(entry.path(), *keys, *ids, *verifier);
            } catch (const std::exception& error) {
                std::cerr << "fixture cleanup failed: " << error.what() << '\n';
            }
        }
    } remove_host_pairings{root / "pairings"};
    rwn::core::CancellationSource host_stop;
    auto host = std::async(std::launch::async, [&] {
        return rwn::preview::serve_host_session(std::move(settings), host_stop.token());
    });
    std::optional<HostSessionController> a, b, c, retry, d, g;
    std::atomic_bool stop{};
    std::size_t unknown_status_closed{}, pairing_rejected{}, removed_closed{}, removed_told{}, connected_by_device{};
    std::size_t forgotten{}, tray_disconnect_final{}, prompt_cancelled_by_session{}, unreadable_registry_dropped{};
    std::size_t own_session_replaced{}, half_attempt_dropped{}, unattended_session_ended{};
    std::size_t returned_window_harmless{};
    std::size_t locked_refused{}, pairing_port_gated{};
    try {
        check(ports_ready.wait_for(15s) == std::future_status::ready);
        const auto [desktop_port, pairing_port] = ports_ready.get();
        static_cast<void>(desktop_port);
        wait_served(0);
        ScriptedTray tray;
        tray.start(pipe_name);
        const auto loopback = tcp::parse_route_ipv4("127.0.0.1");

        // Pairs `controller` from `source`; false when the host refused.
        // `slow` passes between the connection and its first bytes: a Viewer
        // makes its key there, which a busy computer can hold up for seconds.
        const auto pair = [&](HostSessionController& controller, const char* source,
                              const std::chrono::milliseconds slow = {}) {
            e::EnrollmentSetupCallbacks callbacks;
            callbacks.random = tcp::secure_random;
            callbacks.show_comparison = [&](auto model) {
                controller.binding = model->binding();
                check(model->local_decision(model->binding(), true, e::PairingSession::Clock::now()));
            };
            try {
                auto channel = connect_pairing_port(source, pairing_port);
                std::this_thread::sleep_for(slow);
                static_cast<void>(e::enroll_client(*channel, *controller.file, *controller.keys, *controller.ids,
                                                   *controller.verifier, loopback, callbacks, stop));
                return true;
            } catch (const std::exception& error) {
                std::cerr << "host session probe: pairing from " << source << " refused: " << error.what() << '\n';
                return false;
            }
        };
        // R8.2: the comparison reaches the host only through the tray, and
        // the tray's approval completes the pairing.
        a.emplace();
        b.emplace();
        for (auto* controller : {&*a, &*b}) {
            const auto before = tray.count();
            check(pair(*controller, "127.0.0.1", controller == &*b ? 4s : 0s));
            check(tray.count() == before + 1);
            const auto request = tray.last();
            check(request.pairing && !request.wants_input && request.device_name == "127.0.0.1" &&
                  request.comparison == rwn::host::format_pairing_comparison(controller->binding));
            wait_served(controller == &*a ? 1 : 2);
        }
        {
            const auto registry = rwn::host::TrustRegistry::load(registry_path);
            check(registry.devices().size() == 2);
            for (auto* controller : {&*a, &*b}) {
                const auto* device = registry.find_by_tag(controller->tag());
                check(device && rwn::host::valid_device_name(device->name) && !device->always_accept &&
                      device->allow_input && device->allow_audio && device->allow_clipboard);
                check(std::filesystem::is_directory(root / "pairings" / rwn::transport::pairing_id(device->tag)));
            }
        }

        std::size_t devices = 2;
        // Sets a device's always-accept in the registry file and waits for
        // the helper to reload it.
        const auto set_always_accept = [&](HostSessionController& controller, const bool always) {
            auto registry = rwn::host::TrustRegistry::load(registry_path);
            auto device = *registry.find_by_tag(controller.tag());
            if (device.always_accept == always) return;  // no change, no reload
            device.always_accept = always;
            registry.upsert(device);
            const auto before = reload_count();
            registry.save(registry_path);
            check(wait_reload(before) == devices);
        };
        // Every registry change is reloaded, also two within one second (the
        // file time has whole-second resolution here): an edit right after a
        // pairing, or a removal right after an edit, must not wait an hour.
        for (const bool always : {true, false, true, false}) set_always_accept(*a, always);

        // R8.3: a status request that matches no pairing, or no request at
        // all, is closed without a byte.
        {
            std::vector<std::byte> request(164);
            tcp::secure_random(request);
            std::memcpy(request.data(), "LPQ1", 4);
            auto channel = connect_pairing_port("127.0.0.1", pairing_port);
            channel->write(request, e::PairingSession::Clock::now() + 3s, stop);
            check(closed_without_reply(*channel));
            ++unknown_status_closed;
            auto junk = connect_pairing_port("127.0.0.1", pairing_port);
            const std::array garbage{std::byte{'G'}, std::byte{'E'}, std::byte{'T'}, std::byte{' '}};
            junk->write(garbage, e::PairingSession::Clock::now() + 3s, stop);
            check(closed_without_reply(*junk));
            ++unknown_status_closed;
        }

        // R8.2: a declined comparison completes nothing, and the same source
        // is then closed without a prompt for 60 s.
        tray.answer = ScriptedTray::Answer::reject;
        c.emplace();
        retry.emplace();
        {
            const auto before = tray.count();
            check(!pair(*c, "127.0.0.2"));
            check(tray.count() == before + 1 && tray.last().pairing);
            std::this_thread::sleep_for(500ms);
            check(!pair(*retry, "127.0.0.2"));
            check(tray.count() == before + 1);
            ++pairing_rejected;
        }
        // Final review m10: a locked screen (the input desktop is not
        // Default) counts as no tray: pairing is refused unasked.
        desktop_locked = true;
        {
            const auto before = tray.count();
            d.emplace();
            check(!pair(*d, "127.0.0.3"));
            check(tray.count() == before);
            ++locked_refused;
        }
        desktop_locked = false;
        // With no tray, pairing is refused without a prompt.
        tray.stop();
        d.emplace();
        check(!pair(*d, "127.0.0.3"));
        ++pairing_rejected;
        check(rwn::host::TrustRegistry::load(registry_path).devices().size() == 2);

        rwn::core::CancellationSource session;
        // The host takes 30 connections per 10 s from one address, and a
        // session opens three: waits until one more fits.
        std::mutex pace_mutex;
        std::deque<std::chrono::steady_clock::time_point> sessions_opened;
        const auto pace = [&] {
            std::lock_guard lock(pace_mutex);
            if (sessions_opened.size() < 9) return;
            std::this_thread::sleep_until(sessions_opened.front() + 10100ms);
            sessions_opened.pop_front();
        };
        const auto credentials = [&](HostSessionController& controller) {
            pace();
            {
                std::lock_guard lock(pace_mutex);
                sessions_opened.push_back(std::chrono::steady_clock::now());
            }
            controller.ids = win::enrollment_identity_store();
            const auto connection = win::saved_windows_lan_connection(*controller.file, *controller.ids,
                                                                      *controller.verifier);
            auto active = win::refresh_native_credentials(connection.options, connection.endpoint, *controller.file,
                *controller.keys, *controller.ids, *controller.verifier, pairing_port, session.token());
            active.pairing_tag = controller.tag();
            return std::pair{active, connection.endpoint};
        };
        const auto connect = [&](HostSessionController& controller, const bool request_input,
                                 rwn::viewer::ReturningWindow* const window = nullptr) {
            const auto [active, endpoint] = credentials(controller);
            return std::make_unique<rwn::viewer::TlsPreviewConnection>(active, endpoint, request_input, nullptr, true,
                                                                       window);
        };
        const auto expect_end = [&](HostSessionController& controller, const std::uint8_t reason) {
            auto viewer = connect(controller, true);
            ProbeStream wire;
            check(pump_windows_stream(*viewer, wire, false) == reason);
        };

        // Review: the firewall opens 45444 on every profile. Silent peers no
        // longer hold up a real status request (before, each one held the
        // accept loop 3 s), and two sources filling the gate (8 in all, 4
        // each) cannot refuse it either: a newcomer evicts the oldest silent
        // peer, which is reset. A fifth from one source is reset at once,
        // and one source gets 10 connections per 10 s.
        {
            const auto status_request = [&] {
                const auto started = std::chrono::steady_clock::now();
                a->ids = win::enrollment_identity_store();
                const auto saved = win::saved_windows_lan_connection(*a->file, *a->ids, *a->verifier);
                static_cast<void>(win::refresh_native_credentials(saved.options, saved.endpoint, *a->file, *a->keys,
                                                                  *a->ids, *a->verifier, pairing_port,
                                                                  session.token()));
                return std::chrono::steady_clock::now() - started;
            };
            std::vector<std::unique_ptr<e::EnrollmentChannel>> silent;
            for (const auto* source : {"127.0.0.70", "127.0.0.70", "127.0.0.70", "127.0.0.70", "127.0.0.71",
                                       "127.0.0.71", "127.0.0.71", "127.0.0.71"}) {
                silent.push_back(connect_pairing_port(source, pairing_port));
                std::this_thread::sleep_for(20ms);  // admitted in this order
            }
            std::this_thread::sleep_for(300ms);
            const auto served_in = status_request();
            check(served_in < 2s);
            // The oldest silent peer made room and was reset.
            check(closed_without_reply(*silent.front()));
            // A fifth from a source that holds four is reset at once.
            const auto fifth = std::chrono::steady_clock::now();
            check(pairing_port_close("127.0.0.71", pairing_port, "GET ") == PortClose::reset);
            check(std::chrono::steady_clock::now() - fifth < 1s);
            // A third source refills the gate; a status request still gets in.
            for (const auto* source : {"127.0.0.72", "127.0.0.72", "127.0.0.72"})
                silent.push_back(connect_pairing_port(source, pairing_port));
            std::this_thread::sleep_for(300ms);
            check(status_request() < 2s);
            silent.clear();
            std::this_thread::sleep_for(500ms);
            unsigned graceful = 0, reset = 0;
            for (int attempt = 0; attempt < 14; ++attempt) {
                const auto close = pairing_port_close("127.0.0.80", pairing_port, "GET ");
                graceful += close == PortClose::graceful ? 1U : 0U;
                reset += close == PortClose::reset ? 1U : 0U;
            }
            check(graceful == 10 && reset == 4);
            // Other sources are not throttled by it.
            check(pairing_port_close("127.0.0.81", pairing_port, "GET ") == PortClose::graceful);
            std::cout << "pairing port: status served in "
                      << std::chrono::duration_cast<std::chrono::milliseconds>(served_in).count()
                      << " ms with the gate full of silent peers; flood graceful=" << graceful << " reset=" << reset
                      << '\n';
            ++pairing_port_gated;
        }

        // An attempt of which only the first channel arrived (the network
        // broke in between) is over as soon as the Viewer gives it up. The
        // host does not take the next attempt's first channel for its second.
        {
            const auto [active, endpoint] = credentials(*b);
            auto alone = win::connect_dedicated_tls_channel(active, endpoint);
            std::this_thread::sleep_for(300ms);
            alone->cancel();
            alone.reset();
            std::this_thread::sleep_for(1s);  // the shortest wait of a window that reconnects
            expect_end(*b, visual_session_end_rejected);
            ++half_attempt_dropped;
        }
        // One whose second channel is only slow is waited for.
        {
            const auto [active, endpoint] = credentials(*b);
            const auto first = win::connect_dedicated_tls_channel(active, endpoint);
            std::this_thread::sleep_for(700ms);
            const auto second = win::connect_dedicated_tls_channel(active, endpoint);
            std::array<std::byte, rwn::transport::channel_hello_bytes> hello{};
            rwn::transport::TlsStreamIo(*first).read_exact(hello, 2s);
            check(rwn::transport::decode_channel_hello(hello).channel == rwn::transport::TcpChannel::visual);
        }
        std::this_thread::sleep_for(1s);
        // No tray: a device that is not always-accept is rejected unasked.
        expect_end(*b, visual_session_end_rejected);
        ScriptedTray scripted;
        scripted.answer = ScriptedTray::Answer::reject;
        scripted.start(pipe_name);
        // Final review m10: with the screen locked, a prompt would not be
        // seen: rejected unasked, with no cooldown (it is prompted next).
        desktop_locked = true;
        expect_end(*a, visual_session_end_rejected);
        check(scripted.count() == 0);
        desktop_locked = false;
        ++locked_refused;
        // R8.1: the prompt comes after TLS and the selector lookup, and a
        // declined prompt admits nothing. A rejected device is rejected
        // again within 10 s without a prompt.
        expect_end(*a, visual_session_end_rejected);
        check(scripted.count() == 1);
        {
            const auto request = scripted.last();
            const auto registry = rwn::host::TrustRegistry::load(registry_path);
            check(!request.pairing && request.wants_input &&
                  request.device_name == registry.find_by_tag(a->tag())->name);
        }
        expect_end(*a, visual_session_end_rejected);
        check(scripted.count() == 1);

        std::size_t snapshots{};
        if (capture) {
            // Sessions capture the real desktop; run by hand (not in ctest),
            // unlocked: the real input desktop is then Default (m10).
            check(rwn::platform::windows::input_desktop_is_default());
            std::this_thread::sleep_for(rwn::host::consent_reject_cooldown);
            scripted.answer = ScriptedTray::Answer::accept_always;
            auto first = connect(*a, true);
            ProbeStream first_wire;
            check(!pump_windows_stream(*first, first_wire, true));
            ++snapshots;
            check(scripted.count() == 2);
            // R8.6: a second device while the first is active gets busy,
            // without a prompt, and the first is unaffected.
            expect_end(*b, visual_session_end_busy);
            check(scripted.count() == 2);
            send_windows_control(*first, first_wire, ReverseControlType::request_full_snapshot);
            check(!pump_windows_stream(*first, first_wire, true));
            send_windows_control(*first, first_wire, ReverseControlType::session_close);
            reject([&] { static_cast<void>(pump_windows_stream(*first, first_wire, false)); });
            first.reset();
            wait_served(2);
            check(rwn::host::TrustRegistry::load(registry_path).find_by_tag(a->tag())->always_accept);
            // The second device, alone, is asked and admitted.
            scripted.answer = ScriptedTray::Answer::accept;
            for (auto* controller : {&*b, &*a}) {
                const auto before = scripted.count();
                auto viewer = connect(*controller, true);
                ProbeStream wire;
                check(!pump_windows_stream(*viewer, wire, true));
                ++snapshots;
                // b is asked; a is now always-accept and is not.
                check(scripted.count() == before + (controller == &*b ? 1 : 0));
                send_windows_control(*viewer, wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*viewer, wire, false)); });
            }
            // Final review C1: the tray's Disconnect ends the session for
            // good. The Viewer reads session_end(host_disconnect), which does
            // not reconnect, and an immediate reconnect of the same device
            // (always-accept here) is refused without a prompt; after the
            // 10 s cooldown it is admitted again.
            {
                const auto before = scripted.count();
                auto viewer = connect(*a, true);
                ProbeStream wire;
                check(!pump_windows_stream(*viewer, wire, true));
                ++snapshots;
                const auto notices = scripted.notices_seen().size();
                scripted.press_disconnect = true;
                const auto reason = pump_windows_stream(*viewer, wire, false);
                check(reason == visual_session_end_host_disconnect);
                check(!visual_session_end_allows_reconnect(*reason));
                viewer.reset();
                const auto hidden = scripted.wait_notice(notices);
                check(!hidden.started);
                expect_end(*a, visual_session_end_rejected);
                check(scripted.count() == before);
                std::this_thread::sleep_for(rwn::host::consent_reject_cooldown);
                auto again = connect(*a, true);
                ProbeStream again_wire;
                check(!pump_windows_stream(*again, again_wire, true));
                ++snapshots;
                check(scripted.count() == before);
                send_windows_control(*again, again_wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*again, again_wire, false)); });
                ++tray_disconnect_final;
            }
            // The device connects again while the host still holds its
            // session, as after a network change the host has not noticed:
            // the new session takes the old one's place, unasked. An old
            // Viewer that is still there reads busy, which ends it for good
            // (two windows never take the session from each other in turn);
            // one that is gone reads nothing.
            for (const bool still_there : {true, false}) {
                const auto before = scripted.count();
                auto held = connect(*a, true);
                ProbeStream held_wire;
                check(!pump_windows_stream(*held, held_wire, true));
                pace();
                std::optional<SessionReader> told;
                if (still_there) told.emplace(*held, held_wire);
                const auto began = std::chrono::steady_clock::now();
                auto next = connect(*a, true);
                ProbeStream next_wire;
                check(!pump_windows_stream(*next, next_wire, true));
                check(std::chrono::steady_clock::now() - began < 5s);
                snapshots += 2;
                if (still_there) check(told->end() == visual_session_end_busy);
                check(scripted.count() == before);
                // Another device still finds the host busy.
                if (still_there) expect_end(*b, visual_session_end_busy);
                send_windows_control(*next, next_wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*next, next_wire, false)); });
                ++own_session_replaced;
            }
            // A window that was left open and has had no input for the idle
            // time gives way to another device that may come in unasked; one
            // that is being used does not, and a device that has to ask never
            // ends another's session.
            {
                const auto before = scripted.count();
                auto left = connect(*a, true);
                ProbeStream left_wire;
                check(!pump_windows_stream(*left, left_wire, true));
                std::this_thread::sleep_for(unattended_after);
                expect_end(*b, visual_session_end_busy);
                set_always_accept(*b, true);
                send_windows_control(*left, left_wire, ReverseControlType::release_all_input);
                std::this_thread::sleep_for(500ms);
                expect_end(*b, visual_session_end_busy);
                std::this_thread::sleep_for(unattended_after);
                SessionReader told(*left, left_wire);
                auto next = connect(*b, true);
                ProbeStream next_wire;
                check(!pump_windows_stream(*next, next_wire, true));
                check(told.end() == visual_session_end_idle);
                snapshots += 2;
                check(scripted.count() == before);
                send_windows_control(*next, next_wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*next, next_wire, false)); });
                ++unattended_session_ended;
            }
            // A window whose connection was lost comes back by itself, maybe
            // with nobody in front of it. It ends nobody's session, also not
            // that of somebody who only watches, and its own was last used
            // before the connection was lost: who comes for the computer gets
            // in at once.
            {
                const auto before = scripted.count();
                rwn::viewer::ReturningWindow window;
                auto left = connect(*a, true, &window);
                ProbeStream left_wire;
                check(!pump_windows_stream(*left, left_wire, true));
                check(window.host_reads_it);
                left.reset();
                window.by_itself = true;
                auto watched = connect(*b, true);
                ProbeStream watched_wire;
                check(!pump_windows_stream(*watched, watched_wire, true));
                std::this_thread::sleep_for(unattended_after);
                // Refused, it tries again for a while.
                for (int attempt = 0; attempt < 2; ++attempt) {
                    auto back = connect(*a, true, &window);
                    ProbeStream wire;
                    check(pump_windows_stream(*back, wire, false) == visual_session_end_busy);
                }
                send_windows_control(*watched, watched_wire, ReverseControlType::request_full_snapshot);
                check(!pump_windows_stream(*watched, watched_wire, true));
                send_windows_control(*watched, watched_wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*watched, watched_wire, false)); });
                watched.reset();
                auto back = connect(*a, true, &window);
                ProbeStream back_wire;
                check(!pump_windows_stream(*back, back_wire, true));
                SessionReader told(*back, back_wire);
                auto next = connect(*b, true);
                ProbeStream next_wire;
                check(!pump_windows_stream(*next, next_wire, true));
                check(told.end() == visual_session_end_idle);
                snapshots += 4;
                check(scripted.count() == before);
                send_windows_control(*next, next_wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*next, next_wire, false)); });
                set_always_accept(*b, false);
                ++returned_window_harmless;
            }
            // Final review m1: a session that starts while another device's
            // prompt is open cancels that prompt: the other device gets busy
            // at once (no cooldown), and its late answer changes nothing.
            {
                scripted.answer = ScriptedTray::Answer::hold;
                const auto before = scripted.count();
                auto waiting = std::async(std::launch::async, [&] { expect_end(*b, visual_session_end_busy); });
                scripted.wait_count(before);
                check(!scripted.last().pairing);
                auto viewer = connect(*a, true);
                ProbeStream wire;
                check(!pump_windows_stream(*viewer, wire, true));
                ++snapshots;
                check(waiting.wait_for(5s) == std::future_status::ready);
                waiting.get();
                scripted.answer = ScriptedTray::Answer::accept_always;  // the late answer: ignored
                send_windows_control(*viewer, wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*viewer, wire, false)); });
                check(!rwn::host::TrustRegistry::load(registry_path).find_by_tag(b->tag())->always_accept);
                scripted.answer = ScriptedTray::Answer::accept;
                ++prompt_cancelled_by_session;
            }
            // Final review m5: the registry briefly unreadable during a
            // session is not a revocation. The session ends as an unexpected
            // drop (no session_end), and the device keeps its grace: once
            // the registry is readable again it reconnects unasked.
            {
                const auto before = scripted.count();
                auto viewer = connect(*b, true);
                ProbeStream wire;
                check(!pump_windows_stream(*viewer, wire, true));
                ++snapshots;
                check(scripted.count() == before + 1);
                const auto good = rwn::host::TrustRegistry::load(registry_path);
                {
                    std::ofstream corrupt(registry_path, std::ios::binary | std::ios::trunc);
                    corrupt << "{\"version\":1,\"devices\":[";
                }
                wait_served(0);
                std::optional<std::uint8_t> ended;
                bool dropped = false;
                try {
                    ended = pump_windows_stream(*viewer, wire, false);
                } catch (const std::exception&) {
                    dropped = true;
                }
                check(dropped && !ended);
                viewer.reset();
                good.save(registry_path);
                wait_served(devices);
                auto again = connect(*b, true);
                ProbeStream again_wire;
                check(!pump_windows_stream(*again, again_wire, true));
                ++snapshots;
                check(scripted.count() == before + 1);  // the grace: not asked
                send_windows_control(*again, again_wire, ReverseControlType::session_close);
                reject([&] { static_cast<void>(pump_windows_stream(*again, again_wire, false)); });
                ++unreadable_registry_dropped;
            }
            // Fix M4, end to end: the device is removed while its prompt is
            // open and the user then ticks Always accept. The removal wins:
            // the registry does not get the device back, and its session
            // ends as revoked at the next reload.
            set_always_accept(*a, false);
            const auto original = *rwn::host::TrustRegistry::load(registry_path).find_by_tag(a->tag());
            {
                std::lock_guard lock(scripted.mutex);
                scripted.before_reply = [&] {
                    auto registry = rwn::host::TrustRegistry::load(registry_path);
                    check(registry.remove(a->tag()));
                    registry.save(registry_path);
                };
            }
            scripted.answer = ScriptedTray::Answer::accept_always;
            {
                auto viewer = connect(*a, true);
                ProbeStream wire;
                check(pump_windows_stream(*viewer, wire, false) == visual_session_end_revoked);
            }
            {
                std::lock_guard lock(scripted.mutex);
                scripted.before_reply = {};
            }
            check(!rwn::host::TrustRegistry::load(registry_path).find_by_tag(a->tag()));
            wait_served(devices - 1);
            auto registry = rwn::host::TrustRegistry::load(registry_path);
            registry.upsert(original);
            registry.save(registry_path);
            wait_served(devices);
            scripted.answer = ScriptedTray::Answer::accept;
        }

        // Ruling 4 (fix M6): the tray must still be in the active console
        // session when each prompt is sent. Otherwise it is dropped unasked
        // and the prompt counts as no tray (no consent cooldown).
        {
            scripted.answer = ScriptedTray::Answer::reject;
            scripted.drop_expected = true;
            const auto before = scripted.count();
            console = own_session + 1;
            expect_end(*b, visual_session_end_rejected);
            check(scripted.count() == before);
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            while (!scripted.dropped) {
                check(std::chrono::steady_clock::now() < deadline);
                std::this_thread::sleep_for(20ms);
            }
            console = own_session;
        }
        std::optional<ScriptedTray> tray2;
        tray2.emplace();
        // Final review C2, end to end: a session admitted with no tray
        // (always-accept), then the tray connects: the bar is shown at once.
        std::unique_ptr<rwn::viewer::TlsPreviewConnection> late_viewer;
        ProbeStream late_wire;
        if (capture) {
            set_always_accept(*b, true);
            late_viewer = connect(*b, true);
            check(!pump_windows_stream(*late_viewer, late_wire, true));
            ++snapshots;
        }
        tray2->start(pipe_name);
        if (capture) {
            const auto name = rwn::host::TrustRegistry::load(registry_path).find_by_tag(b->tag())->name;
            const auto shown = tray2->wait_notice(0);
            check(shown.started && shown.device_name == name);
            send_windows_control(*late_viewer, late_wire, ReverseControlType::session_close);
            reject([&] { static_cast<void>(pump_windows_stream(*late_viewer, late_wire, false)); });
            late_viewer.reset();
            check(!tray2->wait_notice(1).started);
            set_always_accept(*b, false);
            ++bar_replayed;
        }

        // Fix I1 (ruling 3): no session starts while a pairing is in
        // progress, not even for an always-accept device, whose input could
        // otherwise click the comparison. It is busy, unasked, and the
        // pairing then completes normally.
        {
            set_always_accept(*b, true);
            tray2->answer = ScriptedTray::Answer::hold;
            g.emplace();
            const auto before = tray2->count();
            auto pairing = std::async(std::launch::async, [&] { return pair(*g, "127.0.0.7"); });
            tray2->wait_count(before);
            check(tray2->last().pairing);
            expect_end(*b, visual_session_end_busy);
            check(tray2->count() == before + 1);
            tray2->answer = ScriptedTray::Answer::accept;
            check(pairing.get());
            wait_served(++devices);
            set_always_accept(*b, false);
        }

        // Fix M3: only the user's reject, or the pairing timeout, cools a
        // source down. A pairing refused because another prompt was open
        // (busy), or because the tray went away, may be tried again at once.
        {
            tray2->answer = ScriptedTray::Answer::hold;
            auto before = tray2->count();
            auto prompt = std::async(std::launch::async, [&] { expect_end(*g, visual_session_end_rejected); });
            tray2->wait_count(before);
            check(!tray2->last().pairing);
            HostSessionController busy, after_busy;
            check(!pair(busy, "127.0.0.8"));
            check(tray2->count() == before + 1);
            tray2->answer = ScriptedTray::Answer::reject;
            prompt.get();
            check(!pair(after_busy, "127.0.0.8"));
            check(tray2->count() == before + 2 && tray2->last().pairing);

            ScriptedTray leaving;
            leaving.answer = ScriptedTray::Answer::hold;
            tray2->stop();
            leaving.start(pipe_name);
            HostSessionController dropped, after_drop;
            auto pairing = std::async(std::launch::async, [&] { return pair(dropped, "127.0.0.9"); });
            leaving.wait_count(0);
            check(leaving.last().pairing);
            leaving.stop();
            check(!pairing.get());
            tray2.emplace();
            tray2->answer = ScriptedTray::Answer::reject;
            tray2->start(pipe_name);
            check(!pair(after_drop, "127.0.0.9"));
            check(tray2->count() == 1 && tray2->last().pairing);
        }

        // A controller that leaves once its comparison is on screen counts
        // like a reject: the source cools down, and a retry within 60 s is
        // closed without a prompt.
        {
            tray2->answer = ScriptedTray::Answer::hold;
            const auto before = tray2->count();
            HostSessionController leaver, returning;
            std::atomic_bool leave{};
            auto pairing = std::async(std::launch::async, [&] {
                e::EnrollmentSetupCallbacks callbacks;
                callbacks.random = tcp::secure_random;
                callbacks.show_comparison = [&](auto model) {
                    static_cast<void>(model->local_decision(model->binding(), true, e::PairingSession::Clock::now()));
                };
                try {
                    auto channel = connect_pairing_port("127.0.0.10", pairing_port);
                    static_cast<void>(e::enroll_client(*channel, *leaver.file, *leaver.keys, *leaver.ids,
                                                       *leaver.verifier, loopback, callbacks, leave));
                    return true;
                } catch (const std::exception&) {
                    return false;  // closes the connection
                }
            });
            tray2->wait_count(before);
            check(tray2->last().pairing);
            leave = true;
            check(!pairing.get());
            std::this_thread::sleep_for(1500ms);  // the host notices and ends its attempt
            tray2->answer = ScriptedTray::Answer::accept;  // the late answer is ignored
            check(!pair(returning, "127.0.0.10"));
            check(tray2->count() == before + 1);
        }

        // Task 8 fix B: a failure on the host's side after the user accepted
        // (here the trust entry cannot be written: the registry is corrupt)
        // is not the user's reject, so the source does not cool down and
        // may pair again at once.
        {
            tray2->answer = ScriptedTray::Answer::accept;
            const auto good = rwn::host::TrustRegistry::load(registry_path);
            {
                std::ofstream corrupt(registry_path, std::ios::binary | std::ios::trunc);
                corrupt << "{\"version\":1,\"devices\":[";
            }
            wait_served(0);
            const auto moved = [&] {
                std::size_t count{};
                for (const auto& entry : std::filesystem::directory_iterator(root / "pairings"))
                    count += entry.path().filename() != L"pending" ? 1U : 0U;
                return count;
            };
            const auto moved_before = moved();
            const auto before = tray2->count();
            HostSessionController unsaved, again;
            // 127.0.0.1: its name resolves at once, so the host writes the
            // trust entry right after it moves the pairing into place.
            static_cast<void>(pair(unsaved, "127.0.0.1"));
            check(tray2->count() == before + 1 && tray2->last().pairing);
            const auto moved_deadline = std::chrono::steady_clock::now() + 15s;
            while (moved() == moved_before) {
                check(std::chrono::steady_clock::now() < moved_deadline);
                std::this_thread::sleep_for(20ms);
            }
            std::this_thread::sleep_for(1s);  // the trust entry write fails meanwhile
            good.save(registry_path);
            wait_served(devices);
            check(rwn::host::TrustRegistry::load(registry_path).devices().size() == devices);
            check(pair(again, "127.0.0.1"));
            check(tray2->count() == before + 2 && tray2->last().pairing);
            wait_served(++devices);
            auto registry = rwn::host::TrustRegistry::load(registry_path);
            check(registry.remove(again.tag()));
            registry.save(registry_path);
            wait_served(--devices);
        }

        // Fix M1: an unanswered desktop prompt is a reject after the consent
        // timeout (4 s here, 30 s in the product), an unanswered pairing
        // comparison only after the pairing timeout (10 s here, 120 s).
        {
            tray2->answer = ScriptedTray::Answer::hold;
            const auto before = tray2->count();
            auto started = std::chrono::steady_clock::now();
            expect_end(*b, visual_session_end_rejected);
            auto waited = std::chrono::steady_clock::now() - started;
            check(tray2->count() == before + 1 && !tray2->last().pairing && waited >= 3500ms && waited < 8s);
            HostSessionController unanswered;
            started = std::chrono::steady_clock::now();
            check(!pair(unanswered, "127.0.0.6"));
            waited = std::chrono::steady_clock::now() - started;
            if (tray2->count() != before + 2 || waited < 9500ms || waited >= 25s)
                std::cerr << "host session probe: unanswered pairing: prompts=" << tray2->count() - before - 1
                          << " waited_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(waited).count()
                          << '\n';
            check(tray2->count() == before + 2 && tray2->last().pairing && waited >= 9500ms && waited < 25s);
            tray2->answer = ScriptedTray::Answer::accept;  // late answers: ignored
            // The pairing timeout, like a Decline, cools the source down.
            HostSessionController after_timeout;
            check(!pair(after_timeout, "127.0.0.6"));
            check(tray2->count() == before + 2);
        }

        // Fix M5: a device still in the registry whose renewal fails keeps
        // its previous credentials (and a running session is not revoked);
        // only removal from the registry revokes it.
        {
            set_always_accept(*a, false);
            const auto directory = root / "pairings" / rwn::transport::pairing_id(a->tag());
            auto parked = directory;
            parked += ".parked";
            std::filesystem::rename(directory, parked);
            set_always_accept(*b, true);  // a reload in which a's renewal fails
            tray2->answer = ScriptedTray::Answer::reject;
            const auto before = tray2->count();
            expect_end(*a, visual_session_end_rejected);  // still selected, and asked
            check(tray2->count() == before + 1 && !tray2->last().pairing);
            std::filesystem::rename(parked, directory);
            set_always_accept(*b, false);
        }

        // Task 10: connect by device. Candidate addresses are only routes:
        // a dead one is skipped, and the host is then reached through
        // "localhost" while its certificate is verified by the paired label
        // 127.0.0.1, with the pairing's pins and selector. The same address
        // without the label fails.
        {
            const auto connection = win::saved_windows_lan_connection(*a->file, *a->ids, *a->verifier);
            check(connection.endpoint.host == "127.0.0.1");
            auto pinned = connection.options;
            pinned.expected_server_name = L"127.0.0.1";
            pinned.pairing_tag = a->tag();
            pinned.establishment_stop = session.token();
            std::vector<std::string> routes;
            const auto refresh = [&](const win::SchannelFallbackClientOptions& options,
                                     const rwn::transport::TransportEndpoint& route) {
                routes.push_back(route.host);
                const auto status = route.host == "localhost" ? loopback : tcp::parse_route_ipv4(route.host);
                a->ids = win::enrollment_identity_store();
                return win::refresh_native_credentials(options, connection.endpoint, *a->file, *a->keys, *a->ids,
                                                       *a->verifier, pairing_port, session.token(), status);
            };
            tray2->answer = ScriptedTray::Answer::reject;
            const auto before = tray2->count();
            auto routed = rwn::viewer::connect_paired_windows_host(pinned, connection.endpoint,
                                                                   {"127.0.0.9"}, [] {
                                                                       return std::vector<std::string>{"127.0.0.9", "localhost"};
                                                                   }, true, refresh);
            check(routed.address == "localhost" &&
                  routes == std::vector<std::string>{"127.0.0.9", "localhost"});
            ProbeStream wire;
            check(pump_windows_stream(*routed.connection, wire, false) == visual_session_end_rejected);
            check(tray2->count() <= before + 1);  // asked, or within the 10 s reject cooldown
            routed.connection.reset();
            auto unlabelled = refresh(pinned, {"localhost", connection.endpoint.port, connection.endpoint.path});
            unlabelled.expected_server_name.clear();
            unlabelled.pairing_tag = a->tag();
            reject([&] {
                static_cast<void>(rwn::viewer::TlsPreviewConnection(
                    unlabelled, {"localhost", connection.endpoint.port, connection.endpoint.path}, true));
            });
            ++connected_by_device;
        }

        // Task 8 fix C: an integrity failure is not transient. Here a's and
        // b's pairing directories are swapped, so neither matches its trust
        // entry: both stop being served (closed at the selector, unasked)
        // until their own pairings are back.
        {
            const auto pairings = root / "pairings";
            const auto first = pairings / rwn::transport::pairing_id(a->tag());
            const auto second = pairings / rwn::transport::pairing_id(b->tag());
            const auto swap = [&] {
                auto parked = first;
                parked += ".parked";
                std::filesystem::rename(first, parked);
                std::filesystem::rename(second, first);
                std::filesystem::rename(parked, second);
            };
            swap();
            {
                // A reload in which a and b renew another's pairing.
                auto registry = rwn::host::TrustRegistry::load(registry_path);
                auto device = *registry.find_by_tag(g->tag());
                check(!device.always_accept);
                device.always_accept = true;
                registry.upsert(device);
                registry.save(registry_path);
            }
            wait_served(devices - 2);
            const auto before = tray2->count();
            for (auto* controller : {&*a, &*b})
                reject([&] { static_cast<void>(connect(*controller, true)); });
            check(tray2->count() == before);
            swap();
            set_always_accept(*g, false);
            wait_served(devices);
        }

        // R8.7: removing a device stops its next connection at the selector,
        // with no prompt, after one registry reload.
        {
            auto registry = rwn::host::TrustRegistry::load(registry_path);
            check(registry.remove(b->tag()));
            registry.save(registry_path);
        }
        wait_served(--devices);
        {
            const auto before = tray2->count();
            reject([&] { static_cast<void>(connect(*b, true)); });
            check(tray2->count() == before);
            ++removed_closed;
        }
        // Task 9 fix M9: the service then forgets b's host pairing: its
        // journal directory, its certificate (original and renewed) and the
        // keys it created. Here with this fixture's current-user stores.
        {
            namespace e = rwn::core::enrollment;
            const auto directory = root / "pairings" / rwn::transport::pairing_id(b->tag());
            auto keys = win::enrollment_key_store();
            auto identities = win::enrollment_identity_store();
            const auto verifier = win::enrollment_pairing_verifier();
            std::optional<e::EnrollmentCommitRecord> record;
            {
                auto file = win::enrollment_journal_fixture(directory, win::EnrollmentSlot::windows_host);
                record = e::DurablePairing::inspect(*file, *verifier);
            }
            check(record && record->staged.keys.size() == 2U);
            const auto& server = record->staged.keys.back();
            // Certificates in CurrentUser\My for b's server key (original or renewed).
            const auto certificates = [&] {
                const HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                                       CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"MY");
                check(store != nullptr);
                std::size_t count{};
                PCCERT_CONTEXT certificate{};
                while ((certificate = CertEnumCertificatesInStore(store, certificate))) {
                    const auto& key = certificate->pCertInfo->SubjectPublicKeyInfo.PublicKey;
                    if (key.cbData == server.point.size() + 1U && key.pbData[0] == 4U &&
                        std::memcmp(key.pbData + 1, server.point.data(), server.point.size()) == 0)
                        ++count;
                }
                CertCloseStore(store, 0);
                return count;
            };
            // Once the status b's computer saved has run out, a new one is all
            // it asks for. The host closes that question without a byte: a
            // computer that is there, not one that is off.
            {
                const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
                b->file.reset();
                rwn::fixture::status_write(b->directory.root / "revocation.current",
                                           rwn::fixture::expired_status(*record, *keys, now).wire);
                b->file = b->directory.open();
                using Interrupted = rwn::transport::TlsTransportInterrupted;
                std::optional<Interrupted::Reason> reason;
                try {
                    static_cast<void>(credentials(*b));
                } catch (const Interrupted& error) {
                    reason = error.reason();
                }
                check(reason == Interrupted::Reason::not_secured);
                ++removed_told;
            }
            check(certificates() >= 1U);
            for (const auto& key : record->staged.keys) check(keys->open(key.reference) != nullptr);
            check(win::detail::forget_host_pairing(
                win::enrollment_journal_fixture(directory, win::EnrollmentSlot::windows_host), directory,
                win::EnrollmentScope::user));
            check(!std::filesystem::exists(directory));
            for (const auto& key : record->staged.keys) check(keys->open(key.reference) == nullptr);
            check(certificates() == 0U);
            check(!identities->locate(server.reference, record->staged.bundle.server, record->staged.server_ipv4));
            ++forgotten;
        }
        tray2->stop();
        scripted.stop();
        host_stop.request_stop();
        check(host.get() == 0);
        std::cout << "host_session_loopback=PASS paired=2 pairing_comparison_via_tray=1"
                  << " pairing_refused=" << pairing_rejected << " unknown_status_closed=" << unknown_status_closed
                  << " consent_reject_cooldown=1 no_tray_rejected=1 removed_closed_without_prompt=" << removed_closed
                  << " removed_told_after_expiry=" << removed_told
                  << " connect_by_device_label=" << connected_by_device
                  << " removed_pairing_forgotten=" << forgotten
                  << " capture=" << (capture ? 1 : 0) << " snapshots=" << snapshots
                  << " tray_disconnect_final=" << tray_disconnect_final
                  << " own_session_replaced=" << own_session_replaced
                  << " unattended_session_ended=" << unattended_session_ended
                  << " returned_window_harmless=" << returned_window_harmless
                  << " half_attempt_dropped=" << half_attempt_dropped
                  << " bar_replayed_to_late_tray=" << bar_replayed
                  << " disconnect_survives_throw=" << disconnect_survives_throw
                  << " prompt_cancelled_by_session=" << prompt_cancelled_by_session
                  << " unreadable_registry_dropped=" << unreadable_registry_dropped
                  << " locked_screen_no_tray=" << locked_refused
                  << " pairing_port_gated=" << pairing_port_gated
                  << " busy_while_active=" << (capture ? 1 : 0) << " stale_console_tray_dropped=1 registry_changes_reloaded=4 busy_while_pairing=1 cooldown_only_after_reject_or_timeout=1 renewal_failure_kept=1 always_accept_flag_only=1 controller_left_cools_down=1 accepted_host_failure_no_cooldown=1 integrity_failure_not_served=1" << '\n';
    } catch (...) {
        stop = true;
        host_stop.request_stop();
        if (host.valid()) host.wait();
        throw;
    }
    return 0;
}
#endif
int socket_test(){
    // Any unicast IPv4 is a route (two-PC test bug 3); only 0.x, multicast,
    // 240.x and above (the broadcast address included) and malformed text are not.
    for(const auto* bad:{"0.0.0.0","0.1.2.3","224.0.0.1","239.255.255.255","240.0.0.1","255.255.255.255",
                        "192.168.00.1","192.168.1.1x","::1","example.test","192.168.1",
                        "100.096.8.10","26.012.34.56"})reject([&]{tcp::parse_route_ipv4(bad);});
    for(const auto* good:{"26.12.34.56","25.1.2.3","8.8.8.8","100.63.255.255","100.128.0.0","169.254.1.2","1.0.0.0",
                         "223.255.255.255","10.0.0.1","172.32.0.1"})
        check(!e::is_shared_ipv4(tcp::parse_route_ipv4(good)));  // a route, not Tailscale
    for(const auto* good:{"100.64.0.0","100.96.8.10","100.127.255.255"})
        check(e::is_shared_ipv4(tcp::parse_route_ipv4(good)));
    const auto ip=tcp::parse_route_ipv4("127.0.0.1");auto listener=tcp::listen(ip,0);std::atomic_bool stop{};
    auto client=tcp::connect(ip,listener->port(),std::chrono::seconds{1},stop);auto server=listener->accept(std::chrono::seconds{1});check(server!=nullptr);
    const std::array data{std::byte{'L'},std::byte{'P'},std::byte{'P'},std::byte{'1'}};client->write(data,e::PairingSession::Clock::now()+std::chrono::seconds{1},stop);
    std::array<std::byte,16> received{};const auto read=server->read(received,std::chrono::seconds{1});check(read.bytes==data.size() && !read.eof && std::equal(data.begin(),data.end(),received.begin()));
    check(server->read(received,std::chrono::milliseconds{5}).bytes==0);client->close();check(server->read(received,std::chrono::seconds{1}).eof);
    stop=true;reject([&]{tcp::connect(ip,listener->port(),std::chrono::seconds{1},stop);});
    std::cout<<"enrollment_socket=PASS loopback=1 bounded_timeout=1 eof=1 cancelled_connect_rejected=1 private_ipv4=1 desktop_data=0\n";return 0;
}
struct InterruptChannel final:e::EnrollmentChannel {
    EnrollmentChannel& inner;unsigned kind;bool after{},injected{};
    InterruptChannel(EnrollmentChannel& c,unsigned k,bool a):inner(c),kind(k),after(a){}
    Read read(std::span<std::byte> b,std::chrono::milliseconds t)override{return inner.read(b,t);}
    void write(std::span<const std::byte> b,e::PairingSession::Clock::time_point t,const std::atomic_bool& stop)override{
        if(kind && !injected && b.size()>=143 && std::memcmp(b.data(),"LPC1",4)==0 && std::to_integer<unsigned>(b[4])==kind){
            injected=true;if(after)inner.write(b,t,stop);inner.close();throw std::runtime_error("fixture controlled connection interruption");
        }inner.write(b,t,stop);
    }
    void close()noexcept override{inner.close();}
};
void same_identity(const e::EnrollmentCommitRecord& before,const e::EnrollmentCommitRecord& after){
    check(before.round==after.round && before.staged.transaction==after.staged.transaction && before.staged.keys.size()==after.staged.keys.size() &&
        before.transcript.binding==after.transcript.binding && before.staged.bundle.root==after.staged.bundle.root);
    for(std::size_t i=0;i<before.staged.keys.size();++i)check(before.staged.keys[i].reference.id==after.staged.keys[i].reference.id && before.staged.keys[i].point==after.staged.keys[i].point);
}
}
int main(int argc,char** argv){try{
    if(argc==1)return socket_test();
#if defined(_WIN32)
    if(argc==2 && std::string_view(argv[1])=="--windows-lan")
        return windows_pairing_test(false,tcp::parse_route_ipv4("100.96.8.10"));
    if((argc==2 || argc==3) && std::string_view(argv[1])=="--windows-lan-stream")
        return windows_pairing_test(true,tcp::parse_route_ipv4(argc==3 ? argv[2] : "127.0.0.1"));
    // --capture adds the sessions that capture the real desktop (manual).
    if((argc==2 || (argc==3 && std::string_view(argv[2])=="--capture")) &&
       std::string_view(argv[1])=="--host-session-loopback"){
        rwn::platform::windows::put_session_first(); // As the host and the Viewer do.
        return host_session_loopback(argc==3);
    }
#endif
    check(argc>=4);const std::string mode(argv[1]);const auto ip=tcp::parse_route_ipv4(argv[2]);unsigned port{};const auto number=std::string_view(argv[3]);
    const auto parsed=std::from_chars(number.data(),number.data()+number.size(),port);check(parsed.ec==std::errc{} && parsed.ptr==number.data()+number.size() && port<=65535);
    rwn::fixture::JournalDirectory directory;NativeStores native;auto file=directory.open();auto keys=native.keys();auto identities=native.identities();auto verifier=native.verifier();
    struct Cleanup{const std::filesystem::path& root;e::KeyStore& keys;e::IdentityStore& ids;const e::PairProofVerifier& v;bool done{};~Cleanup(){if(!done)try{cleanup(root,keys,ids,v);}catch(...){}}} owned{directory.root,*keys,*identities,*verifier};
    unsigned comparisons{};e::EnrollmentSetupCallbacks cb;cb.random=tcp::secure_random;cb.show_comparison=[&](auto model){++comparisons;check(model->local_decision(model->binding(),true,e::PairingSession::Clock::now()));};
    cb.progress=[](std::string_view stage){std::cout<<"enrollment_fixture=progress stage="<<stage<<" synthetic_local_consent=1\n"<<std::flush;};std::atomic_bool stop{};
    std::string fault;
    if(mode=="--fixture-host" && argc==7)fault=argv[6];
    if(mode=="--fixture-client" && argc==6)fault=argv[5];
    const bool status_mode=fault=="status-renewal",credential_mode=fault=="credential-renewal";if(status_mode || credential_mode)fault.clear();
    check(fault.empty() || fault=="host-prepared" || fault=="host-decision" || fault=="client-committed" || fault=="host-final" || fault=="abort-retry" || fault=="host-only-retry");
    const bool retry=fault=="abort-retry" || fault=="host-only-retry";
    auto retire=[&](e::PairRole role,const std::optional<e::EnrollmentCommitRecord>& before){
        e::prepare_enrollment_retry(*file,*keys,*identities,*verifier,role);
        check(!e::DurablePairing::inspect(*file,*verifier));
        if(before){check(e::DurablePairing::archived_abort(*file,before->round,*verifier).has_value());
            for(const auto& k:before->staged.keys)if(!k.existed)check(!keys->open(k.reference));}
    };
    auto resume=[&](e::EnrollmentChannel& channel,const e::EnrollmentCommitRecord& before){
        file.reset();file=directory.open(); // Fresh coordinator; only native files/keys survive.
        cb.show_comparison=[](auto){throw std::runtime_error("recovery revived comparison UI");};
        const auto proof=e::recover_enrollment(channel,*file,*keys,*identities,*verifier,ip,cb,stop);
        const auto after=e::DurablePairing::inspect(*file,*verifier);check(after.has_value());same_identity(before,*after);
        if(fault=="host-prepared")check(!proof && !after->receipts[5].empty() && after->receipts[2].empty());
        else{check(proof.has_value());(void)e::EnrollmentConfigurationHandoff::persist(*file,*proof,*identities,*verifier);}
    };
    if(mode=="--fixture-host"){
#if defined(_WIN32)
        throw std::runtime_error("host fixture requires native Mac configuration backend");
#else
        check(argc>=5 && argc<=7);auto bind_ip=ip;
        if(argc>=6){bind_ip=tcp::parse_route_ipv4(argv[5]);check(bind_ip==tcp::parse_route_ipv4("127.0.0.1"));}
        auto listener=tcp::listen(bind_ip,static_cast<std::uint16_t>(port));ready_file(argv[4],listener->port());
        auto accept=[&]{const auto deadline=e::PairingSession::Clock::now()+std::chrono::seconds{45};std::unique_ptr<e::EnrollmentChannel> accepted;
            while(e::PairingSession::Clock::now()<deadline){accepted=listener->accept(std::chrono::milliseconds{20});if(accepted)break;}check(accepted!=nullptr);return accepted;};
        auto channel=accept();
        std::cout<<"fixture_socket=accepted\n"<<std::flush;
        InterruptChannel controlled(*channel,(fault=="host-prepared" || retry)?1U:fault=="host-decision"?3U:fault=="host-final"?5U:0U,fault=="host-prepared" || fault=="abort-retry");
        const auto lifetimes=credential_mode?e::EnrollmentCertificateLifetimes{std::chrono::days{30},std::chrono::days{7}}:e::EnrollmentCertificateLifetimes{};
        bool failed=false;try{(void)e::enroll_host(controlled,*file,*keys,*identities,*verifier,{ip,45443},cb,stop,lifetimes);}catch(...){if(fault.empty())throw;failed=true;}
        if(!fault.empty()){check(failed);const auto before=e::DurablePairing::inspect(*file,*verifier);check(before.has_value());
            if(retry){retire(e::PairRole::host,before);channel=accept();(void)e::enroll_host(*channel,*file,*keys,*identities,*verifier,{ip,45443},cb,stop);
                check(e::DurablePairing::inspect(*file,*verifier)->round!=before->round);
                if(fault=="abort-retry"){
                    const auto committed=e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier));channel=accept();
                    check(!e::recover_enrollment(*channel,*file,*keys,*identities,*verifier,ip,cb,stop));
                    check(e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier))==committed);
                    std::cout<<"late_abort_replay=PASS current_commit_preserved=1 old_private_key_required=0\n";
                }}
            else{channel=accept();resume(*channel,*before);}}
        if(credential_mode){
            const auto before=*e::DurablePairing::inspect(*file,*verifier);const auto saved=e::encode_enrollment_commit(before);rwn::fixture::NoNewCredentialKeys same_keys(*keys);
            const auto now=std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());const auto renewed=e::EnrollmentStatus::issue(*file,same_keys,*identities,*verifier,now,true);
            check(renewed.bundle.root!=before.staged.bundle.root && renewed.bundle.server!=before.staged.bundle.server && renewed.bundle.client!=before.staged.bundle.client);
            const auto local=e::CredentialInstaller::install(*file,same_keys,*identities,*verifier,now);check(identities->ready(local));
            for(unsigned reload=0;reload<2;++reload){channel=accept();e::serve_status(*channel,*file,same_keys,*identities,*verifier,std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()),stop);}
            check(same_keys.creates==0 && comparisons==1 && e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier))==saved);
            std::cout<<"enrollment_credential_runtime=PASS root_and_leaves_renewed=1 same_private_keys=1 no_reapproval=1 client_certificate_sha256="<<rwn::fixture::credential_hex(rwn::core::sha256(renewed.bundle.client))<<" server_certificate_sha256="<<rwn::fixture::credential_hex(rwn::core::sha256(renewed.bundle.server))<<" installed_changes=0\n";
        }
        if(status_mode){
            const auto before=*e::DurablePairing::inspect(*file,*verifier);const auto original=e::encode_enrollment_commit(before);
            auto wall=[](){return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());};
            channel=accept();e::serve_status(*channel,*file,*keys,*identities,*verifier,wall(),stop);
            for(unsigned cycle=0;cycle<2;++cycle){
                const auto old=rwn::fixture::expired_status(before,*keys,wall());check(!identities->verify_revocation(old.bundle,ip,wall()));
                // Install a previously-valid expired fixture state while
                // retaining its actual native keys and protected file ACL.
                rwn::fixture::status_write(directory.root/"revocation.current",old.wire);channel=accept();
                const auto expected=e::status_request(before);e::Bytes request;const auto deadline=e::PairingSession::Clock::now()+std::chrono::seconds{3};
                while(request.size()<expected.size()){
                    check(e::PairingSession::Clock::now()<deadline);const auto offset=request.size();request.resize(expected.size());
                    const auto n=channel->read(std::span(request).subspan(offset),std::chrono::milliseconds{20});check(!n.eof && n.bytes<=expected.size()-offset);request.resize(offset+n.bytes);
                }
                check(request==expected);channel->write(old.wire,deadline,stop);channel->close();
                channel=accept();e::serve_status(*channel,*file,*keys,*identities,*verifier,wall(),stop);
                check(e::EnrollmentStatus::cached(*file,*identities,*verifier,wall()).has_value());
                check(e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier))==original);
            }
            check(comparisons==1);std::cout<<"enrollment_status_runtime=PASS real_expired_evidence=1 renewals=2 immutable_pairing=1 unchanged_native_keys=1 installed_changes=0\n";
        }
#endif
    }else{check(mode=="--fixture-client" && argc>=4 && argc<=6 && port>0);
#if !defined(_WIN32)
        throw std::runtime_error("client fixture requires native Windows configuration backend");
#else
        // Optional fixture-only loopback tunnel isolates application protocol
        // correctness from native per-executable inbound network admission.
        // The expected, approved host address remains the original LAN IPv4.
        auto socket_ip=ip;
        if(argc>=5){socket_ip=tcp::parse_route_ipv4(argv[4]);check(socket_ip==tcp::parse_route_ipv4("127.0.0.1"));}
        auto channel=tcp::connect(socket_ip,static_cast<std::uint16_t>(port),std::chrono::seconds{5},stop);
        std::cout<<"fixture_socket=connected\n"<<std::flush;
        InterruptChannel controlled(*channel,fault=="client-committed"?4U:0U,false);
        bool failed=false;try{(void)e::enroll_client(controlled,*file,*keys,*identities,*verifier,ip,cb,stop);}catch(...){if(fault.empty())throw;failed=true;}
        if(!fault.empty()){check(failed);const auto before=e::DurablePairing::inspect(*file,*verifier);check(before.has_value() || fault=="host-only-retry");
            channel=tcp::connect(socket_ip,static_cast<std::uint16_t>(port),std::chrono::seconds{5},stop);
            if(retry){if(before){check(!e::recover_enrollment(*channel,*file,*keys,*identities,*verifier,ip,cb,stop,true));retire(e::PairRole::client,before);}
                (void)e::enroll_client(*channel,*file,*keys,*identities,*verifier,ip,cb,stop);
                if(before)check(e::DurablePairing::inspect(*file,*verifier)->round!=before->round);
                if(fault=="abort-retry"){
                    check(before.has_value());const auto committed=e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier));
                    // A separate isolated journal models a late prepared client
                    // after the original owned keys have already been removed.
                    // Seed its protected file using only this fixture's saved
                    // public record; no installed data or private key is copied.
                    rwn::fixture::JournalDirectory late;auto late_file=late.open();e::EnrollmentStager seed(*late_file,*keys,*identities);
                    std::array<std::byte,32> id{};tcp::secure_random(id);const auto ref=before->staged.keys.back().reference;seed.begin(id,e::PairRole::client,std::span{&ref,1});
                    const auto bytes=e::encode_enrollment_commit(*before);
                    {std::ofstream out(late.root/"enrollment.pending",std::ios::binary|std::ios::trunc);out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));check(out.good());}
                    channel=tcp::connect(socket_ip,static_cast<std::uint16_t>(port),std::chrono::seconds{5},stop);
                    check(!e::recover_enrollment(*channel,*late_file,*keys,*identities,*verifier,ip,cb,stop));
                    e::prepare_enrollment_retry(*late_file,*keys,*identities,*verifier,e::PairRole::client);
                    check(!e::DurablePairing::inspect(*late_file,*verifier) && e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier))==committed);
                    std::cout<<"late_abort_replay=PASS current_commit_preserved=1 old_private_key_required=0\n";
                }}
            else resume(*channel,*before);}
        if(credential_mode){
            const auto before=*e::DurablePairing::inspect(*file,*verifier);const auto saved=e::encode_enrollment_commit(before);rwn::fixture::NoNewCredentialKeys same_keys(*keys);
            const auto original=identities->describe(before.staged.keys.back().reference,before.staged.bundle.client,ip);e::AssociatedIdentity local;
            for(unsigned reload=0;reload<2;++reload){
                const auto now=std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
                const auto selected=e::EnrollmentStatus::connection_credentials(*file,same_keys,*identities,*verifier,before.staged.bundle.root,rwn::core::sha256(before.staged.bundle.server),original,now,[&]{
                    channel=tcp::connect(socket_ip,static_cast<std::uint16_t>(port),std::chrono::seconds{5},stop);return e::exchange_status(*channel,e::status_request(before),stop);});
                check(selected.bundle.root!=before.staged.bundle.root && selected.bundle.client!=before.staged.bundle.client);local=e::CredentialInstaller::install(*file,same_keys,*identities,*verifier,now);check(identities->ready(local));
                file.reset();file=directory.open();check(e::CredentialInstaller::install(*file,same_keys,*identities,*verifier,now).native_reference==local.native_reference);
            }
            const auto selected=e::EnrollmentStatus::cached(*file,*identities,*verifier,std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()));
            check(selected && same_keys.creates==0 && comparisons==1 && e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier))==saved);
            std::cout<<"enrollment_credential_runtime=PASS root_and_leaves_renewed=1 same_private_keys=1 no_reapproval=1 native_identity_ready=1 cache_and_association_reopened=1 client_certificate_sha256="<<rwn::fixture::credential_hex(rwn::core::sha256(selected->bundle.client))<<" server_certificate_sha256="<<rwn::fixture::credential_hex(rwn::core::sha256(selected->bundle.server))<<" installed_changes=0\n";
        }
        if(status_mode){
            const auto before=*e::DurablePairing::inspect(*file,*verifier);const auto original=e::encode_enrollment_commit(before);
            auto wall=[](){return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());};
            channel=tcp::connect(socket_ip,static_cast<std::uint16_t>(port),std::chrono::seconds{5},stop);
            (void)e::fetch_status(*channel,*file,*identities,*verifier,wall(),stop);
            const auto local=identities->locate(before.staged.keys.back().reference,before.staged.bundle.client,ip);check(local && identities->ready(*local));
            for(unsigned cycle=0;cycle<2;++cycle){
                channel=tcp::connect(socket_ip,static_cast<std::uint16_t>(port),std::chrono::seconds{5},stop);
                const auto old=e::exchange_status(*channel,e::status_request(before),stop);
                reject([&]{e::EnrollmentStatus::accept(*file,*identities,*verifier,old,wall());});
                rwn::fixture::status_write(directory.root/"revocation.current",old);file.reset();file=directory.open();unsigned fetches{};
                rwn::fixture::CurrentStatusOnly current_native(*identities,wall());
                const auto crl=e::EnrollmentStatus::connection_crl(*file,current_native,*verifier,before.staged.bundle.root,rwn::core::sha256(before.staged.bundle.server),local->native_reference,current_native.now,[&]{
                    ++fetches;channel=tcp::connect(socket_ip,static_cast<std::uint16_t>(port),std::chrono::seconds{5},stop);
                    return e::exchange_status(*channel,e::status_request(before),stop);
                });
                check(fetches==1);file.reset();file=directory.open();const auto renewed=e::EnrollmentStatus::cached(*file,*identities,*verifier,wall());
                check(renewed && renewed->bundle.crl==crl && identities->verify_revocation(renewed->bundle,ip,wall()));
                check(e::EnrollmentStatus::connection_crl(*file,*identities,*verifier,before.staged.bundle.root,rwn::core::sha256(before.staged.bundle.server),local->native_reference,wall(),[]()->e::Bytes{throw std::runtime_error("unexpected cache network access");})==crl);
                check(e::encode_enrollment_commit(*e::DurablePairing::inspect(*file,*verifier))==original && identities->ready(*local));
            }
            check(comparisons==1);std::cout<<"enrollment_status_runtime=PASS real_expired_evidence=1 renewals=2 native_positive=1 connection_selector=1 cache_reopen=1 no_rekey=1 no_reapproval=1 system_clock_changed=0 installed_changes=0\n";
        }
#endif
    }
    check(e::EnrollmentConfigurationHandoff::recover(*file,*keys,*identities,*verifier).has_value()==(fault!="host-prepared"));cleanup(directory.root,*keys,*identities,*verifier);owned.done=true;
    if(retry){check(comparisons==2);std::cout<<"enrollment_abort_retry=PASS new_dual_confirmation=1 old_owned_keys_removed=1 abort_history_preserved=1 new_transaction=1\n";}
    if(!fault.empty() && !retry)std::cout<<"enrollment_recovery=PASS phase="<<fault<<" no_rekey=1 fresh_peer_proof=1 no_comparison_revival=1 safe_abort="<<(fault=="host-prepared"?1:0)<<"\n";
    std::cout<<"enrollment_first_contact=PASS actual_socket=1 native_stores=1 signed_mutual_approval=1 durable_both_committed="<<(fault=="host-prepared"?0:1)<<" compatible_configuration=1 synthetic_consent=1 installed_changes=0 desktop_data=0\n";return 0;
}catch(const std::exception& error){std::cerr<<"enrollment_setup_probe_failed="<<error.what()<<'\n';return 1;}}
