// Explicit isolated runtime probe. Synthetic comparison exists ONLY here;
// production native UIs never accept an auto-approve flag. The optional
// Windows stream probe discards captured pixels and never injects input.
#include "rwn/platform/enrollment_tcp.hpp"
#include "enrollment_journal_fixture.hpp"
#include "rwn/core/enrollment_status.hpp"
#include "enrollment_status_fixture.hpp"
#include "enrollment_credential_fixture.hpp"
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
void check(bool b){if(!b)throw std::runtime_error("isolated setup probe failed");}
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
};

void send_windows_control(rwn::viewer::TlsPreviewConnection& client, ProbeStream& stream,
                          const rwn::desktop::ReverseControlType type,
                          const std::span<const std::byte> payload = {}) {
    client.write(rwn::desktop::encode_reverse_control_header({
        .type = type, .payload_size = static_cast<std::uint32_t>(payload.size()),
        .input_epoch = 1, .sequence = ++stream.control, .occurred_at_us = 1,
    }));
    if (!payload.empty()) client.write(payload);
}

// Reads the stream as the Viewer does and acknowledges every committed frame.
// Returns the session_end reason, or nothing after the first commit when
// `first_commit_only` is set.
std::optional<std::uint8_t> pump_windows_stream(rwn::viewer::TlsPreviewConnection& client,
                                                ProbeStream& stream, const bool first_commit_only) {
    using namespace rwn::desktop;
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

// Host side of the session-end probe: the decision per cycle, the activity
// hook, and how each served connection ended.
struct SessionEndProbe {
    std::atomic_uint cycle{};
    std::atomic_uint activity{};
    std::atomic_bool expire{};
    // The device was removed from the trust list while connected.
    std::atomic_bool revoke{};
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
    const auto socket_ip = stream ? ip : tcp::parse_private_ipv4("127.0.0.1");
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
            const auto connect = [&](const std::uint16_t status_port, const bool request_input) {
                // The Viewer opens its native stores per connection. The
                // old fixture handle can cache the pre-upgrade properties.
                client.ids = win::enrollment_identity_store();
                const auto connection = win::saved_windows_lan_connection(*client.file, *client.ids, *client.verifier);
                const auto active = win::refresh_native_credentials(connection.options, connection.endpoint,
                    *client.file, *client.keys, *client.ids, *client.verifier, status_port, session.token());
                check(client_status().has_value());
                verify_fixture_key_spec(client_reference);
                return std::make_unique<rwn::viewer::TlsPreviewConnection>(active, connection.endpoint, request_input);
            };
            // --host-windows as shipped: today's grants and the idle policy.
            with_host({}, [&](const std::uint16_t status_port) {
                verify_fixture_key_spec(host_reference);
                for (unsigned cycle = 0; cycle < 2; ++cycle) {
                    auto viewer = connect(status_port, false);
                    receive_first_windows_snapshot(*viewer);
                }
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
                            [&](const rwn::transport::PairingTag&) -> rwn::preview::WindowsLanAdmission {
                                switch (probe.cycle.load()) {
                                case 0: return rwn::preview::SessionGrants{.input = true, .audio = false};
                                case 1: return EndReason::busy;
                                default: return rwn::preview::SessionGrants{};
                                }
                            }, sharing_stop, 5s,
                            [&] { ++probe.activity; probe.expire = true; },
                            [&]() -> std::optional<EndReason> {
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
                            [&](const rwn::transport::PairingTag& tag) -> rwn::preview::WindowsLanAdmission {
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
                     <<" session_end_revoked=1 drop_keeps_grace=1 session_close_cancels_grace=1";
        std::cout<<'\n';
        return 0;
    }catch(...){stop=true;throw;}
}
#endif
int socket_test(){
    for(const auto* bad:{"8.8.8.8","0.0.0.0","192.168.00.1","192.168.1.1x","::1","example.test","192.168.1",
                        "100.63.255.255","100.128.0.0","100.096.8.10"})reject([&]{tcp::parse_private_ipv4(bad);});
    for(const auto* good:{"100.64.0.0","100.96.8.10","100.127.255.255"})
        check(e::is_shared_ipv4(tcp::parse_private_ipv4(good)));
    const auto ip=tcp::parse_private_ipv4("127.0.0.1");auto listener=tcp::listen(ip,0);std::atomic_bool stop{};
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
        return windows_pairing_test(false,tcp::parse_private_ipv4("100.96.8.10"));
    if((argc==2 || argc==3) && std::string_view(argv[1])=="--windows-lan-stream")
        return windows_pairing_test(true,tcp::parse_private_ipv4(argc==3 ? argv[2] : "127.0.0.1"));
#endif
    check(argc>=4);const std::string mode(argv[1]);const auto ip=tcp::parse_private_ipv4(argv[2]);unsigned port{};const auto number=std::string_view(argv[3]);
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
        if(argc>=6){bind_ip=tcp::parse_private_ipv4(argv[5]);check(bind_ip==tcp::parse_private_ipv4("127.0.0.1"));}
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
        if(argc>=5){socket_ip=tcp::parse_private_ipv4(argv[4]);check(socket_ip==tcp::parse_private_ipv4("127.0.0.1"));}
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
