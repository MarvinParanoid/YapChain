// SPDX-License-Identifier: Apache-2.0
//
// yapd — the YapChain ABCI++ application daemon. CometBFT connects to it over a Unix domain socket
// (proxy_app = "unix://<socket>", abci = "socket"). State lives in <home>/data (LMDB); the database is
// locked for exclusive writing, and a dev-chain database (yap dev) is refused.
//
// Exit codes: 0 — stopped by SIGINT/SIGTERM; 1 — command line; 2 — fail-stop while running (the state
// at the last durable Commit is intact); 3 — cannot start (storage, lock, socket, corrupt store).
//
// Storage capacity (ADR-0032): --map-size-mib, else YAPD_MAP_SIZE_MIB, else 16384 (16 GiB of address space,
// not disk; 16 MiB .. 1 TiB). A database that recorded a larger map keeps it. Thresholds --storage-warn-percent /
// --storage-critical-percent (or YAPD_STORAGE_WARN_PERCENT / YAPD_STORAGE_CRITICAL_PERCENT; default 80 / 90) only
// report: yapd logs the storage state at start-up and on every change and replaces <home>/storage-status.json at
// most once a minute after a durable commit.
//
// Test hooks exist only in the separate test executable yapd-test-hooks (compiled with
// YAPD_TEST_HOOKS, built with the tests, never installed). The yapd binary installs no hook (the
// application's after_durable_commit callback stays empty) and ignores the variable below.
// YAPD_TEST_CRASH (yapd-test-hooks only): "<point>:H" kills the process with SIGKILL at height H:
// before_commit — when Commit arrives, before the durable write; after_durable_commit — right after the
// durable write, before the `Commit:` log line and the response (audit L3); after_commit — after the log
// line, before the response is sent. Used by the live crash-recovery tests; it never changes what is written.
#include <CLI11.hpp>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <csignal>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <optional>
#include <string>

#include "yap/abci/application.hpp"
#include "yap/abci/convert.hpp"
#include "yap/abci/server.hpp"
#include "yap/chain/store_layout.hpp"
#include "yap/common/hex.hpp"
#include "yap/storage/lmdb_store.hpp"
#include "yap/storage/storage_monitor.hpp"

namespace {

constexpr int kExitStopped = 0;
constexpr int kExitUsage = 1;
constexpr int kExitFailStop = 2;
constexpr int kExitStartup = 3;

std::mutex g_log_mu;

void log_line(const std::string& msg) {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() % 1000;
    std::tm tm{};
    ::gmtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);
    const std::lock_guard lock(g_log_mu);
    std::cerr << buf << '.' << (ms < 100 ? (ms < 10 ? "00" : "0") : "") << ms << "Z yapd: " << msg << std::endl;
}

#ifdef YAPD_TEST_HOOKS
/// Test-only crash points (see the header comment). Tracks the height of the last FinalizeBlock
/// itself, so it never touches the engine outside the application's lock.
class CrashHook final : public yap::abci::Handler {
public:
    CrashHook(yap::abci::Handler& inner, std::string point, std::int64_t height)
        : inner_(inner), point_(std::move(point)), height_(height) {}

    void handle(const tendermint::abci::Request& req, tendermint::abci::Response& resp) override {
        if (req.has_finalize_block()) last_finalize_.store(req.finalize_block().height());
        const bool target = req.has_commit() && last_finalize_.load() == height_;
        if (target && point_ == "before_commit") die();
        inner_.handle(req, resp);
        if (target && point_ == "after_commit") die();
    }

private:
    void die() const {
        log_line("YAPD_TEST_CRASH: SIGKILL at " + point_ + ":" + std::to_string(height_));
        std::raise(SIGKILL);
    }
    yap::abci::Handler& inner_;
    std::string point_;
    std::int64_t height_;
    std::atomic<std::int64_t> last_finalize_{0};
};

std::optional<std::pair<std::string, std::int64_t>> crash_point_from_env() {
    const char* v = std::getenv("YAPD_TEST_CRASH");
    if (v == nullptr || *v == '\0') return std::nullopt;
    const std::string s(v);
    const auto colon = s.find(':');
    if (colon == std::string::npos) throw std::invalid_argument("YAPD_TEST_CRASH must be <point>:<height>");
    const std::string point = s.substr(0, colon);
    if (point != "before_commit" && point != "after_commit" && point != "after_durable_commit") {
        throw std::invalid_argument("YAPD_TEST_CRASH point must be before_commit, after_durable_commit or after_commit");
    }
    std::size_t used = 0;
    const auto h = std::stoll(s.substr(colon + 1), &used);
    if (used != s.size() - colon - 1 || h < 1) throw std::invalid_argument("YAPD_TEST_CRASH height must be >= 1");
    return std::make_pair(point, static_cast<std::int64_t>(h));
}
#endif  // YAPD_TEST_HOOKS

/// Command-line value, else the environment variable, else the default (ADR-0032 §2).
std::string setting(const std::string& flag_value, const char* env, const std::string& fallback) {
    if (!flag_value.empty()) return flag_value;
    if (const char* v = std::getenv(env); v != nullptr && *v != '\0') return v;
    return fallback;
}

std::filesystem::path default_home() {
    if (const char* h = std::getenv("YAPD_HOME"); h != nullptr && *h != '\0') return h;
    if (const char* h = std::getenv("HOME"); h != nullptr && *h != '\0') return std::filesystem::path(h) / ".yapd";
    return ".yapd";
}

}  // namespace

int main(int argc, char** argv) {
    CLI::App app{"yapd — YapChain ABCI++ application for CometBFT v0.40.0"};
    std::string home, socket;
    std::size_t max_connections = 8;
    std::string map_size_text, warn_text, critical_text;
    bool version = false;
    bool trace = false;
    app.add_option("--home", home, "Node directory: <home>/data is the database (default: $YAPD_HOME or ~/.yapd)");
    app.add_option("--socket", socket, "ABCI Unix socket path (default: <home>/yapd.sock)");
    app.add_option("--max-connections", max_connections, "Maximum concurrent ABCI connections (CometBFT uses 4)")
        ->check(CLI::Range(4, 64))
        ->capture_default_str();
    app.add_option("--map-size-mib", map_size_text,
                   "LMDB map size in MiB: address space, not disk (16..1048576; default $YAPD_MAP_SIZE_MIB or 16384). "
                   "A database that recorded a larger map keeps it");
    app.add_option("--storage-warn-percent", warn_text,
                   "Storage warning level, % of map or file system used (default $YAPD_STORAGE_WARN_PERCENT or 80)");
    app.add_option("--storage-critical-percent", critical_text,
                   "Storage critical level, % (default $YAPD_STORAGE_CRITICAL_PERCENT or 90)");
    app.add_flag("--trace-abci", trace, "Log every ABCI request (method, height, sizes)");
    app.add_flag("--version", version, "Print the version and exit");
    try {
        app.parse(argc, argv);
    } catch (const CLI::ParseError& e) {
        const int rc = app.exit(e);
        return rc == 0 ? 0 : kExitUsage;
    }
    if (version) {
        const std::string commit = YAP_SOURCE_COMMIT;
        std::cout << "yapd " << YAP_VERSION << " (source commit " << (commit.empty() ? "not recorded" : commit)
                  << ", ABCI app_version " << yap::abci::kAppVersion << ", CometBFT v0.40.0)"
#ifdef YAPD_TEST_HOOKS
                  << " [TEST BUILD: crash hooks]"
#endif
                  << "\n";
        return 0;
    }

    std::uint64_t map_size = 0;
    yap::storage::Thresholds thresholds;
    try {
        map_size = yap::storage::parse_map_size_mib(
            setting(map_size_text, "YAPD_MAP_SIZE_MIB", std::to_string(yap::storage::kDefaultMapSizeMib)));
        thresholds.warn_percent =
            yap::storage::parse_percent(setting(warn_text, "YAPD_STORAGE_WARN_PERCENT", "80"), "storage warning percent");
        thresholds.critical_percent = yap::storage::parse_percent(
            setting(critical_text, "YAPD_STORAGE_CRITICAL_PERCENT", "90"), "storage critical percent");
        yap::storage::check_thresholds(thresholds);
    } catch (const std::invalid_argument& e) {
        std::cerr << "yapd: " << e.what() << "\n";
        return kExitUsage;
    }

    const std::filesystem::path home_dir = home.empty() ? default_home() : std::filesystem::path(home);
    const std::filesystem::path socket_path = socket.empty() ? home_dir / "yapd.sock" : std::filesystem::path(socket);

    // Signals are handled synchronously by the main thread only: block them before any thread starts.
    sigset_t sigs;
    sigemptyset(&sigs);
    sigaddset(&sigs, SIGINT);
    sigaddset(&sigs, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &sigs, nullptr);

#ifdef YAPD_TEST_HOOKS
    std::optional<std::pair<std::string, std::int64_t>> crash;
    try {
        crash = crash_point_from_env();
    } catch (const std::exception& e) {
        log_line(std::string("invalid YAPD_TEST_CRASH: ") + e.what());
        return kExitUsage;
    }
#endif

    std::unique_ptr<yap::storage::LmdbStore> store;
    std::unique_ptr<yap::chain::Engine> engine;
    std::unique_ptr<yap::abci::Application> application;
#ifdef YAPD_TEST_HOOKS
    std::unique_ptr<CrashHook> hook;
#endif
    std::unique_ptr<yap::abci::Server> server;
    std::unique_ptr<yap::storage::StorageMonitor> monitor;
    std::atomic<bool> fatal{false};
    try {
        std::filesystem::create_directories(home_dir);
        yap::storage::LmdbStore::Options o{home_dir / "data"};
        o.map_size = map_size;
        store = std::make_unique<yap::storage::LmdbStore>(o);  // takes the exclusive writer lock
        if (store->kept_larger_recorded_size()) {
            log_line("map size: configured " + std::to_string(map_size >> 20) + " MiB is smaller than the " +
                     std::to_string(store->recorded_map_size() >> 20) + " MiB the database recorded; keeping " +
                     std::to_string(store->map_size() >> 20) + " MiB (a map is never shrunk, ADR-0032)");
        } else if (store->map_size() > store->recorded_map_size() && store->recorded_map_size() > (std::size_t{1} << 20)) {
            // (A new database records LMDB's 1 MiB default before its first commit: not worth a line.)
            log_line("map size: raised from " + std::to_string(store->recorded_map_size() >> 20) + " MiB to " +
                     std::to_string(store->map_size() >> 20) + " MiB (recorded at the next commit)");
        }
        monitor = std::make_unique<yap::storage::StorageMonitor>(
            *store, yap::storage::StorageMonitor::Options{home_dir / "storage-status.json", thresholds,
                                                          std::chrono::milliseconds(60'000), log_line});
        engine = std::make_unique<yap::chain::Engine>(*store);  // start-up consistency checks
        yap::abci::ApplicationOptions ao;
        ao.software_version = YAP_VERSION;
        ao.log = log_line;
        ao.trace = trace;
        ao.on_committed = [m = monitor.get()](std::uint64_t h) { m->on_commit(h); };
#ifdef YAPD_TEST_HOOKS
        if (crash && crash->first == "after_durable_commit") {
            // Between the durable write of the height and its `Commit:` log line (audit L3).
            ao.after_durable_commit = [target = crash->second](std::uint64_t h) {
                if (static_cast<std::int64_t>(h) != target) return;
                log_line("YAPD_TEST_CRASH: SIGKILL at after_durable_commit:" + std::to_string(h));
                std::raise(SIGKILL);
            };
        }
#endif
        application = std::make_unique<yap::abci::Application>(*engine, ao);  // refuses dev-chain stores
        yap::abci::Handler* handler = application.get();
#ifdef YAPD_TEST_HOOKS
        log_line("TEST BUILD with crash hooks: not for production use");
        if (crash) {
            hook = std::make_unique<CrashHook>(*application, crash->first, crash->second);
            handler = hook.get();
            log_line("YAPD_TEST_CRASH armed: " + crash->first + ":" + std::to_string(crash->second));
        }
#endif
        yap::abci::ServerOptions so;
        so.socket_path = socket_path;
        so.max_connections = max_connections;
        so.on_fatal = [&fatal](const std::string& e) {
            log_line("fail-stop: " + e);
            fatal.store(true);
        };
        // The durable state, from the database, BEFORE anything is served: the live tests rebuild each
        // node's durable history from this line and the Commit lines (audit L3), so no Commit may be
        // logged before it, and nothing else touches the engine yet.
        if (engine->initialized()) {
            const auto info = engine->info();
            log_line("chain " + info.chain_id + " at height " + std::to_string(info.last_height) + ", state root " +
                     yap::to_hex(info.last_state_root));
        } else {
            log_line("empty database: waiting for InitChain");
        }
        monitor->on_commit(engine->initialized() ? engine->info().last_height : 0, true);  // start-up storage state
        server = std::make_unique<yap::abci::Server>(so, *handler);
        server->start();
    } catch (const std::exception& e) {
        log_line(std::string("cannot start: ") + e.what());
        return kExitStartup;
    }
    log_line("listening on unix://" + socket_path.string());

    int rc = kExitStopped;
    while (true) {
        timespec timeout{0, 200'000'000};
        const int sig = ::sigtimedwait(&sigs, nullptr, &timeout);
        if (sig == SIGINT || sig == SIGTERM) {
            log_line(std::string("received ") + (sig == SIGINT ? "SIGINT" : "SIGTERM") + ", stopping");
            break;
        }
        if (fatal.load()) {
            rc = kExitFailStop;
            break;
        }
    }
    server->stop();  // closes every connection and joins all threads; nothing is half-written
    if (application->failure()) rc = kExitFailStop;
    if (engine->initialized()) {
        log_line("stopped at height " + std::to_string(engine->info().last_height));
    }
    server.reset();
    application.reset();
    monitor.reset();
    engine.reset();
    store.reset();  // releases the lock
    return rc;
}
