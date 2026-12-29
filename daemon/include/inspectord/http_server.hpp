#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "inspector/budget_config.hpp"
#include "inspectord/otlp_bridge.hpp"
#include "inspectord/server.hpp"
#include "inspectord/storage.hpp"

namespace inspectord {

struct HttpServerStats {
    uint64_t total_requests = 0;
    uint64_t auth_failures = 0;
    uint64_t csrf_rejections = 0;
    uint64_t bad_requests = 0;
    size_t sse_clients = 0;
};

[[nodiscard]] bool is_valid_auth_token(std::string_view token) noexcept;
[[nodiscard]] bool is_loopback_bind_host(std::string_view host) noexcept;

class HttpServer {
public:
    static constexpr size_t kMaxSseClients = 32;
    static constexpr size_t kMaxPendingEvents = 256;
    static constexpr size_t kMaxHttpRequestBytes = 65536;
    static constexpr size_t kMaxHttpBodyBytes = 4096;
    static constexpr uint64_t kHttpReadTimeoutNs = 2'000'000'000ULL;

    HttpServer() noexcept = default;
    ~HttpServer();

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // Starts TCP listener on host:port (port 0 binds an ephemeral port).
    bool start(const std::string& host,
               uint16_t port,
               const std::string& db_path,
               const std::string& ui_dir);

    void run(std::atomic<bool>& stop_flag);
    void stop() noexcept;

    // Thread-safe notifications called by the Unix-socket collector.
    void notify_trace(const StoredTraceSummary& summary);
    void notify_storage(const StorageMetrics& metrics,
                        const CleanupStats& cleanup,
                        uint64_t just_deleted = 0,
                        int64_t pin_change_id = 0,
                        bool pin_change_val = false);
    void clear_pending_sse();
    void set_auth_token(const std::string& token);
    [[nodiscard]] bool auth_required() const;
    void set_clear_handler(std::function<bool(bool)> handler) {
        clear_handler_ = std::move(handler);
    }
    void set_cleanup_handler(std::function<bool(CleanupStats*)> handler) {
        cleanup_handler_ = std::move(handler);
    }
    void set_retention_policy(const RetentionPolicy& policy);
    void set_budget_config(const std::string& path, const inspector::BudgetConfig& config);
    void set_cleanup_stats_provider(std::function<CleanupStats()> provider) {
        cleanup_stats_provider_ = std::move(provider);
    }
    void set_otlp_stats_provider(std::function<OtlpBridgeStats()> provider) {
        otlp_stats_provider_ = std::move(provider);
    }
    void set_server_stats_provider(std::function<ServerStats()> provider) {
        server_stats_provider_ = std::move(provider);
    }
    void wakeup() noexcept;

    [[nodiscard]] uint16_t bound_port() const noexcept { return bound_port_; }
    [[nodiscard]] bool is_running() const noexcept { return listen_fd_ >= 0; }
    [[nodiscard]] bool bind_non_loopback() const noexcept { return bind_non_loopback_; }
    [[nodiscard]] HttpServerStats stats() const noexcept;

private:
    void handle_http_client(int fd);
    void broadcast_pending_sse();
    void send_sse_keepalive();

    Storage storage_;
    std::string ui_dir_;
    int listen_fd_ = -1;
    int wakeup_fd_ = -1;
    uint16_t bound_port_ = 0;
    bool bind_non_loopback_ = false;

    std::vector<int> sse_clients_;
    std::mutex sse_mu_;
    std::deque<std::string> pending_sse_;
    mutable std::mutex policy_mu_;
    std::string auth_token_;
    RetentionPolicy retention_policy_{};
    bool has_budget_config_ = false;
    std::string budget_config_path_;
    inspector::BudgetConfig budget_config_{};
    CleanupStats standalone_cleanup_stats_{};
    std::function<bool(bool)> clear_handler_;
    std::function<bool(CleanupStats*)> cleanup_handler_;
    std::function<CleanupStats()> cleanup_stats_provider_;
    std::function<OtlpBridgeStats()> otlp_stats_provider_;
    std::function<ServerStats()> server_stats_provider_;

    std::atomic<uint64_t> total_requests_{0};
    std::atomic<uint64_t> auth_failures_{0};
    std::atomic<uint64_t> csrf_rejections_{0};
    std::atomic<uint64_t> bad_requests_{0};
    std::atomic<size_t> sse_client_count_{0};
};

}  // namespace inspectord
