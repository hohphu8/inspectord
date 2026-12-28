#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <memory>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/otel_exporter.hpp"
#include "inspector/trace_format.hpp"

namespace inspectord {

struct ParsedOtlpEndpoint {
    std::string normalized_url;  // http://host[:port]/path (no credentials)
    std::string host;            // hostname or IPv6 literal without brackets
    std::string host_header;     // Host HTTP header value (with brackets for IPv6, port if non-80)
    uint16_t port = 80;
    std::string path;            // starts with '/'
};

// Strictly parses an OTLP/HTTP endpoint URL.
// - Only http:// is supported (https:// is rejected with guidance to use a local Collector sidecar).
// - When append_traces_path is true (e.g. OTEL_EXPORTER_OTLP_ENDPOINT), appends "/v1/traces".
// - signal_endpoint preserves the per-signal path and defaults to "/".
// - The explicit CLI option retains the /v1/traces shorthand.
[[nodiscard]] bool parse_otlp_endpoint(std::string_view raw_url,
                                       bool append_traces_path,
                                       ParsedOtlpEndpoint& out,
                                       std::string& error_out,
                                       bool signal_endpoint = false);

// Validates a single "Key=Value" (or "Key: Value" when allow_colon is true) header entry,
// rejecting CR/LF/NUL injection and reserved HTTP/1.1 framing headers.
[[nodiscard]] bool parse_otlp_header_pair(std::string_view spec,
                                          bool allow_colon,
                                          std::pair<std::string, std::string>& out,
                                          std::string& error_out);

// Parses comma-separated OTEL_EXPORTER_OTLP_HEADERS ("k1=v1,k2=v2", percent-decoding values).
[[nodiscard]] bool parse_otlp_headers_env(std::string_view env_val,
                                          std::vector<std::pair<std::string, std::string>>& out,
                                          std::string& error_out);

struct OtlpBridgeConfig {
    std::string endpoint_url;
    bool endpoint_is_base = false;
    bool signal_endpoint = false;
    std::vector<std::pair<std::string, std::string>> headers;
    inspector::OtelExportOptions export_options;

    uint32_t timeout_ms = 5000;
    uint32_t batch_size = 32;
    uint32_t flush_interval_ms = 2000;
    uint32_t max_queue_size = 1024;
    size_t max_queue_bytes = 32ULL * 1024ULL * 1024ULL;
    uint32_t max_retries = 2;
};

struct OtlpBridgeStats {
    bool enabled = false;
    std::string endpoint;
    uint64_t queued = 0;
    uint64_t exported_traces = 0;
    uint64_t exported_batches = 0;
    uint64_t partial_batches = 0;
    uint64_t partial_traces = 0;  // All requests in partial batches, attribution is unknown.
    uint64_t rejected_spans = 0;
    uint64_t failed_batches = 0;
    uint64_t failed_traces = 0;
    uint64_t dropped_traces = 0;
    int last_http_status = 0;
    std::string last_error;
};

// Asynchronous, bounded, fail-open OTLP/HTTP JSON exporter worker for inspectord.
// Encodes each trace into a compact ResourceSpans JSON fragment on enqueue (never retaining
// full TraceData/AnalysisResult in RAM) and flushes batches over non-blocking POSIX TCP HTTP/1.1.
class OtlpBridge {
  public:
    OtlpBridge() noexcept = default;
    ~OtlpBridge();

    OtlpBridge(const OtlpBridge&) = delete;
    OtlpBridge& operator=(const OtlpBridge&) = delete;

    // Validates config and starts background flush worker. Returns false on invalid config.
    [[nodiscard]] bool start(const OtlpBridgeConfig& config, std::string& error_out);

    // Flushes pending queued batches (bounded, no retry backoff) and stops the worker thread.
    void stop() noexcept;

    // Non-blocking fail-open enqueue called from ingest thread. Returns false if disabled or dropped.
    bool enqueue(const inspector::TraceData& trace, const inspector::AnalysisResult& analysis);

    [[nodiscard]] bool is_enabled() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    [[nodiscard]] OtlpBridgeStats stats() const;

  private:
    struct SendResult {
        bool ok = false;
        bool retryable = false;
        uint64_t rejected_spans = 0;
        uint32_t retry_after_ms = 0;
        int http_status = 0;
        std::string error;
    };

    void worker_loop();
    bool flush_batch(const std::vector<std::string>& batch, bool allow_retry);
    [[nodiscard]] SendResult post_otlp_payload(std::string_view payload);

    OtlpBridgeConfig config_{};
    ParsedOtlpEndpoint parsed_{};

    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::atomic<size_t> approx_queued_{0};

    mutable std::mutex mu_;
    std::condition_variable cv_;
    struct Pending {
        std::string json;
        std::chrono::steady_clock::time_point queued_at;
    };
    std::deque<Pending> queue_;
    std::chrono::steady_clock::time_point shutdown_deadline_{};
    struct Lookup;
    std::future<std::shared_ptr<Lookup>> dns_;
    uint64_t partial_batches_ = 0;
    uint64_t partial_traces_ = 0;
    uint64_t rejected_spans_ = 0;
    size_t queued_bytes_ = 0;

    uint64_t exported_traces_ = 0;
    uint64_t exported_batches_ = 0;
    uint64_t failed_batches_ = 0;
    uint64_t failed_traces_ = 0;
    uint64_t dropped_traces_ = 0;
    int last_http_status_ = 0;
    std::string last_error_;

    std::thread worker_;
};

}  // namespace inspectord
