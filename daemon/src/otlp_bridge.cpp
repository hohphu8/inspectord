#include "inspectord/otlp_bridge.hpp"

#include <arpa/inet.h>
#include <ctime>
#include <sqlite3.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>

#ifndef INSPECTOR_VERSION_STR
#define INSPECTOR_VERSION_STR "0.5.0"
#endif

namespace inspectord {

namespace {

std::string_view trim_sv(std::string_view s) noexcept {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) {
        s.remove_suffix(1);
    }
    return s;
}

bool has_ctl_chars(std::string_view s) noexcept {
    for (const unsigned char c : s) {
        if (c < 0x20U || c == 0x7FU) {
            return true;
        }
    }
    return false;
}

bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool is_valid_header_token(std::string_view name) noexcept {
    if (name.empty()) {
        return false;
    }
    for (const unsigned char c : name) {
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9');
        const bool tchar = c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
                           c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
                           c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
        if (!alnum && !tchar) {
            return false;
        }
    }
    return true;
}

bool is_reserved_framing_header(std::string_view key) noexcept {
    return ascii_iequals(key, "host") || ascii_iequals(key, "content-length") ||
           ascii_iequals(key, "transfer-encoding") || ascii_iequals(key, "connection") ||
           ascii_iequals(key, "content-type");
}

std::string percent_decode_header_val(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    auto hex_nibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
        if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
        return -1;
    };
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size()) {
            const int hi = hex_nibble(in[i + 1]);
            const int lo = hex_nibble(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(in[i]);
    }
    return out;
}

int remaining_ms_until(std::chrono::steady_clock::time_point deadline) noexcept {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    if (ms <= 0) {
        return 1;
    }
    return static_cast<int>(std::min<int64_t>(ms, std::numeric_limits<int>::max()));
}

bool wait_fd_ready(int fd, short events, std::chrono::steady_clock::time_point deadline) noexcept {
    for (;;) {
        const int rem = remaining_ms_until(deadline);
        if (rem <= 0) {
            errno = ETIMEDOUT;
            return false;
        }
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = events;
        const int rc = ::poll(&pfd, 1, rem);
        if (rc > 0) {
            return true;
        }
        if (rc == 0) {
            errno = ETIMEDOUT;
            return false;
        }
        if (errno != EINTR) {
            return false;
        }
    }
}

bool send_all_timed(int fd,
                    const char* data,
                    size_t len,
                    std::chrono::steady_clock::time_point deadline) noexcept {
    size_t sent = 0;
    while (sent < len) {
        if (!remaining_ms_until(deadline)) { errno = ETIMEDOUT; return false; }
        const ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!wait_fd_ready(fd, POLLOUT, deadline)) {
                return false;
            }
            continue;
        }
        return false;
    }
    return true;
}

bool is_retryable_http_status(int status) noexcept {
    return status == 429 || status == 502 || status == 503 || status == 504;
}

}  // namespace

bool parse_otlp_endpoint(std::string_view raw_url,
                         bool append_traces_path,
                         ParsedOtlpEndpoint& out,
                         std::string& error_out,
                         bool signal_endpoint) {
    out = {};
    error_out.clear();

    const std::string_view trimmed = trim_sv(raw_url);
    if (trimmed.empty()) {
        error_out = "OTLP endpoint URL is empty";
        return false;
    }
    if (has_ctl_chars(trimmed)) {
        error_out = "OTLP endpoint URL contains invalid control characters";
        return false;
    }
    for (const unsigned char c : trimmed) {
        if (std::isspace(c) != 0) {
            error_out = "OTLP endpoint URL must not contain whitespace";
            return false;
        }
    }

    // Scheme check (case-insensitive)
    const size_t scheme_pos = trimmed.find("://");
    if (scheme_pos == std::string_view::npos) {
        error_out = "OTLP endpoint must include http:// scheme (e.g. http://127.0.0.1:4318/v1/traces)";
        return false;
    }
    const std::string_view scheme = trimmed.substr(0, scheme_pos);
    if (ascii_iequals(scheme, "https")) {
        error_out =
            "https:// OTLP endpoints are not supported directly (no TLS library linked); "
            "forward via a local OpenTelemetry Collector HTTP sidecar such as "
            "http://127.0.0.1:4318/v1/traces";
        return false;
    }
    if (!ascii_iequals(scheme, "http")) {
        error_out = "OTLP endpoint scheme must be http://";
        return false;
    }

    const std::string_view rest = trimmed.substr(scheme_pos + 3);
    const size_t path_pos = rest.find_first_of("/?#");
    const std::string_view authority =
        (path_pos == std::string_view::npos) ? rest : rest.substr(0, path_pos);
    std::string_view path_and_more =
        (path_pos == std::string_view::npos) ? std::string_view{} : rest.substr(path_pos);

    if (authority.empty()) {
        error_out = "OTLP endpoint is missing hostname";
        return false;
    }
    if (authority.find('@') != std::string_view::npos) {
        error_out = "OTLP endpoint must not embed userinfo credentials; use --otlp-header instead";
        return false;
    }

    // Strip #fragment if present
    const size_t hash_pos = path_and_more.find('#');
    if (hash_pos != std::string_view::npos) {
        path_and_more = path_and_more.substr(0, hash_pos);
    }

    // Parse host[:port] (supporting IPv6 literals [::1]:4318)
    bool is_ipv6 = false;
    uint16_t port = 80;
    std::string host;
    if (authority.front() == '[') {
        is_ipv6 = true;
        const size_t close = authority.find(']');
        if (close == std::string_view::npos || close == 1) {
            error_out = "invalid IPv6 literal in OTLP endpoint";
            return false;
        }
        host.assign(authority.substr(1, close - 1));
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') {
                error_out = "invalid port separator after IPv6 literal in OTLP endpoint";
                return false;
            }
            const std::string_view psv = authority.substr(close + 2);
            uint32_t p = 0;
            const auto [ptr, ec] = std::from_chars(psv.data(), psv.data() + psv.size(), p);
            if (ec != std::errc{} || ptr != psv.data() + psv.size() || p == 0 || p > 65535) {
                error_out = "invalid port in OTLP endpoint";
                return false;
            }
            port = static_cast<uint16_t>(p);
        }
    } else {
        const size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            if (authority.find(':') != colon) {
                error_out = "IPv6 addresses in OTLP endpoint must be enclosed in brackets ([::1])";
                return false;
            }
            host.assign(authority.substr(0, colon));
            const std::string_view psv = authority.substr(colon + 1);
            uint32_t p = 0;
            const auto [ptr, ec] = std::from_chars(psv.data(), psv.data() + psv.size(), p);
            if (ec != std::errc{} || ptr != psv.data() + psv.size() || p == 0 || p > 65535) {
                error_out = "invalid port in OTLP endpoint";
                return false;
            }
            port = static_cast<uint16_t>(p);
        } else {
            host.assign(authority);
        }
    }

    if (host.empty()) {
        error_out = "OTLP endpoint is missing hostname";
        return false;
    }

    // Build path according to OTLP/HTTP endpoint rules
    const auto query_pos = path_and_more.find('?');
    std::string path_only(path_and_more.substr(0, query_pos));
    if (path_only.empty()) path_only = "/";
    if (append_traces_path) {
        if (path_only.back() != '/') path_only.push_back('/');
        path_only.append("v1/traces");
    } else if (!signal_endpoint && path_only == "/") {
        path_only = "/v1/traces";
    }
    std::string path = std::move(path_only);
    if (query_pos != std::string_view::npos) path.append(path_and_more.substr(query_pos));

    std::string host_hdr = is_ipv6 ? ("[" + host + "]") : host;
    if (port != 80) {
        host_hdr.push_back(':');
        host_hdr.append(std::to_string(port));
    }

    out.host = std::move(host);
    out.port = port;
    out.host_header = host_hdr;
    out.path = std::move(path);
    out.normalized_url = "http://" + host_hdr + out.path;
    return true;
}

bool parse_otlp_header_pair(std::string_view spec,
                            bool allow_colon,
                            std::pair<std::string, std::string>& out,
                            std::string& error_out) {
    out = {};
    error_out.clear();

    if (has_ctl_chars(spec)) {
        error_out = "OTLP header contains invalid control characters";
        return false;
    }
    const size_t eq_pos = spec.find('=');
    const size_t col_pos = allow_colon ? spec.find(':') : std::string_view::npos;
    size_t sep = std::string_view::npos;
    if (eq_pos != std::string_view::npos && col_pos != std::string_view::npos) {
        sep = std::min(eq_pos, col_pos);
    } else if (eq_pos != std::string_view::npos) {
        sep = eq_pos;
    } else {
        sep = col_pos;
    }

    if (sep == std::string_view::npos) {
        error_out = "OTLP header must be in Key=Value format";
        return false;
    }
    const std::string_view key = trim_sv(spec.substr(0, sep));
    const std::string_view val = trim_sv(spec.substr(sep + 1));
    if (!is_valid_header_token(key)) {
        error_out = "OTLP header has invalid header name";
        return false;
    }
    if (is_reserved_framing_header(key)) {
        error_out = "OTLP header cannot override reserved HTTP framing header '" + std::string(key) +
                    "'";
        return false;
    }
    out.first.assign(key);
    out.second.assign(val);
    return true;
}

bool parse_otlp_headers_env(std::string_view env_val,
                            std::vector<std::pair<std::string, std::string>>& out,
                            std::string& error_out) {
    out.clear();
    error_out.clear();
    size_t pos = 0;
    while (pos < env_val.size()) {
        size_t comma = env_val.find(',', pos);
        if (comma == std::string_view::npos) {
            comma = env_val.size();
        }
        const std::string_view part = trim_sv(env_val.substr(pos, comma - pos));
        pos = (comma < env_val.size()) ? (comma + 1) : env_val.size();
        if (part.empty()) {
            continue;
        }
        std::pair<std::string, std::string> kv;
        if (!parse_otlp_header_pair(part, false, kv, error_out)) {
            return false;
        }
        kv.second = percent_decode_header_val(kv.second);
        if (has_ctl_chars(kv.second)) {
            error_out = "decoded OTLP header value contains invalid control characters";
            return false;
        }
        out.push_back(std::move(kv));
    }
    return true;
}

OtlpBridge::~OtlpBridge() {
    stop();
}

bool OtlpBridge::start(const OtlpBridgeConfig& config, std::string& error_out) {
    error_out.clear();
    if (running_.load(std::memory_order_acquire)) {
        error_out = "OTLP bridge is already running";
        return false;
    }

    ParsedOtlpEndpoint parsed;
    if (!parse_otlp_endpoint(config.endpoint_url, config.endpoint_is_base, parsed, error_out,
                             config.signal_endpoint)) {
        return false;
    }

    for (const auto& [k, v] : config.headers) {
        if (!is_valid_header_token(k) || has_ctl_chars(v)) {
            error_out = "invalid OTLP custom header";
            return false;
        }
        if (is_reserved_framing_header(k)) {
            error_out = "OTLP header cannot override reserved HTTP framing header '" + k + "'";
            return false;
        }
    }

    dns_ = {};
    config_ = config;
    config_.batch_size = std::clamp<uint32_t>(config_.batch_size, 1, 512);
    config_.timeout_ms = std::clamp<uint32_t>(config_.timeout_ms, 100, 60'000);
    config_.flush_interval_ms = std::clamp<uint32_t>(config_.flush_interval_ms, 50, 60'000);
    config_.max_queue_size = std::clamp<uint32_t>(config_.max_queue_size, 1, 100'000);
    config_.max_queue_bytes =
        std::max<size_t>(config_.max_queue_bytes, 64ULL * 1024ULL);
    config_.max_retries = std::min<uint32_t>(config_.max_retries, 5);
    parsed_ = std::move(parsed);

    {
        std::lock_guard<std::mutex> lock(mu_);
        queue_.clear();
        queued_bytes_ = 0;
        exported_traces_ = 0;
        exported_batches_ = 0;
        partial_batches_ = partial_traces_ = rejected_spans_ = 0;
        failed_batches_ = 0;
        failed_traces_ = 0;
        dropped_traces_ = 0;
        last_http_status_ = 0;
        last_error_.clear();
    }
    approx_queued_.store(0, std::memory_order_relaxed);
    stop_requested_.store(false, std::memory_order_relaxed);
    running_.store(true, std::memory_order_release);
    worker_ = std::thread([this]() { worker_loop(); });
    return true;
}

void OtlpBridge::stop() noexcept {
    if (!running_.load(std::memory_order_acquire)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        shutdown_deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(config_.timeout_ms);
        stop_requested_.store(true, std::memory_order_release);
        cv_.notify_all();
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    running_.store(false, std::memory_order_release);
}

bool OtlpBridge::enqueue(const inspector::TraceData& trace,
                         const inspector::AnalysisResult& analysis) {
    if (!running_.load(std::memory_order_acquire) ||
        stop_requested_.load(std::memory_order_acquire)) {
        return false;
    }

    // Fast path when queue is already full: avoid wasting CPU serializing JSON.
    if (approx_queued_.load(std::memory_order_relaxed) >= config_.max_queue_size) {
        std::lock_guard<std::mutex> lock(mu_);
        if (queue_.size() >= config_.max_queue_size) {
            ++dropped_traces_;
            return false;
        }
    }

    std::string fragment =
        inspector::export_resource_span_json(trace, analysis, config_.export_options);
    // Charge retained string storage, including unused reserve capacity.
    if (fragment.capacity() > fragment.size() * 2) fragment.shrink_to_fit();
    const size_t frag_bytes = fragment.capacity();

    bool notify = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stop_requested_.load(std::memory_order_relaxed)) {
            return false;
        }
        if (queue_.size() >= config_.max_queue_size ||
            queued_bytes_ + frag_bytes > config_.max_queue_bytes) {
            ++dropped_traces_;
            return false;
        }
        queue_.push_back({std::move(fragment), std::chrono::steady_clock::now()});
        queued_bytes_ += frag_bytes;
        approx_queued_.store(queue_.size(), std::memory_order_relaxed);
        notify = (queue_.size() == 1 || queue_.size() >= config_.batch_size);
    }

    if (notify) {
        cv_.notify_one();
    }
    return true;
}

OtlpBridgeStats OtlpBridge::stats() const {
    OtlpBridgeStats s;
    std::lock_guard<std::mutex> lock(mu_);
    s.enabled = running_.load(std::memory_order_acquire);
    s.endpoint = parsed_.normalized_url;
    s.queued = queue_.size();
    s.exported_traces = exported_traces_;
    s.exported_batches = exported_batches_;
    s.partial_batches = partial_batches_;
    s.partial_traces = partial_traces_;
    s.rejected_spans = rejected_spans_;
    s.failed_batches = failed_batches_;
    s.failed_traces = failed_traces_;
    s.dropped_traces = dropped_traces_;
    s.last_http_status = last_http_status_;
    s.last_error = last_error_;
    return s;
}

void OtlpBridge::worker_loop() {
    const auto flush_interval = std::chrono::milliseconds(config_.flush_interval_ms);

    for (;;) {
        std::vector<std::string> batch;
        bool draining_on_stop = false;

        {
            std::unique_lock<std::mutex> lock(mu_);
            // Sleep with zero periodic wakeups while idle.
            cv_.wait(lock, [this]() {
                return stop_requested_.load(std::memory_order_acquire) || !queue_.empty();
            });

            if (queue_.empty()) {
                // stop_requested_ is true and nothing left to drain.
                break;
            }

            // Wait up to one flush_interval to coalesce a full batch (unless stopping).
            if (queue_.size() < config_.batch_size &&
                !stop_requested_.load(std::memory_order_acquire)) {
                const auto due = queue_.front().queued_at + flush_interval;
                cv_.wait_until(lock, due, [this]() {
                    return stop_requested_.load(std::memory_order_acquire) ||
                           queue_.size() >= config_.batch_size;
                });
            }

            draining_on_stop = stop_requested_.load(std::memory_order_acquire);
            const size_t take = std::min<size_t>(queue_.size(), config_.batch_size);
            batch.reserve(take);
            for (size_t i = 0; i < take; ++i) {
                queued_bytes_ -= queue_.front().json.capacity();
                batch.push_back(std::move(queue_.front().json));
                queue_.pop_front();
            }
            approx_queued_.store(queue_.size(), std::memory_order_relaxed);
        }

        const bool ok = flush_batch(batch, !draining_on_stop);

        if (draining_on_stop) {
            std::lock_guard<std::mutex> lock(mu_);
            if (queue_.empty()) {
                break;
            }
            if (!ok || std::chrono::steady_clock::now() >= shutdown_deadline_) {
                // Collector unreachable during shutdown: fail-fast so SIGTERM never hangs.
                dropped_traces_ += queue_.size();
                queue_.clear();
                queued_bytes_ = 0;
                approx_queued_.store(0, std::memory_order_relaxed);
                break;
            }
        }
    }
}

bool OtlpBridge::flush_batch(const std::vector<std::string>& batch, bool allow_retry) {
    if (batch.empty()) {
        return true;
    }

    size_t total_len = 22;  // {"resourceSpans":[...]}
    for (const auto& frag : batch) {
        total_len += frag.size() + 1;
    }
    std::string payload;
    payload.reserve(total_len);
    payload.append("{\"resourceSpans\":[");
    for (size_t i = 0; i < batch.size(); ++i) {
        if (i > 0) {
            payload.push_back(',');
        }
        payload.append(batch[i]);
    }
    payload.append("]}");

    const uint32_t max_attempts = allow_retry ? (1U + config_.max_retries) : 1U;
    SendResult res;

    for (uint32_t attempt = 0; attempt < max_attempts; ++attempt) {
        if (attempt > 0) {
            const uint32_t backoff_ms = std::max(res.retry_after_ms, 200U << (attempt - 1U));
            std::unique_lock<std::mutex> lock(mu_);
            if (cv_.wait_for(lock, std::chrono::milliseconds(backoff_ms), [this]() {
                    return stop_requested_.load(std::memory_order_acquire);
                })) {
                // Stop requested during backoff: abort remaining retries cleanly.
                break;
            }
        }

        res = post_otlp_payload(payload);
        if (res.ok || !res.retryable) {
            break;
        }
    }

    std::lock_guard<std::mutex> lock(mu_);
    last_http_status_ = res.http_status;
    if (res.rejected_spans) {
        ++partial_batches_;
        partial_traces_ += batch.size();
        rejected_spans_ += res.rejected_spans;
        last_error_ = "OTLP partial success: " + std::to_string(res.rejected_spans) + " rejected spans";
        return true;  // Never retry partially accepted data.
    }
    if (res.ok) {
        ++exported_batches_;
        exported_traces_ += batch.size();
        last_error_.clear();
        return true;
    }
    ++failed_batches_;
    failed_traces_ += batch.size();
    last_error_ = res.error;
    // A bad payload does not imply a failed connection. Try later batches
    // while the shared shutdown deadline permits.
    return res.http_status == 400 || res.http_status == 413 || res.http_status == 422;
}

struct OtlpBridge::Lookup {
    addrinfo* list = nullptr;
    int code = 0;
    ~Lookup() { if (list) ::freeaddrinfo(list); }
};

OtlpBridge::SendResult OtlpBridge::post_otlp_payload(std::string_view payload) {
    SendResult res;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(config_.timeout_ms);
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stop_requested_.load()) deadline = std::min(deadline, shutdown_deadline_);
    }
    if (!remaining_ms_until(deadline)) {
        res.error = "OTLP shutdown deadline reached";
        return res;
    }

    // A blocking system resolver cannot be joined on the shutdown path. A
    // pending lookup owns only its inputs/result and is reused across retries.
    auto lookup = [host = parsed_.host, port = std::to_string(parsed_.port)](int flags) {
        auto answer = std::make_shared<Lookup>();
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = flags | AI_NUMERICSERV;
        answer->code = ::getaddrinfo(host.c_str(), port.c_str(), &hints, &answer->list);
        return answer;
    };
    std::shared_ptr<Lookup> result;
    in6_addr ipv6{};
    in_addr ipv4{};
    if (inet_pton(AF_INET, parsed_.host.c_str(), &ipv4) == 1 ||
        inet_pton(AF_INET6, parsed_.host.c_str(), &ipv6) == 1) {
        result = lookup(AI_NUMERICHOST);
    } else {
        try {
            if (!dns_.valid()) {
                std::packaged_task<std::shared_ptr<Lookup>(int)> task(std::move(lookup));
                auto future = task.get_future();
                std::thread(std::move(task), 0).detach();
                dns_ = std::move(future);
            }
            if (dns_.wait_until(deadline) != std::future_status::ready) {
                res.error = "DNS resolution timeout";
                res.retryable = true;
                return res;
            }
            result = dns_.get();
        } catch (const std::exception&) {
            res.retryable = true;
            res.error = "DNS resolver unavailable";
            return res;
        }
    }
    if (result->code != 0 || !result->list) {
        res.retryable = true;
        res.error = std::string("DNS resolution failed: ") + ::gai_strerror(result->code);
        return res;
    }
    const addrinfo* addrs = result->list;
    int fd = -1;
    int last_err = ECONNREFUSED;
    for (const struct addrinfo* ai = addrs; ai != nullptr; ai = ai->ai_next) {
        if (remaining_ms_until(deadline) <= 0) {
            last_err = ETIMEDOUT;
            break;
        }
        const int s = ::socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                               ai->ai_protocol);
        if (s < 0) {
            last_err = errno;
            continue;
        }

        const int crc = ::connect(s, ai->ai_addr, ai->ai_addrlen);
        if (crc == 0) {
            fd = s;
            break;
        }
        if (errno == EINPROGRESS) {
            if (wait_fd_ready(s, POLLOUT, deadline)) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    fd = s;
                    break;
                }
                last_err = (so_err != 0) ? so_err : errno;
            } else {
                last_err = errno;
            }
        } else {
            last_err = errno;
        }
        ::close(s);
    }


    if (fd < 0) {
        res.retryable = true;
        res.error = std::string("connect failed: ") + std::strerror(last_err);
        return res;
    }

    // Build HTTP/1.1 request headers
    std::string hdr;
    hdr.reserve(256 + parsed_.path.size() + parsed_.host_header.size());
    hdr.append("POST ");
    hdr.append(parsed_.path);
    hdr.append(" HTTP/1.1\r\nHost: ");
    hdr.append(parsed_.host_header);
    hdr.append("\r\nContent-Type: application/json\r\nContent-Length: ");
    hdr.append(std::to_string(payload.size()));
    hdr.append("\r\nUser-Agent: inspectord/");
    hdr.append(INSPECTOR_VERSION_STR);
    hdr.append("\r\nConnection: close\r\n");
    for (const auto& [k, v] : config_.headers) {
        hdr.append(k);
        hdr.append(": ");
        hdr.append(v);
        hdr.append("\r\n");
    }
    hdr.append("\r\n");

    if (!send_all_timed(fd, hdr.data(), hdr.size(), deadline) ||
        !send_all_timed(fd, payload.data(), payload.size(), deadline)) {
        const int err = errno;
        ::close(fd);
        res.retryable = true;
        res.error = std::string("send failed: ") + std::strerror(err);
        return res;
    }

    // Keep the connection under the original POST deadline, including the
    // final response after any informational responses and the OTLP receipt.
    struct CloseFd {
        int value;
        ~CloseFd() { ::close(value); }
    } guard{fd};
    std::string response;
    constexpr size_t limit = 64 * 1024;
    bool eof = false;
    auto more = [&]() {
        char buf[2048];
        while (!eof && response.size() < limit && remaining_ms_until(deadline) > 0) {
            const auto n = ::recv(fd, buf, std::min(sizeof(buf), limit - response.size()), 0);
            if (n > 0) {
                response.append(buf, static_cast<size_t>(n));
                return true;
            }
            if (n == 0) { eof = true; break; }
            if (errno == EINTR) continue;
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && wait_fd_ready(fd, POLLIN, deadline)) continue;
            break;
        }
        return false;
    };
    auto fail = [&](const char* error) {
        res.error = error;
        // Once success headers arrive delivery may already be partial.
        res.retryable = res.http_status == 0;
        return res;
    };
    size_t pos = 0;
    auto line = [&](std::string& target) {
        size_t end;
        while ((end = response.find("\r\n", pos)) == std::string::npos) {
            if (!more()) return false;
        }
        target.assign(response, pos, end - pos);
        pos = end + 2;
        return true;
    };
    std::string field;
    std::string retry;
    bool chunked = false;
    bool length_set = false;
    size_t length = 0;
    while (res.http_status == 0) {
        if (!line(field) || !field.starts_with("HTTP/1.") || field.size() < 12 ||
            field[8] != ' ' || (field.size() > 12 && field[12] != ' ')) {
            return fail("No complete HTTP status from OTLP collector before deadline");
        }
        int status = 0;
        const auto code = std::from_chars(field.data() + 9, field.data() + 12, status);
        if (code.ec != std::errc{} || code.ptr != field.data() + 12 || status < 100 || status > 599) {
            return fail("Invalid OTLP HTTP status");
        }
        for (;;) {
            if (!line(field)) return fail("Incomplete OTLP response headers");
            if (field.empty()) break;
            if (status < 200) continue;
            const std::string_view f(field);
            const auto sep = f.find(':');
            if (sep == f.npos) return fail("Invalid OTLP response header");
            const auto key = f.substr(0, sep);
            const auto v = trim_sv(f.substr(sep + 1));
            if (ascii_iequals(key, "Retry-After")) {
                retry = v;
            } else if (ascii_iequals(key, "Transfer-Encoding")) {
                chunked = ascii_iequals(v, "chunked");
            } else if (ascii_iequals(key, "Content-Length")) {
                const auto num = std::from_chars(v.data(), v.data()+v.size(), length);
                if (num.ec != std::errc{} || num.ptr != v.data()+v.size())
                    return fail("Invalid OTLP response length");
                length_set = true;
            }
        }
        if (status >= 200) res.http_status = status;
    }

    if (res.http_status != 200) {
        res.retryable = is_retryable_http_status(res.http_status);
        res.error = "OTLP collector returned HTTP " + std::to_string(res.http_status);
        if (res.retryable && !retry.empty()) {
            uint64_t seconds = 0;
            auto num = std::from_chars(retry.data(), retry.data() + retry.size(), seconds);
            if (num.ec != std::errc{} || num.ptr != retry.data() + retry.size()) {
                std::tm tm{};
                const auto* end = ::strptime(retry.c_str(), "%a, %d %b %Y %H:%M:%S GMT", &tm);
                seconds = end && !*end ? std::max<time_t>(0, ::timegm(&tm) - std::time(nullptr)) : 0;
            }
            if (seconds > UINT32_MAX / 1000U) res.retryable = false;
            else res.retry_after_ms = static_cast<uint32_t>(seconds * 1000);
        }
        return res;
    }

    std::string body;
    if (chunked) {
        for (;;) {
            if (!line(field)) return fail("Incomplete OTLP response chunk");
            const auto head = trim_sv(std::string_view(field).substr(0, field.find(';')));
            const auto num = std::from_chars(head.data(), head.data()+head.size(), length, 16);
            if (num.ec != std::errc{} || num.ptr != head.data()+head.size() || length > limit)
                return fail("Invalid OTLP response chunk");
            if (length == 0) break;
            while (response.size() - pos < length + 2)
                if (!more()) return fail("Truncated OTLP response chunk");
            body.append(response, pos, length);
            pos += length;
            if (response.compare(pos, 2, "\r\n") != 0) return fail("Invalid OTLP chunk terminator");
            pos += 2;
        }
    } else if (length_set) {
        while (response.size() - pos < length)
            if (!more()) return fail("Incomplete OTLP success response");
        body.assign(response, pos, length);
    } else {
        while (more()) {}
        if (!eof) return fail("OTLP response exceeded time or size budget");
        body.assign(response, pos, std::string::npos);
    }

    // Use SQLite JSON functions already linked into inspectord, on a private
    // in-memory connection independent of trace storage. Never log the body.
    if (trim_sv(body) != "{}" && trim_sv(body) != R"({"partialSuccess":{}})") {
        sqlite3* db = nullptr;
        sqlite3_stmt* st = nullptr;
        constexpr auto sql =
            "SELECT json_type(?1), json_type(?1,'$.partialSuccess'), "
            "json_extract(?1,'$.partialSuccess.rejectedSpans')";
        bool valid = sqlite3_open(":memory:", &db) == SQLITE_OK &&
                     sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK &&
                     sqlite3_bind_text(st, 1, body.data(), static_cast<int>(body.size()), SQLITE_STATIC) == SQLITE_OK &&
                     sqlite3_step(st) == SQLITE_ROW;
        if (valid) {
            auto is_object = [&](int column) {
                const auto* value = sqlite3_column_text(st, column);
                return value && std::strcmp(reinterpret_cast<const char*>(value), "object") == 0;
            };
            valid = is_object(0) && (sqlite3_column_type(st, 1) == SQLITE_NULL || is_object(1));
            if (sqlite3_column_type(st, 2) != SQLITE_NULL) {
                const auto* val = reinterpret_cast<const char*>(sqlite3_column_text(st, 2));
                uint64_t rejected = 0;
                if (val) {
                    const char* end = val + sqlite3_column_bytes(st, 2);
                    const auto n = std::from_chars(val, end, rejected);
                    valid = valid && n.ec == std::errc{} && n.ptr == end;
                } else {
                    valid = false;
                }
                if (valid) res.rejected_spans = rejected;
            }
        }
        sqlite3_finalize(st);
        sqlite3_close(db);
        if (!valid) return fail("Invalid OTLP JSON receipt or unavailable SQLite JSON support");
    }
    res.ok = res.rejected_spans == 0;
    return res;
}

}  // namespace inspectord
