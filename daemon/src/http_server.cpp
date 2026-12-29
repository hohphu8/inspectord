#include "inspectord/http_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string_view>

#include "inspector/analyzer.hpp"
#include "inspector/clock.hpp"
#include "inspector/compare.hpp"
#include "inspector/diagnosis.hpp"
#include "inspector/event.hpp"
#include "inspector/json.hpp"
#include "inspector/otel_exporter.hpp"
#include "inspector/trace_context.hpp"
#include "inspector/trace_format.hpp"
#include "inspector/trigger.hpp"

namespace inspectord {

namespace {

std::string json_escape(std::string_view s) {
    return inspector::json_escape(s);
}

const char* mode_str(uint8_t mode) noexcept {
    if (mode == 1) {
        return "deep";
    }
    if (mode == 2) {
        return "observer_only";
    }
    return "always_on";
}

void append_json_string(std::string& out, std::string_view s) {
    inspector::append_json_string(out, s);
}

void append_json_double(std::string& out, double v) {
    inspector::append_json_double(out, v, 3);
}

void append_json_i64_or_null(std::string& out, bool present, int64_t v) {
    if (!present) {
        out.append("null");
        return;
    }
    out.append(std::to_string(v));
}

void append_json_u64_or_null(std::string& out, bool present, uint64_t v) {
    if (!present) {
        out.append("null");
        return;
    }
    out.append(std::to_string(v));
}

std::string summary_to_json(const StoredTraceSummary& t) {
    std::string out;
    out.reserve(288 + t.method.size() + t.uri.size() + t.endpoint.size() + t.top_symbol.size());
    out.append("{\"id\":");
    out.append(std::to_string(t.id));
    out.append(",\"pid\":");
    out.append(std::to_string(t.pid));
    out.append(",\"mode\":");
    append_json_string(out, mode_str(t.mode));
    out.append(",\"flags\":");
    out.append(std::to_string(static_cast<unsigned>(t.flags)));
    out.append(",\"has_memory\":");
    out.append((t.flags & static_cast<uint8_t>(inspector::TraceFlags::HasMemory)) != 0 ? "true"
                                                                                       : "false");
    out.append(",\"has_alloc\":");
    out.append((t.flags & static_cast<uint8_t>(inspector::TraceFlags::HasAlloc)) != 0 ? "true"
                                                                                      : "false");
    out.append(",\"method\":");
    append_json_string(out, t.method);
    out.append(",\"uri\":");
    append_json_string(out, t.uri);
    out.append(",\"endpoint\":");
    append_json_string(out, t.endpoint);
    out.append(",\"wall_start_ns\":");
    out.append(std::to_string(t.wall_start_ns));
    out.append(",\"duration_ns\":");
    out.append(std::to_string(t.duration_ns));
    out.append(",\"peak_memory_bytes\":");
    out.append(std::to_string(t.peak_memory_bytes));
    out.append(",\"symbol_count\":");
    out.append(std::to_string(t.symbol_count));
    out.append(",\"event_count\":");
    out.append(std::to_string(t.event_count));
    out.append(",\"dropped_events\":");
    out.append(std::to_string(t.dropped_events));
    out.append(",\"total_calls\":");
    out.append(std::to_string(t.total_calls));
    out.append(",\"balanced\":");
    out.append(t.balanced ? "true" : "false");
    out.append(",\"incomplete\":");
    out.append(t.incomplete ? "true" : "false");
    out.append(",\"fiber_switches\":");
    out.append(std::to_string(t.fiber_switches));
    out.append(",\"query_count\":");
    out.append(std::to_string(t.query_count));
    out.append(",\"query_time_ns\":");
    out.append(std::to_string(t.query_time_ns));
    out.append(",\"n_plus_one_count\":");
    out.append(std::to_string(t.n_plus_one_count));
    out.append(",\"query_errors\":");
    out.append(std::to_string(t.query_errors));
    out.append(",\"http_count\":");
    out.append(std::to_string(t.http_count));
    out.append(",\"http_time_ns\":");
    out.append(std::to_string(t.http_time_ns));
    out.append(",\"http_errors\":");
    out.append(std::to_string(t.http_errors));
    out.append(",\"http_repeated_count\":");
    out.append(std::to_string(t.http_repeated_count));
    out.append(",\"error_count\":");
    out.append(std::to_string(t.error_count));
    out.append(",\"uncaught_count\":");
    out.append(std::to_string(t.uncaught_count));
    out.append(",\"redis_count\":");
    out.append(std::to_string(t.redis_count));
    out.append(",\"redis_time_ns\":");
    out.append(std::to_string(t.redis_time_ns));
    out.append(",\"redis_errors\":");
    out.append(std::to_string(t.redis_errors));
    out.append(",\"top_symbol\":");
    append_json_string(out, t.top_symbol);
    out.append(",\"top_self_ns\":");
    out.append(std::to_string(t.top_self_ns));
    out.append(",\"pinned\":");
    out.append(t.pinned ? "true" : "false");
    out.append(",\"trigger_flags\":");
    out.append(std::to_string(t.trigger_flags));
    out.append(",\"trigger_reasons\":[");
    {
        const auto reasons = inspector::trigger_reasons_to_strings(t.trigger_flags);
        for (size_t i = 0; i < reasons.size(); ++i) {
            if (i > 0) out.push_back(',');
            append_json_string(out, reasons[i]);
        }
    }
    out.append("],\"trace_id\":");
    append_json_string(out, t.trace_id);
    out.append(",\"span_id\":");
    append_json_string(out, t.span_id);
    out.append(",\"parent_span_id\":");
    append_json_string(out, t.parent_span_id);
    out.append(",\"service_name\":");
    append_json_string(out, t.service_name);
    out.append(",\"created_at\":");
    out.append(std::to_string(t.created_at));
    out.push_back('}');
    return out;
}

std::string build_distributed_json(const DistributedTraceResult& dist) {
    std::string out;
    out.reserve(1024 + dist.spans.size() * 512);
    out.append("{\"trace_id\":");
    append_json_string(out, dist.trace_id);
    out.append(",\"truncated\":");
    out.append(dist.truncated ? "true" : "false");
    out.append(",\"span_count\":");
    out.append(std::to_string(dist.spans.size()));
    out.append(",\"service_count\":");
    out.append(std::to_string(dist.service_count));
    out.append(",\"root_count\":");
    out.append(std::to_string(dist.root_count));
    out.append(",\"orphan_count\":");
    out.append(std::to_string(dist.orphan_count));
    out.append(",\"error_spans\":");
    out.append(std::to_string(dist.error_spans));
    out.append(",\"total_queries\":");
    out.append(std::to_string(dist.total_queries));
    out.append(",\"total_http\":");
    out.append(std::to_string(dist.total_http));
    out.append(",\"total_redis\":");
    out.append(std::to_string(dist.total_redis));
    out.append(",\"min_wall_start_ns\":");
    out.append(std::to_string(dist.min_wall_start_ns));
    out.append(",\"max_wall_end_ns\":");
    out.append(std::to_string(dist.max_wall_end_ns));
    out.append(",\"total_duration_ns\":");
    out.append(std::to_string(dist.total_duration_ns));
    out.append(",\"services\":[");
    for (size_t i = 0; i < dist.services.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, dist.services[i]);
    }
    out.append("],\"spans\":[");
    for (size_t i = 0; i < dist.spans.size(); ++i) {
        if (i > 0) out.push_back(',');
        const auto& sp = dist.spans[i];
        out.append("{\"summary\":");
        out.append(summary_to_json(sp.summary));
        out.append(",\"parent_trace_id\":");
        out.append(std::to_string(sp.parent_trace_id));
        out.append(",\"parent_http_index\":");
        out.append(std::to_string(sp.parent_http_index));
        out.append(",\"depth\":");
        out.append(std::to_string(sp.depth));
        out.append(",\"rel_start_ns\":");
        out.append(std::to_string(sp.rel_start_ns));
        out.append(",\"orphan\":");
        out.append(sp.orphan ? "true" : "false");
        out.append(",\"link_type\":");
        append_json_string(out, sp.link_type);
        out.append(",\"outbound_links\":[");
        for (size_t li = 0; li < sp.outbound_links.size(); ++li) {
            if (li > 0) out.push_back(',');
            const auto& lnk = sp.outbound_links[li];
            out.append("{\"http_index\":");
            out.append(std::to_string(lnk.http_index));
            out.append(",\"child_span_id\":");
            append_json_string(out, lnk.child_span_id);
            out.append(",\"method\":");
            append_json_string(out, lnk.method);
            out.append(",\"host\":");
            append_json_string(out, lnk.host);
            out.append(",\"path\":");
            append_json_string(out, lnk.path);
            out.append(",\"start_ns\":");
            out.append(std::to_string(lnk.start_ns));
            out.append(",\"duration_ns\":");
            out.append(std::to_string(lnk.duration_ns));
            out.append(",\"status_code\":");
            out.append(std::to_string(lnk.status_code));
            out.append(",\"error\":");
            out.append(lnk.error ? "true" : "false");
            out.append(",\"child_trace_id\":");
            out.append(std::to_string(lnk.child_trace_id));
            out.push_back('}');
        }
        out.append("]}");
    }
    out.append("]}");
    return out;
}

const char* auto_vacuum_mode_str(int mode) noexcept {
    if (mode == 2) {
        return "incremental";
    }
    if (mode == 1) {
        return "full";
    }
    return "none";
}

std::string build_storage_json(const StorageMetrics& metrics,
                               const RetentionPolicy& policy,
                               const CleanupStats& cleanup,
                               bool include_just_deleted,
                               uint64_t just_deleted,
                               int64_t pin_change_id = 0,
                               bool pin_change_val = false) {
    const auto live_bytes = metrics.active_bytes >= metrics.wal_file_bytes
                                ? metrics.active_bytes - metrics.wal_file_bytes
                                : 0;
    const bool effective_pinned_blocked =
        metrics.pinned_count > 0 && metrics.unpinned_count == 0 &&
        ((policy.max_traces > 0 &&
          static_cast<uint64_t>(metrics.pinned_count) > policy.max_traces) ||
         (policy.max_db_size_bytes > 0 && live_bytes > policy.max_db_size_bytes));
    std::string out;
    out.reserve(512);
    out.append("{\"metrics\":{\"trace_count\":");
    out.append(std::to_string(metrics.trace_count));
    out.append(",\"pinned_count\":");
    out.append(std::to_string(metrics.pinned_count));
    out.append(",\"unpinned_count\":");
    out.append(std::to_string(metrics.unpinned_count));
    out.append(",\"db_file_bytes\":");
    out.append(std::to_string(metrics.db_file_bytes));
    out.append(",\"wal_file_bytes\":");
    out.append(std::to_string(metrics.wal_file_bytes));
    out.append(",\"shm_file_bytes\":");
    out.append(std::to_string(metrics.shm_file_bytes));
    out.append(",\"disk_bytes\":");
    out.append(std::to_string(metrics.disk_bytes));
    out.append(",\"active_bytes\":");
    out.append(std::to_string(metrics.active_bytes));
    out.append(",\"reclaimable_bytes\":");
    out.append(std::to_string(metrics.reclaimable_bytes));
    out.append(",\"auto_vacuum_mode\":");
    append_json_string(out, auto_vacuum_mode_str(metrics.auto_vacuum_mode));

    out.append("},\"policy\":{\"max_traces\":");
    out.append(std::to_string(policy.max_traces));
    out.append(",\"max_db_size_bytes\":");
    out.append(std::to_string(policy.max_db_size_bytes));
    out.append(",\"retention_seconds\":");
    out.append(std::to_string(policy.retention_seconds));
    out.append(",\"cleanup_batch_size\":");
    out.append(std::to_string(policy.cleanup_batch_size));
    out.append(",\"cleanup_interval_seconds\":");
    out.append(std::to_string(policy.cleanup_interval_seconds));
    out.append(",\"vacuum_pages_per_sweep\":");
    out.append(std::to_string(policy.vacuum_pages_per_sweep));

    out.append("},\"cleanup\":{\"deleted_total\":");
    out.append(std::to_string(cleanup.deleted_total));
    out.append(",\"deleted_by_age\":");
    out.append(std::to_string(cleanup.deleted_by_age));
    out.append(",\"deleted_by_count\":");
    out.append(std::to_string(cleanup.deleted_by_count));
    out.append(",\"deleted_by_size\":");
    out.append(std::to_string(cleanup.deleted_by_size));
    out.append(",\"wal_checkpoints\":");
    out.append(std::to_string(cleanup.wal_checkpoints));
    out.append(",\"vacuum_steps\":");
    out.append(std::to_string(cleanup.vacuum_steps));
    out.append(",\"last_cleanup_ts\":");
    out.append(std::to_string(cleanup.last_cleanup_ts));
    out.append(",\"pinned_blocked\":");
    out.append(effective_pinned_blocked ? "true" : "false");
    out.push_back('}');

    if (include_just_deleted) {
        out.append(",\"just_deleted\":");
        out.append(std::to_string(just_deleted));
    }
    if (pin_change_id > 0) {
        out.append(",\"pin_change\":{\"id\":");
        out.append(std::to_string(pin_change_id));
        out.append(",\"pinned\":");
        out.append(pin_change_val ? "true" : "false");
        out.push_back('}');
    }
    out.push_back('}');
    return out;
}

std::string url_decode(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '+') {
            out.push_back(' ');
        } else if (in[i] == '%' && i + 2 < in.size()) {
            auto hex_val = [](char ch) -> int {
                if (ch >= '0' && ch <= '9') return ch - '0';
                if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
                if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
                return -1;
            };
            const int hi = hex_val(in[i + 1]);
            const int lo = hex_val(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
            out.push_back(in[i]);
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

std::string get_query_param(std::string_view query, std::string_view key) {
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        if (amp == std::string_view::npos) {
            amp = query.size();
        }
        const std::string_view pair = query.substr(pos, amp - pos);
        const size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
            return url_decode(pair.substr(eq + 1));
        }
        pos = (amp < query.size()) ? (amp + 1) : query.size();
    }
    return {};
}

bool parse_query_bool_opt(std::string_view raw, bool& out) noexcept {
    if (raw == "1" || raw == "true") {
        out = true;
        return true;
    }
    if (raw == "0" || raw == "false") {
        out = false;
        return true;
    }
    return false;
}

bool parse_otlp_query_options(std::string_view query,
                              bool single_trace,
                              inspector::OtelExportOptions& opts,
                              std::string& error_out) {
    const std::string php_s = get_query_param(query, "php_spans");
    if (!php_s.empty()) {
        if (!parse_query_bool_opt(php_s, opts.include_php_spans)) {
            error_out = "invalid php_spans parameter (expected 0, 1, true, or false)";
            return false;
        }
    }

    const std::string raw_sql_s = get_query_param(query, "raw_sql");
    if (!raw_sql_s.empty()) {
        if (!parse_query_bool_opt(raw_sql_s, opts.include_raw_sql)) {
            error_out = "invalid raw_sql parameter (expected 0, 1, true, or false)";
            return false;
        }
    }

    const std::string raw_err_s = get_query_param(query, "raw_errors");
    if (!raw_err_s.empty()) {
        if (!parse_query_bool_opt(raw_err_s, opts.include_raw_errors)) {
            error_out = "invalid raw_errors parameter (expected 0, 1, true, or false)";
            return false;
        }
    }

    const std::string min_us_s = get_query_param(query, "min_span_us");
    if (!min_us_s.empty()) {
        uint64_t us = 0;
        const auto [ptr, ec] = std::from_chars(min_us_s.data(), min_us_s.data() + min_us_s.size(), us);
        if (ec != std::errc{} || ptr != min_us_s.data() + min_us_s.size() ||
            us > std::numeric_limits<uint64_t>::max() / 1000ULL) {
            error_out = "invalid min_span_us parameter (expected non-negative integer)";
            return false;
        }
        opts.min_php_span_ns = us * 1000ULL;
    }

    const std::string max_php_s = get_query_param(query, "max_php_spans");
    if (!max_php_s.empty()) {
        uint32_t cap = 0;
        const auto [ptr, ec] =
            std::from_chars(max_php_s.data(), max_php_s.data() + max_php_s.size(), cap);
        if (ec != std::errc{} || ptr != max_php_s.data() + max_php_s.size()) {
            error_out = "invalid max_php_spans parameter (expected non-negative integer)";
            return false;
        }
        opts.max_php_spans = cap;
    }

    const std::string svc_s = get_query_param(query, "service");
    if (!svc_s.empty()) {
        opts.service_name = svc_s;
        opts.override_service_name = single_trace;
    }
    return true;
}

bool send_all(int fd, const char* data, size_t len) noexcept {
    size_t sent = 0;
    while (sent < len) {
        const ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

void send_http_response(int fd,
                        int status_code,
                        const char* status_text,
                        const char* content_type,
                        std::string_view body,
                        const char* extra_headers = nullptr) {
    char hdr[1024];
    const int n = std::snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Connection: close\r\n"
        "%s"
        "\r\n",
        status_code,
        status_text,
        content_type,
        body.size(),
        extra_headers != nullptr ? extra_headers : "");
    if (n > 0 && static_cast<size_t>(n) < sizeof(hdr)) {
        (void)send_all(fd, hdr, static_cast<size_t>(n));
    }
    if (!body.empty()) {
        (void)send_all(fd, body.data(), body.size());
    }
}

std::string_view trim_http_ows(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
}

bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        const unsigned char ca = static_cast<unsigned char>(a[i]);
        const unsigned char cb = static_cast<unsigned char>(b[i]);
        const unsigned char la = (ca >= 'A' && ca <= 'Z') ? static_cast<unsigned char>(ca + 32) : ca;
        const unsigned char lb = (cb >= 'A' && cb <= 'Z') ? static_cast<unsigned char>(cb + 32) : cb;
        if (la != lb) {
            return false;
        }
    }
    return true;
}

bool constant_time_token_eq(std::string_view candidate, std::string_view secret) noexcept {
    if (secret.empty() || candidate.empty()) {
        return false;
    }
    volatile unsigned char diff = (candidate.size() == secret.size()) ? 0U : 1U;
    for (size_t i = 0; i < secret.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(candidate[i % candidate.size()]);
        const unsigned char s = static_cast<unsigned char>(secret[i]);
        diff = static_cast<unsigned char>(diff | (c ^ s));
    }
    return diff == 0U;
}

struct ParsedHttpHeaders {
    std::string_view host;
    std::string_view origin;
    std::string_view authorization;
    std::string_view cookie;
    bool has_content_length = false;
    size_t content_length = 0;
    bool invalid = false;
};

ParsedHttpHeaders parse_http_headers(std::string_view header_block) noexcept {
    ParsedHttpHeaders out;
    size_t pos = header_block.find('\n');
    if (pos == std::string_view::npos) {
        return out;
    }
    ++pos;
    while (pos < header_block.size()) {
        size_t eol = header_block.find('\n', pos);
        if (eol == std::string_view::npos) {
            eol = header_block.size();
        }
        std::string_view line = header_block.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        pos = (eol < header_block.size()) ? (eol + 1) : eol;
        if (line.empty()) {
            break;
        }
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) {
            out.invalid = true;
            return out;
        }
        const std::string_view name = line.substr(0, colon);
        for (const unsigned char c : name) {
            if (c <= 0x20 || c >= 0x7f) {
                out.invalid = true;
                return out;
            }
        }
        const std::string_view val = trim_http_ows(line.substr(colon + 1));
        if (ascii_iequals(name, "host")) {
            out.host = val;
        } else if (ascii_iequals(name, "origin")) {
            out.origin = val;
        } else if (ascii_iequals(name, "authorization")) {
            out.authorization = val;
        } else if (ascii_iequals(name, "cookie")) {
            out.cookie = val;
        } else if (ascii_iequals(name, "content-length")) {
            if (val.empty()) {
                out.invalid = true;
                return out;
            }
            size_t cl = 0;
            const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), cl);
            if (ec != std::errc{} || ptr != val.data() + val.size()) {
                out.invalid = true;
                return out;
            }
            if (out.has_content_length && out.content_length != cl) {
                out.invalid = true;
                return out;
            }
            out.has_content_length = true;
            out.content_length = cl;
        }
    }
    return out;
}

std::string_view extract_bearer_token(std::string_view auth_header) noexcept {
    if (auth_header.size() < 7) {
        return {};
    }
    if (!ascii_iequals(auth_header.substr(0, 6), "bearer") ||
        (auth_header[6] != ' ' && auth_header[6] != '\t')) {
        return {};
    }
    return trim_http_ows(auth_header.substr(7));
}

std::string_view extract_cookie_token(std::string_view cookie_header,
                                      std::string_view cookie_name) noexcept {
    size_t pos = 0;
    while (pos < cookie_header.size()) {
        size_t semi = cookie_header.find(';', pos);
        if (semi == std::string_view::npos) {
            semi = cookie_header.size();
        }
        std::string_view part = trim_http_ows(cookie_header.substr(pos, semi - pos));
        pos = (semi < cookie_header.size()) ? (semi + 1) : semi;
        const size_t eq = part.find('=');
        if (eq == std::string_view::npos) {
            continue;
        }
        const std::string_view k = trim_http_ows(part.substr(0, eq));
        if (k == cookie_name) {
            return trim_http_ows(part.substr(eq + 1));
        }
    }
    return {};
}

// Parse JSON {"token": "..."} from a small login payload without external dependencies.
bool extract_json_token_field(std::string_view body, std::string& out_token) {
    out_token.clear();
    size_t i = 0;
    auto skip_ws = [&]() {
        while (i < body.size() &&
               (body[i] == ' ' || body[i] == '\t' || body[i] == '\r' || body[i] == '\n')) {
            ++i;
        }
    };
    auto parse_str = [&](std::string& dst) -> bool {
        dst.clear();
        if (i >= body.size() || body[i] != '"') {
            return false;
        }
        ++i;
        while (i < body.size()) {
            const char c = body[i++];
            if (c == '"') {
                return true;
            }
            if (static_cast<unsigned char>(c) < 0x20) {
                return false;
            }
            if (c == '\\') {
                if (i >= body.size()) {
                    return false;
                }
                const char esc = body[i++];
                switch (esc) {
                    case '"': dst.push_back('"'); break;
                    case '\\': dst.push_back('\\'); break;
                    case '/': dst.push_back('/'); break;
                    case 'b': dst.push_back('\b'); break;
                    case 'f': dst.push_back('\f'); break;
                    case 'n': dst.push_back('\n'); break;
                    case 'r': dst.push_back('\r'); break;
                    case 't': dst.push_back('\t'); break;
                    default: return false;
                }
            } else {
                dst.push_back(c);
            }
        }
        return false;
    };

    skip_ws();
    if (i >= body.size() || body[i] != '{') {
        return false;
    }
    ++i;
    while (i < body.size()) {
        skip_ws();
        if (i < body.size() && body[i] == '}') {
            return false;
        }
        std::string key;
        if (!parse_str(key)) {
            return false;
        }
        skip_ws();
        if (i >= body.size() || body[i] != ':') {
            return false;
        }
        ++i;
        skip_ws();
        if (key == "token") {
            return parse_str(out_token);
        }
        // Skip unsupported value cleanly only if string, otherwise fail safely.
        std::string ignored;
        if (!parse_str(ignored)) {
            return false;
        }
        skip_ws();
        if (i < body.size() && body[i] == ',') {
            ++i;
            continue;
        }
        break;
    }
    return false;
}

// Verify browser Origin header matches Host header on mutating requests (CSRF defense).
bool is_same_origin_request(std::string_view origin, std::string_view host) noexcept {
    if (origin.empty()) {
        return true;  // Non-browser / CLI client (curl, inspector-doctor, etc.)
    }
    if (host.empty() || ascii_iequals(origin, "null")) {
        return false;
    }
    std::string_view rest = origin;
    std::string_view default_port;
    if (origin.size() > 7 && ascii_iequals(origin.substr(0, 7), "http://")) {
        rest = origin.substr(7);
        default_port = "80";
    } else if (origin.size() > 8 && ascii_iequals(origin.substr(0, 8), "https://")) {
        rest = origin.substr(8);
        default_port = "443";
    } else {
        return false;
    }
    const size_t slash = rest.find('/');
    const std::string_view origin_auth =
        (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    if (origin_auth.empty()) {
        return false;
    }
    if (ascii_iequals(origin_auth, host)) {
        return true;
    }
    // Also tolerate explicit default port on one side (e.g. Origin http://localhost vs Host localhost:80).
    auto split_host_port = [](std::string_view auth, std::string_view& h, std::string_view& p) {
        if (!auth.empty() && auth.front() == '[') {
            const size_t rb = auth.find(']');
            if (rb == std::string_view::npos) {
                h = auth;
                p = {};
                return;
            }
            h = auth.substr(0, rb + 1);
            if (rb + 1 < auth.size() && auth[rb + 1] == ':') {
                p = auth.substr(rb + 2);
            } else {
                p = {};
            }
            return;
        }
        const size_t colon = auth.rfind(':');
        if (colon == std::string_view::npos) {
            h = auth;
            p = {};
        } else {
            h = auth.substr(0, colon);
            p = auth.substr(colon + 1);
        }
    };
    std::string_view oh, op, hh, hp;
    split_host_port(origin_auth, oh, op);
    split_host_port(host, hh, hp);
    if (op.empty()) op = default_port;
    if (hp.empty()) hp = default_port;
    return ascii_iequals(oh, hh) && op == hp;
}

bool read_file_bytes(const std::string& path, std::string& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

const inspector::Symbol* find_symbol(const inspector::TraceData& data, uint32_t id) noexcept {
    if (id == 0 || id > data.symbols.size()) {
        return nullptr;
    }
    if (data.symbols[id - 1].id == id) {
        return &data.symbols[id - 1];
    }
    for (const auto& sym : data.symbols) {
        if (sym.id == id) {
            return &sym;
        }
    }
    return nullptr;
}

std::string build_trace_detail_json(const StoredTraceSummary& summary,
                                    const inspector::TraceData& trace,
                                    const inspector::AnalysisResult& analysis) {
    std::string out;
    out.reserve(4096 + analysis.nodes.size() * 128);

    out.append("{\"summary\":");
    out.append(summary_to_json(summary));

    out.append(",\"analysis\":{");
    {
        const bool has_err_cap =
            (trace.header.version == 0 || trace.header.version >= inspector::kTraceFormatVersionV5);
        const bool has_redis_cap =
            (trace.header.version == 0 || trace.header.version >= inspector::kTraceFormatVersionV6);
        char buf[2048];
        std::snprintf(buf,
                      sizeof(buf),
                      "\"trace_version\":%u,\"has_error_capture\":%s,\"has_redis_capture\":%s,"
                      "\"balanced\":%s,\"incomplete\":%s,\"queries_truncated\":%s"
                      ",\"http_truncated\":%s,\"errors_truncated\":%s,\"redis_truncated\":%s"
                      ",\"has_memory\":%s,\"has_total_net_memory\":%s"
                      ",\"unclosed_frames\":%" PRIu32 ",\"mismatched_ends\":%" PRIu32
                      ",\"fiber_switches\":%" PRIu32 ",\"total_calls\":%" PRIu64
                      ",\"last_observed_ns\":%" PRIu64 ",\"unobserved_tail_ns\":%" PRIu64
                      ",\"total_queries\":%" PRIu64 ",\"async_queries\":%" PRIu64
                      ",\"total_query_ns\":%" PRIu64 ",\"query_wall_ns\":%" PRIu64
                      ",\"query_max_concurrency\":%" PRIu32
                      ",\"duplicate_queries\":%" PRIu64 ",\"n_plus_one_groups\":%" PRIu32
                      ",\"total_http_requests\":%" PRIu64 ",\"async_http_requests\":%" PRIu64
                      ",\"total_http_ns\":%" PRIu64 ",\"http_wall_ns\":%" PRIu64
                      ",\"http_max_concurrency\":%" PRIu32
                      ",\"total_http_upload_bytes\":%" PRIu64
                      ",\"total_http_download_bytes\":%" PRIu64
                      ",\"http_errors\":%" PRIu64 ",\"repeated_http_groups\":%" PRIu32
                      ",\"total_errors\":%" PRIu64 ",\"exception_count\":%" PRIu64
                      ",\"uncaught_count\":%" PRIu64 ",\"caught_count\":%" PRIu64
                      ",\"php_error_count\":%" PRIu64 ",\"fatal_error_count\":%" PRIu64
                      ",\"warning_count\":%" PRIu64 ",\"deprecation_count\":%" PRIu64
                      ",\"notice_count\":%" PRIu64 ",\"suppressed_error_count\":%" PRIu64
                      ",\"repeated_error_groups\":%" PRIu32
                      ",\"total_redis_commands\":%" PRIu64 ",\"total_redis_ns\":%" PRIu64
                      ",\"redis_errors\":%" PRIu64 ",\"redis_hits\":%" PRIu64
                      ",\"redis_misses\":%" PRIu64 ",\"redis_reads\":%" PRIu64
                      ",\"redis_writes\":%" PRIu64 ",\"redis_pipelines\":%" PRIu64
                      ",\"repeated_redis_groups\":%" PRIu32 ",\"slow_redis_commands\":%" PRIu32,
                      static_cast<unsigned>(trace.header.version),
                      has_err_cap ? "true" : "false",
                      has_redis_cap ? "true" : "false",
                      analysis.balanced ? "true" : "false",
                      analysis.incomplete ? "true" : "false",
                      analysis.queries_truncated ? "true" : "false",
                      analysis.http_truncated ? "true" : "false",
                      analysis.errors_truncated ? "true" : "false",
                      analysis.redis_truncated ? "true" : "false",
                      analysis.has_memory ? "true" : "false",
                      analysis.has_total_net_memory ? "true" : "false",
                      analysis.unclosed_frames,
                      analysis.mismatched_ends,
                      analysis.fiber_switches,
                      analysis.total_calls,
                      analysis.last_observed_ns,
                      analysis.unobserved_tail_ns,
                      analysis.query_analysis.total_queries,
                      analysis.query_analysis.async_queries,
                      analysis.query_analysis.total_query_ns,
                      analysis.query_analysis.query_wall_ns,
                      analysis.query_analysis.max_concurrency,
                      analysis.query_analysis.duplicate_queries,
                      analysis.query_analysis.n_plus_one_groups,
                      analysis.http_analysis.total_requests,
                      analysis.http_analysis.async_requests,
                      analysis.http_analysis.total_http_ns,
                      analysis.http_analysis.http_wall_ns,
                      analysis.http_analysis.max_concurrency,
                      analysis.http_analysis.total_upload_bytes,
                      analysis.http_analysis.total_download_bytes,
                      analysis.http_analysis.error_count,
                      analysis.http_analysis.repeated_groups,
                      analysis.error_analysis.total_errors,
                      analysis.error_analysis.exception_count,
                      analysis.error_analysis.uncaught_count,
                      analysis.error_analysis.caught_count,
                      analysis.error_analysis.php_error_count,
                      analysis.error_analysis.fatal_count,
                      analysis.error_analysis.warning_count,
                      analysis.error_analysis.deprecation_count,
                      analysis.error_analysis.notice_count,
                      analysis.error_analysis.suppressed_count,
                      analysis.error_analysis.repeated_groups,
                      analysis.redis_analysis.total_commands,
                      analysis.redis_analysis.total_redis_ns,
                      analysis.redis_analysis.error_count,
                      analysis.redis_analysis.hit_count,
                      analysis.redis_analysis.miss_count,
                      analysis.redis_analysis.read_count,
                      analysis.redis_analysis.write_count,
                      analysis.redis_analysis.pipeline_count,
                      analysis.redis_analysis.repeated_groups,
                      analysis.redis_analysis.slow_commands);
        out.append(buf);
        out.append(",\"redis_hit_rate_pct\":");
        if (analysis.redis_analysis.hit_rate_pct >= 0.0) {
            append_json_double(out, analysis.redis_analysis.hit_rate_pct);
        } else {
            out.append("null");
        }
        out.append(",\"total_net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_total_net_memory, analysis.total_net_memory_bytes);
        out.append(",\"has_alloc\":");
        out.append(analysis.has_alloc ? "true" : "false");
        out.append(",\"has_total_alloc\":");
        out.append(analysis.has_total_alloc ? "true" : "false");
        out.append(",\"total_alloc_bytes\":");
        append_json_u64_or_null(out, analysis.has_total_alloc, analysis.total_alloc_bytes);
        out.append(",\"total_alloc_count\":");
        append_json_u64_or_null(out, analysis.has_total_alloc, analysis.total_alloc_count);
        out.append(",\"total_freed_bytes\":");
        append_json_u64_or_null(
            out, analysis.has_total_alloc && analysis.has_total_net_memory, analysis.total_freed_bytes);
    }
    out.append("},\"symbols\":{");

    for (size_t i = 0; i < trace.symbols.size(); ++i) {
        const auto& sym = trace.symbols[i];
        if (i > 0) {
            out.push_back(',');
        }
        char idbuf[32];
        std::snprintf(idbuf, sizeof(idbuf), "\"%" PRIu32 "\":", sym.id);
        out.append(idbuf);
        out.append("{\"name\":\"");
        out.append(json_escape(sym.name));
        out.append("\",\"filename\":\"");
        out.append(json_escape(sym.filename));
        char tail[96];
        std::snprintf(tail, sizeof(tail), "\",\"line\":%" PRIu32 ",\"flags\":%u}", sym.line, sym.flags);
        out.append(tail);
    }

    out.append("},\"hotspots\":[");
    for (size_t i = 0; i < analysis.hotspots.size(); ++i) {
        const auto& hs = analysis.hotspots[i];
        const auto* sym = find_symbol(trace, hs.symbol_id);
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"symbol_id\":");
        out.append(std::to_string(hs.symbol_id));
        out.append(",\"name\":");
        append_json_string(out, sym != nullptr ? std::string_view(sym->name) : std::string_view{});
        out.append(",\"filename\":");
        append_json_string(out,
                           sym != nullptr ? std::string_view(sym->filename) : std::string_view{});
        out.append(",\"line\":");
        out.append(std::to_string(sym != nullptr ? sym->line : 0));
        out.append(",\"call_count\":");
        out.append(std::to_string(hs.call_count));
        out.append(",\"recursive_calls\":");
        out.append(std::to_string(hs.recursive_calls));
        out.append(",\"unwound_calls\":");
        out.append(std::to_string(hs.unwound_calls));
        out.append(",\"unclosed_calls\":");
        out.append(std::to_string(hs.unclosed_calls));
        out.append(",\"wall_ns\":");
        out.append(std::to_string(hs.wall_ns));
        out.append(",\"active_ns\":");
        out.append(std::to_string(hs.active_ns));
        out.append(",\"suspended_ns\":");
        out.append(std::to_string(hs.suspended_ns));
        out.append(",\"unobserved_ns\":");
        out.append(std::to_string(hs.unobserved_ns));
        out.append(",\"observed_self_ns\":");
        out.append(std::to_string(hs.observed_self_ns));
        out.append(",\"max_wall_ns\":");
        out.append(std::to_string(hs.max_wall_ns));
        out.append(",\"net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.net_memory_bytes);
        out.append(",\"self_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.self_memory_bytes);
        out.append(",\"max_net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.max_net_memory_bytes);
        out.append(",\"min_net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.min_net_memory_bytes);
        out.append(",\"alloc_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc, hs.alloc_bytes);
        out.append(",\"self_alloc_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc, hs.self_alloc_bytes);
        out.append(",\"alloc_count\":");
        append_json_u64_or_null(out, analysis.has_alloc, hs.alloc_count);
        out.append(",\"self_alloc_count\":");
        append_json_u64_or_null(out, analysis.has_alloc, hs.self_alloc_count);
        out.append(",\"freed_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc && analysis.has_memory, hs.freed_bytes);
        out.append(",\"self_freed_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc && analysis.has_memory, hs.self_freed_bytes);
        out.append(",\"max_alloc_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc, hs.max_alloc_bytes);
        out.append(",\"incomplete\":");
        out.append(hs.incomplete ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"root_nodes\":[");
    for (size_t i = 0; i < analysis.root_nodes.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out.append(std::to_string(analysis.root_nodes[i]));
    }

    out.append("],\"nodes\":[");
    for (size_t i = 0; i < analysis.nodes.size(); ++i) {
        const auto& node = analysis.nodes[i];
        if (i > 0) {
            out.push_back(',');
        }
        char buf[512];
        std::snprintf(
            buf,
            sizeof(buf),
            "{\"id\":%" PRIu32 ",\"parent_id\":%" PRId64 ",\"symbol_id\":%" PRIu32
            ",\"fiber_id\":%" PRIu32 ",\"depth\":%u,\"flags\":%u,\"recursive\":%s"
            ",\"unclosed\":%s,\"start_ns\":%" PRIu64 ",\"end_ns\":%" PRIu64
            ",\"wall_ns\":%" PRIu64 ",\"active_ns\":%" PRIu64 ",\"suspended_ns\":%" PRIu64
            ",\"unobserved_ns\":%" PRIu64 ",\"observed_self_ns\":%" PRIu64,
            node.node_id,
            node.parent_id == inspector::kNoParent ? int64_t{-1}
                                                   : static_cast<int64_t>(node.parent_id),
            node.symbol_id,
            node.fiber_id,
            static_cast<unsigned>(node.depth),
            static_cast<unsigned>(node.flags),
            node.recursive ? "true" : "false",
            node.unclosed ? "true" : "false",
            node.start_ns,
            node.end_ns,
            node.wall_ns,
            node.active_ns,
            node.suspended_ns,
            node.unobserved_ns,
            node.observed_self_ns);
        out.append(buf);
        out.append(",\"net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, node.net_memory_bytes);
        out.append(",\"self_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, node.self_memory_bytes);
        out.append(",\"alloc_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc, node.alloc_bytes);
        out.append(",\"self_alloc_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc, node.self_alloc_bytes);
        out.append(",\"alloc_count\":");
        append_json_u64_or_null(out, analysis.has_alloc, node.alloc_count);
        out.append(",\"self_alloc_count\":");
        append_json_u64_or_null(out, analysis.has_alloc, node.self_alloc_count);
        out.append(",\"freed_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc && analysis.has_memory, node.freed_bytes);
        out.append(",\"self_freed_bytes\":");
        append_json_u64_or_null(out, analysis.has_alloc && analysis.has_memory, node.self_freed_bytes);
        out.append(",\"children\":[");
        for (size_t c = 0; c < node.children.size(); ++c) {
            if (c > 0) {
                out.push_back(',');
            }
            out.append(std::to_string(node.children[c]));
        }
        out.append("]}");
    }

    out.append("],\"queries\":[");
    for (size_t i = 0; i < trace.queries.size(); ++i) {
        const auto& q = trace.queries[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"driver\":");
        append_json_string(out, inspector::query_driver_str(q.flags));
        out.append(",\"op\":");
        append_json_string(out, inspector::query_op_str(q.op));
        out.append(",\"sql\":");
        append_json_string(out, q.sql);
        out.append(",\"fingerprint\":");
        append_json_string(out, inspector::fingerprint_sql(q.sql));
        out.append(",\"origin_file\":");
        append_json_string(out, q.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(q.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, q.origin_func);
        out.append(",\"start_ns\":");
        out.append(std::to_string(q.start_ns));
        out.append(",\"duration_ns\":");
        out.append(std::to_string(q.duration_ns));
        out.append(",\"error\":");
        out.append((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0 ? "true"
                                                                                       : "false");
        out.append(",\"async\":");
        out.append((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Async)) != 0 ? "true"
                                                                                       : "false");
        out.push_back('}');
    }

    out.append("],\"query_groups\":[");
    for (size_t i = 0; i < analysis.query_analysis.groups.size(); ++i) {
        const auto& g = analysis.query_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"driver\":");
        append_json_string(
            out, inspector::query_group_driver_str(g.has_pdo, g.has_mysqli, g.has_pgsql));
        out.append(",\"fingerprint\":");
        append_json_string(out, g.fingerprint);
        out.append(",\"sample_sql\":");
        append_json_string(out, g.sample_sql);
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"async_count\":");
        out.append(std::to_string(g.async_count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(g.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(g.max_ns));
        out.append(",\"error_count\":");
        out.append(std::to_string(g.error_count));
        out.append(",\"is_duplicate\":");
        out.append(g.is_duplicate ? "true" : "false");
        out.append(",\"is_n_plus_one\":");
        out.append(g.is_n_plus_one ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"http_requests\":[");
    for (size_t i = 0; i < trace.http_requests.size(); ++i) {
        const auto& h = trace.http_requests[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, h.method);
        out.append(",\"host\":");
        append_json_string(out, h.host);
        out.append(",\"path\":");
        append_json_string(out, h.path);
        out.append(",\"status_code\":");
        out.append(std::to_string(h.status_code));
        out.append(",\"curl_errno\":");
        out.append(std::to_string(h.curl_errno));
        out.append(",\"redirect_count\":");
        out.append(std::to_string(h.redirect_count));
        out.append(",\"start_ns\":");
        out.append(std::to_string(h.start_ns));
        out.append(",\"duration_ns\":");
        out.append(std::to_string(h.duration_ns));
        out.append(",\"dns_ns\":");
        out.append(std::to_string(h.dns_ns));
        out.append(",\"connect_ns\":");
        out.append(std::to_string(h.connect_ns));
        out.append(",\"tls_ns\":");
        out.append(std::to_string(h.tls_ns));
        out.append(",\"ttfb_ns\":");
        out.append(std::to_string(h.ttfb_ns));
        out.append(",\"download_ns\":");
        out.append(std::to_string(h.download_ns));
        out.append(",\"upload_bytes\":");
        out.append(std::to_string(h.upload_bytes));
        out.append(",\"download_bytes\":");
        out.append(std::to_string(h.download_bytes));
        out.append(",\"origin_file\":");
        append_json_string(out, h.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(h.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, h.origin_func);
        out.append(",\"error\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0 ? "true" : "false");
        out.append(",\"handle_reused\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::HandleReused)) != 0 ? "true" : "false");
        out.append(",\"connection_reused\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::ConnectionReused)) != 0 ? "true" : "false");
        out.append(",\"async\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0 ? "true" : "false");
        out.append(",\"child_span_id\":");
        append_json_string(out, inspector::format_span_id(h.child_span_id));
        out.push_back('}');
    }

    out.append("],\"http_groups\":[");
    for (size_t i = 0; i < analysis.http_analysis.groups.size(); ++i) {
        const auto& g = analysis.http_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, g.method);
        out.append(",\"host\":");
        append_json_string(out, g.host);
        out.append(",\"endpoint\":");
        append_json_string(out, g.endpoint);
        out.append(",\"sample_path\":");
        append_json_string(out, g.sample_path);
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(g.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(g.max_ns));
        out.append(",\"total_upload_bytes\":");
        out.append(std::to_string(g.total_upload_bytes));
        out.append(",\"total_download_bytes\":");
        out.append(std::to_string(g.total_download_bytes));
        out.append(",\"error_count\":");
        out.append(std::to_string(g.error_count));
        out.append(",\"is_repeated\":");
        out.append(g.is_repeated ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"errors\":[");
    for (size_t i = 0; i < trace.errors.size(); ++i) {
        const auto& e = trace.errors[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"kind\":");
        append_json_string(out, inspector::error_kind_str(e.kind));
        out.append(",\"severity\":");
        append_json_string(out, inspector::error_severity_str(e.severity));
        out.append(",\"type\":");
        append_json_string(out, e.type_name);
        out.append(",\"message\":");
        append_json_string(out, e.message);
        out.append(",\"code\":");
        out.append(std::to_string(e.code));
        out.append(",\"file\":");
        append_json_string(out, e.file);
        out.append(",\"line\":");
        out.append(std::to_string(e.line));
        out.append(",\"origin_file\":");
        append_json_string(out, e.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(e.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, e.origin_func);
        out.append(",\"stack_trace\":");
        append_json_string(out, e.stack_trace);
        out.append(",\"timestamp_ns\":");
        out.append(std::to_string(e.timestamp_ns));
        out.append(",\"fiber_id\":");
        out.append(std::to_string(e.fiber_id));
        out.append(",\"rethrow_count\":");
        out.append(std::to_string(e.rethrow_count));
        out.append(",\"uncaught\":");
        out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Uncaught)) != 0 ? "true"
                                                                                          : "false");
        out.append(",\"suppressed\":");
        out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Suppressed)) != 0
                       ? "true"
                       : "false");
        out.append(",\"in_vendor\":");
        out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::InVendor)) != 0 ? "true"
                                                                                          : "false");
        out.push_back('}');
    }

    out.append("],\"error_groups\":[");
    for (size_t i = 0; i < analysis.error_analysis.groups.size(); ++i) {
        const auto& g = analysis.error_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"kind\":");
        append_json_string(out, inspector::error_kind_str(g.kind));
        out.append(",\"severity\":");
        append_json_string(out, inspector::error_severity_str(g.severity));
        out.append(",\"type\":");
        append_json_string(out, g.type_name);
        out.append(",\"sample_message\":");
        append_json_string(out, g.sample_message);
        out.append(",\"file\":");
        append_json_string(out, g.file);
        out.append(",\"line\":");
        out.append(std::to_string(g.line));
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"uncaught_count\":");
        out.append(std::to_string(g.uncaught_count));
        out.append(",\"suppressed_count\":");
        out.append(std::to_string(g.suppressed_count));
        out.append(",\"first_timestamp_ns\":");
        out.append(std::to_string(g.first_timestamp_ns));
        out.append(",\"last_timestamp_ns\":");
        out.append(std::to_string(g.last_timestamp_ns));
        out.append(",\"is_repeated\":");
        out.append(g.is_repeated ? "true" : "false");
        out.append(",\"error_indices\":[");
        for (size_t k = 0; k < g.error_indices.size(); ++k) {
            if (k > 0) out.push_back(',');
            out.append(std::to_string(g.error_indices[k]));
        }
        out.append("]}");
    }

    out.append("],\"redis_commands\":[");
    for (size_t i = 0; i < trace.redis_commands.size(); ++i) {
        const auto& r = trace.redis_commands[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"client\":");
        append_json_string(out, inspector::redis_client_str(r.client));
        out.append(",\"command\":");
        append_json_string(out, r.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, r.key_pattern);
        out.append(",\"host\":");
        append_json_string(out, r.host);
        out.append(",\"db_index\":");
        out.append(std::to_string(r.db_index));
        out.append(",\"key_count\":");
        out.append(std::to_string(r.key_count));
        out.append(",\"batch_size\":");
        out.append(std::to_string(r.batch_size));
        out.append(",\"start_ns\":");
        out.append(std::to_string(r.start_ns));
        out.append(",\"duration_ns\":");
        out.append(std::to_string(r.duration_ns));
        out.append(",\"fiber_id\":");
        out.append(std::to_string(r.fiber_id));
        out.append(",\"origin_file\":");
        append_json_string(out, r.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(r.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, r.origin_func);
        out.append(",\"error\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Error)) != 0 ? "true" : "false");
        out.append(",\"pipeline\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Pipeline)) != 0 ? "true" : "false");
        out.append(",\"hit\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Hit)) != 0 ? "true" : "false");
        out.append(",\"miss\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Miss)) != 0 ? "true" : "false");
        out.append(",\"read\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Read)) != 0 ? "true" : "false");
        out.append(",\"write\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Write)) != 0 ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"redis_groups\":[");
    for (size_t i = 0; i < analysis.redis_analysis.groups.size(); ++i) {
        const auto& g = analysis.redis_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"client\":");
        append_json_string(out, inspector::redis_client_str(g.client));
        out.append(",\"command\":");
        append_json_string(out, g.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, g.key_pattern);
        out.append(",\"host\":");
        append_json_string(out, g.host);
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(g.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(g.max_ns));
        out.append(",\"error_count\":");
        out.append(std::to_string(g.error_count));
        out.append(",\"hit_count\":");
        out.append(std::to_string(g.hit_count));
        out.append(",\"miss_count\":");
        out.append(std::to_string(g.miss_count));
        out.append(",\"pipeline_count\":");
        out.append(std::to_string(g.pipeline_count));
        out.append(",\"is_repeated\":");
        out.append(g.is_repeated ? "true" : "false");
        out.append(",\"is_slow\":");
        out.append(g.is_slow ? "true" : "false");
        out.append(",\"is_dangerous\":");
        out.append(g.is_dangerous ? "true" : "false");
        out.append(",\"redis_indices\":[");
        for (size_t k = 0; k < g.redis_indices.size(); ++k) {
            if (k > 0) out.push_back(',');
            out.append(std::to_string(g.redis_indices[k]));
        }
        out.append("]}");
    }

    out.append("]}");
    return out;
}

std::string build_chrome_trace_json(const inspector::TraceData& trace,
                                    const inspector::AnalysisResult& analysis) {
    std::string out;
    out.reserve(256 + (analysis.nodes.size() + trace.queries.size()) * 180);
    out.append("{\"traceEvents\":[\n");
    bool need_comma = false;
    auto emit_sep = [&]() {
        if (need_comma) {
            out.append(",\n");
        }
        need_comma = true;
    };

    for (size_t i = 0; i < analysis.nodes.size(); ++i) {
        const auto& node = analysis.nodes[i];
        const auto* sym = find_symbol(trace, node.symbol_id);
        const std::string_view name =
            (sym != nullptr) ? std::string_view(sym->name) : std::string_view("<unknown>");
        const std::string_view file =
            (sym != nullptr) ? std::string_view(sym->filename) : std::string_view{};
        const uint32_t line = (sym != nullptr) ? sym->line : 0;

        emit_sep();
        out.append("  {\"name\":");
        append_json_string(out, name);
        out.append(",\"cat\":\"php\",\"ph\":\"X\",\"ts\":");
        append_json_double(out, static_cast<double>(node.start_ns) / 1'000.0);
        out.append(",\"dur\":");
        append_json_double(out, static_cast<double>(node.wall_ns) / 1'000.0);
        out.append(",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(node.fiber_id));
        out.append(",\"args\":{\"file\":");
        append_json_string(out, file);
        out.append(",\"line\":");
        out.append(std::to_string(line));
        out.append(",\"active_us\":");
        append_json_double(out, static_cast<double>(node.active_ns) / 1'000.0);
        out.append(",\"suspended_us\":");
        append_json_double(out, static_cast<double>(node.suspended_ns) / 1'000.0);
        out.append(",\"unobserved_us\":");
        append_json_double(out, static_cast<double>(node.unobserved_ns) / 1'000.0);
        out.append(",\"self_us\":");
        append_json_double(out, static_cast<double>(node.observed_self_ns) / 1'000.0);
        if (analysis.has_memory) {
            out.append(",\"net_mem_b\":");
            out.append(std::to_string(node.net_memory_bytes));
            out.append(",\"self_mem_b\":");
            out.append(std::to_string(node.self_memory_bytes));
        }
        if (analysis.has_alloc) {
            out.append(",\"alloc_b\":");
            out.append(std::to_string(node.alloc_bytes));
            out.append(",\"self_alloc_b\":");
            out.append(std::to_string(node.self_alloc_bytes));
            out.append(",\"alloc_cnt\":");
            out.append(std::to_string(node.alloc_count));
            out.append(",\"self_alloc_cnt\":");
            out.append(std::to_string(node.self_alloc_count));
            if (analysis.has_memory) {
                out.append(",\"freed_b\":");
                out.append(std::to_string(node.freed_bytes));
            }
        }
        out.append("}}");
    }

    if (!trace.queries.empty()) {
        constexpr uint32_t kSqlTid = 999999U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kSqlTid));
        out.append(",\"args\":{\"name\":\"SQL Queries\"}}");

        for (const auto& q : trace.queries) {
            emit_sep();
            out.append("  {\"name\":");
            append_json_string(out, q.sql.size() > 80 ? std::string_view(q.sql).substr(0, 80)
                                                      : std::string_view(q.sql));
            out.append(",\"cat\":\"sql\",\"ph\":\"X\",\"ts\":");
            append_json_double(out, static_cast<double>(q.start_ns) / 1'000.0);
            out.append(",\"dur\":");
            append_json_double(out, static_cast<double>(q.duration_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kSqlTid));
            out.append(",\"args\":{\"driver\":");
            append_json_string(out, inspector::query_driver_str(q.flags));
            out.append(",\"op\":");
            append_json_string(out, inspector::query_op_str(q.op));
            out.append(",\"sql\":");
            append_json_string(out, q.sql);
            out.append(",\"origin_file\":");
            append_json_string(out, q.origin_file);
            out.append(",\"origin_line\":");
            out.append(std::to_string(q.origin_line));
            out.append(",\"origin_func\":");
            append_json_string(out, q.origin_func);
            out.append(",\"error\":");
            out.append((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0
                           ? "true"
                           : "false");
            out.append(",\"async\":");
            out.append((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Async)) != 0
                           ? "true"
                           : "false");
            out.append("}}");
        }
    }

    if (!trace.http_requests.empty()) {
        constexpr uint32_t kHttpTid = 999998U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kHttpTid));
        out.append(",\"args\":{\"name\":\"HTTP Outbound\"}}");

        for (const auto& h : trace.http_requests) {
            emit_sep();
            std::string label = h.method + " " + h.host + h.path;
            if (label.size() > 96) {
                label.resize(96);
            }
            out.append("  {\"name\":");
            append_json_string(out, label);
            out.append(",\"cat\":\"http\",\"ph\":\"X\",\"ts\":");
            append_json_double(out, static_cast<double>(h.start_ns) / 1'000.0);
            out.append(",\"dur\":");
            append_json_double(out, static_cast<double>(h.duration_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kHttpTid));
            out.append(",\"args\":{\"method\":");
            append_json_string(out, h.method);
            out.append(",\"host\":");
            append_json_string(out, h.host);
            out.append(",\"path\":");
            append_json_string(out, h.path);
            out.append(",\"status_code\":");
            out.append(std::to_string(h.status_code));
            out.append(",\"curl_errno\":");
            out.append(std::to_string(h.curl_errno));
            out.append(",\"dns_us\":");
            append_json_double(out, static_cast<double>(h.dns_ns) / 1'000.0);
            out.append(",\"connect_us\":");
            append_json_double(out, static_cast<double>(h.connect_ns) / 1'000.0);
            out.append(",\"tls_us\":");
            append_json_double(out, static_cast<double>(h.tls_ns) / 1'000.0);
            out.append(",\"ttfb_us\":");
            append_json_double(out, static_cast<double>(h.ttfb_ns) / 1'000.0);
            out.append(",\"download_us\":");
            append_json_double(out, static_cast<double>(h.download_ns) / 1'000.0);
            out.append(",\"origin_file\":");
            append_json_string(out, h.origin_file);
            out.append(",\"origin_line\":");
            out.append(std::to_string(h.origin_line));
            out.append(",\"origin_func\":");
            append_json_string(out, h.origin_func);
            out.append(",\"error\":");
            out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0
                           ? "true"
                           : "false");
            out.append(",\"async\":");
            out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0
                           ? "true"
                           : "false");
            out.append("}}");
        }
    }

    if (!trace.errors.empty()) {
        constexpr uint32_t kErrTid = 999997U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kErrTid));
        out.append(",\"args\":{\"name\":\"Errors & Exceptions\"}}");

        for (const auto& e : trace.errors) {
            emit_sep();
            out.append("  {\"name\":");
            append_json_string(out, e.type_name);
            out.append(",\"cat\":\"error\",\"ph\":\"i\",\"s\":\"t\",\"ts\":");
            append_json_double(out, static_cast<double>(e.timestamp_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kErrTid));
            out.append(",\"args\":{\"kind\":");
            append_json_string(out, inspector::error_kind_str(e.kind));
            out.append(",\"severity\":");
            append_json_string(out, inspector::error_severity_str(e.severity));
            out.append(",\"message\":");
            append_json_string(out, e.message);
            out.append(",\"file\":");
            append_json_string(out, !e.origin_file.empty() ? e.origin_file : e.file);
            out.append(",\"line\":");
            out.append(std::to_string(!e.origin_file.empty() ? e.origin_line : e.line));
            out.append(",\"func\":");
            append_json_string(out, e.origin_func);
            out.append(",\"uncaught\":");
            out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Uncaught)) != 0
                           ? "true"
                           : "false");
            out.append(",\"suppressed\":");
            out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Suppressed)) != 0
                           ? "true"
                           : "false");
            out.append("}}");
        }
    }

    if (!trace.redis_commands.empty()) {
        constexpr uint32_t kRedisTid = 999996U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kRedisTid));
        out.append(",\"args\":{\"name\":\"Redis\"}}");

        for (const auto& r : trace.redis_commands) {
            emit_sep();
            std::string label = r.command;
            if (!r.key_pattern.empty()) {
                label.push_back(' ');
                label.append(r.key_pattern);
            }
            if (label.size() > 96) label.resize(96);
            out.append("  {\"name\":");
            append_json_string(out, label);
            out.append(",\"cat\":\"redis\",\"ph\":\"X\",\"ts\":");
            append_json_double(out, static_cast<double>(r.start_ns) / 1'000.0);
            out.append(",\"dur\":");
            append_json_double(out, static_cast<double>(r.duration_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kRedisTid));
            out.append(",\"args\":{\"client\":");
            append_json_string(out, inspector::redis_client_str(r.client));
            out.append(",\"command\":");
            append_json_string(out, r.command);
            out.append(",\"key_pattern\":");
            append_json_string(out, r.key_pattern);
            out.append(",\"host\":");
            append_json_string(out, r.host);
            out.append(",\"db_index\":");
            out.append(std::to_string(r.db_index));
            out.append(",\"key_count\":");
            out.append(std::to_string(r.key_count));
            out.append(",\"batch_size\":");
            out.append(std::to_string(r.batch_size));
            out.append(",\"origin_file\":");
            append_json_string(out, r.origin_file);
            out.append(",\"origin_line\":");
            out.append(std::to_string(r.origin_line));
            out.append(",\"origin_func\":");
            append_json_string(out, r.origin_func);
            out.append(",\"error\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Error)) != 0 ? "true" : "false");
            out.append(",\"hit\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Hit)) != 0 ? "true" : "false");
            out.append(",\"miss\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Miss)) != 0 ? "true" : "false");
            out.append(",\"pipeline\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Pipeline)) != 0 ? "true" : "false");
            out.append("}}");
        }
    }

    if (need_comma) {
        out.push_back('\n');
    }
    out.append("]}\n");
    return out;
}

std::string build_compare_json(const StoredTraceSummary& base_summary,
                               const StoredTraceSummary& target_summary,
                               const inspector::CompareResult& cmp) {
    std::string out;
    out.reserve(2048 + cmp.functions.size() * 180 + cmp.queries.size() * 200);

    out.append("{\"base\":");
    out.append(summary_to_json(base_summary));
    out.append(",\"target\":");
    out.append(summary_to_json(target_summary));

    out.append(",\"meta\":{\"base_incomplete\":");
    out.append(cmp.base_incomplete ? "true" : "false");
    out.append(",\"target_incomplete\":");
    out.append(cmp.target_incomplete ? "true" : "false");
    out.append(",\"base_queries_truncated\":");
    out.append(cmp.base_queries_truncated ? "true" : "false");
    out.append(",\"target_queries_truncated\":");
    out.append(cmp.target_queries_truncated ? "true" : "false");
    out.append(",\"base_http_truncated\":");
    out.append(cmp.base_http_truncated ? "true" : "false");
    out.append(",\"target_http_truncated\":");
    out.append(cmp.target_http_truncated ? "true" : "false");
    out.append(",\"base_errors_truncated\":");
    out.append(cmp.base_errors_truncated ? "true" : "false");
    out.append(",\"target_errors_truncated\":");
    out.append(cmp.target_errors_truncated ? "true" : "false");
    out.append(",\"base_has_error_capture\":");
    out.append(cmp.base_has_error_capture ? "true" : "false");
    out.append(",\"target_has_error_capture\":");
    out.append(cmp.target_has_error_capture ? "true" : "false");
    out.append(",\"errors_comparable\":");
    out.append(cmp.errors_comparable ? "true" : "false");
    out.append(",\"base_redis_truncated\":");
    out.append(cmp.base_redis_truncated ? "true" : "false");
    out.append(",\"target_redis_truncated\":");
    out.append(cmp.target_redis_truncated ? "true" : "false");
    out.append(",\"base_has_redis_capture\":");
    out.append(cmp.base_has_redis_capture ? "true" : "false");
    out.append(",\"target_has_redis_capture\":");
    out.append(cmp.target_has_redis_capture ? "true" : "false");
    out.append(",\"redis_comparable\":");
    out.append(cmp.redis_comparable ? "true" : "false");
    out.append(",\"base_has_memory\":");
    out.append(cmp.base_has_memory ? "true" : "false");
    out.append(",\"target_has_memory\":");
    out.append(cmp.target_has_memory ? "true" : "false");
    out.append(",\"memory_comparable\":");
    out.append(cmp.memory_comparable ? "true" : "false");
    out.append(",\"base_has_total_net_memory\":");
    out.append(cmp.base_has_total_net_memory ? "true" : "false");
    out.append(",\"target_has_total_net_memory\":");
    out.append(cmp.target_has_total_net_memory ? "true" : "false");
    out.append(",\"total_net_memory_comparable\":");
    out.append(cmp.total_net_memory_comparable ? "true" : "false");
    out.append(",\"base_net_memory_bytes\":");
    append_json_i64_or_null(out, cmp.base_has_total_net_memory, cmp.base_net_memory_bytes);
    out.append(",\"target_net_memory_bytes\":");
    append_json_i64_or_null(out, cmp.target_has_total_net_memory, cmp.target_net_memory_bytes);
    out.append(",\"base_has_alloc\":");
    out.append(cmp.base_has_alloc ? "true" : "false");
    out.append(",\"target_has_alloc\":");
    out.append(cmp.target_has_alloc ? "true" : "false");
    out.append(",\"alloc_comparable\":");
    out.append(cmp.alloc_comparable ? "true" : "false");
    out.append(",\"base_has_total_alloc\":");
    out.append(cmp.base_has_total_alloc ? "true" : "false");
    out.append(",\"target_has_total_alloc\":");
    out.append(cmp.target_has_total_alloc ? "true" : "false");
    out.append(",\"total_alloc_comparable\":");
    out.append(cmp.total_alloc_comparable ? "true" : "false");
    out.append(",\"base_alloc_bytes\":");
    append_json_u64_or_null(out, cmp.base_has_total_alloc, cmp.base_alloc_bytes);
    out.append(",\"target_alloc_bytes\":");
    append_json_u64_or_null(out, cmp.target_has_total_alloc, cmp.target_alloc_bytes);
    out.append(",\"base_alloc_count\":");
    append_json_u64_or_null(out, cmp.base_has_total_alloc, cmp.base_alloc_count);
    out.append(",\"target_alloc_count\":");
    append_json_u64_or_null(out, cmp.target_has_total_alloc, cmp.target_alloc_count);
    out.append(",\"base_freed_bytes\":");
    append_json_u64_or_null(
        out, cmp.base_has_total_alloc && cmp.base_has_total_net_memory, cmp.base_freed_bytes);
    out.append(",\"target_freed_bytes\":");
    append_json_u64_or_null(
        out, cmp.target_has_total_alloc && cmp.target_has_total_net_memory, cmp.target_freed_bytes);
    out.append(",\"mode_mismatch\":");
    out.append(cmp.mode_mismatch ? "true" : "false");
    out.append(",\"base_mode\":");
    append_json_string(out, mode_str(cmp.base_mode));
    out.append(",\"target_mode\":");
    append_json_string(out, mode_str(cmp.target_mode));

    out.append("},\"errors_comparable\":");
    out.append(cmp.errors_comparable ? "true" : "false");
    out.append(",\"redis_comparable\":");
    out.append(cmp.redis_comparable ? "true" : "false");
    out.append(",\"deltas\":{\"duration_ns\":");
    out.append(std::to_string(cmp.delta_duration_ns));
    out.append(",\"peak_memory_bytes\":");
    out.append(std::to_string(cmp.delta_peak_memory_bytes));
    out.append(",\"net_memory_bytes\":");
    append_json_i64_or_null(out, cmp.total_net_memory_comparable, cmp.delta_net_memory_bytes);
    out.append(",\"alloc_bytes\":");
    append_json_i64_or_null(out, cmp.total_alloc_comparable, cmp.delta_alloc_bytes);
    out.append(",\"alloc_count\":");
    append_json_i64_or_null(out, cmp.total_alloc_comparable, cmp.delta_alloc_count);
    out.append(",\"freed_bytes\":");
    append_json_i64_or_null(
        out, cmp.total_alloc_comparable && cmp.total_net_memory_comparable, cmp.delta_freed_bytes);
    out.append(",\"total_calls\":");
    out.append(std::to_string(cmp.delta_total_calls));
    out.append(",\"total_queries\":");
    out.append(std::to_string(cmp.delta_total_queries));
    out.append(",\"total_query_ns\":");
    out.append(std::to_string(cmp.delta_total_query_ns));
    out.append(",\"query_wall_ns\":");
    out.append(std::to_string(cmp.delta_query_wall_ns));
    out.append(",\"duplicate_queries\":");
    out.append(std::to_string(cmp.delta_duplicate_queries));
    out.append(",\"n_plus_one_groups\":");
    out.append(std::to_string(cmp.delta_n_plus_one_groups));
    out.append(",\"query_errors\":");
    out.append(std::to_string(cmp.delta_query_errors));
    out.append(",\"total_http_requests\":");
    out.append(std::to_string(cmp.delta_total_http_requests));
    out.append(",\"total_http_ns\":");
    out.append(std::to_string(cmp.delta_total_http_ns));
    out.append(",\"http_wall_ns\":");
    out.append(std::to_string(cmp.delta_http_wall_ns));
    out.append(",\"http_errors\":");
    out.append(std::to_string(cmp.delta_http_errors));
    out.append(",\"repeated_http_groups\":");
    out.append(std::to_string(cmp.delta_repeated_http_groups));
    out.append(",\"total_errors\":");
    append_json_i64_or_null(out, cmp.errors_comparable, cmp.delta_total_errors);
    out.append(",\"uncaught_errors\":");
    append_json_i64_or_null(out, cmp.errors_comparable, cmp.delta_uncaught_errors);
    out.append(",\"warnings\":");
    append_json_i64_or_null(out, cmp.errors_comparable, cmp.delta_warnings);
    out.append(",\"total_redis\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_total_redis);
    out.append(",\"total_redis_ns\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_total_redis_ns);
    out.append(",\"redis_errors\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_redis_errors);
    out.append(",\"repeated_redis_groups\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_repeated_redis_groups);

    out.append("},\"counts\":{\"regressed_functions\":");
    out.append(std::to_string(cmp.regressed_functions));
    out.append(",\"improved_functions\":");
    out.append(std::to_string(cmp.improved_functions));
    out.append(",\"added_functions\":");
    out.append(std::to_string(cmp.added_functions));
    out.append(",\"removed_functions\":");
    out.append(std::to_string(cmp.removed_functions));
    out.append(",\"incomplete_functions\":");
    out.append(std::to_string(cmp.incomplete_functions));
    out.append(",\"fixed_n_plus_one\":");
    out.append(std::to_string(cmp.fixed_n_plus_one));
    out.append(",\"new_n_plus_one\":");
    out.append(std::to_string(cmp.new_n_plus_one));
    out.append(",\"incomplete_queries\":");
    out.append(std::to_string(cmp.incomplete_queries));
    out.append(",\"fixed_repeated_http\":");
    out.append(std::to_string(cmp.fixed_repeated_http));
    out.append(",\"new_repeated_http\":");
    out.append(std::to_string(cmp.new_repeated_http));
    out.append(",\"incomplete_http\":");
    out.append(std::to_string(cmp.incomplete_http));
    out.append(",\"fixed_errors\":");
    out.append(std::to_string(cmp.fixed_errors));
    out.append(",\"new_errors\":");
    out.append(std::to_string(cmp.new_errors));
    out.append(",\"incomplete_errors\":");
    out.append(std::to_string(cmp.incomplete_errors));
    out.append(",\"fixed_repeated_redis\":");
    out.append(std::to_string(cmp.fixed_repeated_redis));
    out.append(",\"new_repeated_redis\":");
    out.append(std::to_string(cmp.new_repeated_redis));
    out.append(",\"incomplete_redis\":");
    out.append(std::to_string(cmp.incomplete_redis));

    out.append("},\"functions\":[");
    for (size_t i = 0; i < cmp.functions.size(); ++i) {
        const auto& fn = cmp.functions[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"name\":");
        append_json_string(out, fn.name);
        out.append(",\"filename\":");
        append_json_string(out, fn.filename);
        out.append(",\"line\":");
        out.append(std::to_string(fn.line));
        out.append(",\"base_calls\":");
        out.append(std::to_string(fn.base_calls));
        out.append(",\"target_calls\":");
        out.append(std::to_string(fn.target_calls));
        out.append(",\"delta_calls\":");
        out.append(std::to_string(fn.delta_calls));
        out.append(",\"base_wall_ns\":");
        out.append(std::to_string(fn.base_wall_ns));
        out.append(",\"target_wall_ns\":");
        out.append(std::to_string(fn.target_wall_ns));
        out.append(",\"delta_wall_ns\":");
        out.append(std::to_string(fn.delta_wall_ns));
        out.append(",\"base_self_ns\":");
        out.append(std::to_string(fn.base_self_ns));
        out.append(",\"target_self_ns\":");
        out.append(std::to_string(fn.target_self_ns));
        out.append(",\"delta_self_ns\":");
        out.append(std::to_string(fn.delta_self_ns));
        out.append(",\"has_memory\":");
        out.append(fn.has_memory ? "true" : "false");
        out.append(",\"base_net_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.base_net_memory_bytes);
        out.append(",\"target_net_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.target_net_memory_bytes);
        out.append(",\"delta_net_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.delta_net_memory_bytes);
        out.append(",\"base_self_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.base_self_memory_bytes);
        out.append(",\"target_self_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.target_self_memory_bytes);
        out.append(",\"delta_self_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.delta_self_memory_bytes);
        out.append(",\"has_alloc\":");
        out.append(fn.has_alloc ? "true" : "false");
        out.append(",\"base_alloc_bytes\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.base_alloc_bytes);
        out.append(",\"target_alloc_bytes\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.target_alloc_bytes);
        out.append(",\"delta_alloc_bytes\":");
        append_json_i64_or_null(out, fn.has_alloc, fn.delta_alloc_bytes);
        out.append(",\"base_self_alloc_bytes\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.base_self_alloc_bytes);
        out.append(",\"target_self_alloc_bytes\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.target_self_alloc_bytes);
        out.append(",\"delta_self_alloc_bytes\":");
        append_json_i64_or_null(out, fn.has_alloc, fn.delta_self_alloc_bytes);
        out.append(",\"base_alloc_count\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.base_alloc_count);
        out.append(",\"target_alloc_count\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.target_alloc_count);
        out.append(",\"delta_alloc_count\":");
        append_json_i64_or_null(out, fn.has_alloc, fn.delta_alloc_count);
        out.append(",\"base_self_alloc_count\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.base_self_alloc_count);
        out.append(",\"target_self_alloc_count\":");
        append_json_u64_or_null(out, fn.has_alloc, fn.target_self_alloc_count);
        out.append(",\"delta_self_alloc_count\":");
        append_json_i64_or_null(out, fn.has_alloc, fn.delta_self_alloc_count);
        out.append(",\"base_incomplete\":");
        out.append(fn.base_incomplete ? "true" : "false");
        out.append(",\"target_incomplete\":");
        out.append(fn.target_incomplete ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(fn.status));
        out.push_back('}');
    }

    out.append("],\"queries\":[");
    for (size_t i = 0; i < cmp.queries.size(); ++i) {
        const auto& q = cmp.queries[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"driver\":");
        append_json_string(out, q.driver.empty() ? std::string_view("pdo") : std::string_view(q.driver));
        out.append(",\"fingerprint\":");
        append_json_string(out, q.fingerprint);
        out.append(",\"origin_file\":");
        append_json_string(out, q.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(q.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, q.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(q.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(q.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(q.delta_count));
        out.append(",\"base_total_ns\":");
        out.append(std::to_string(q.base_total_ns));
        out.append(",\"target_total_ns\":");
        out.append(std::to_string(q.target_total_ns));
        out.append(",\"delta_total_ns\":");
        out.append(std::to_string(q.delta_total_ns));
        out.append(",\"base_errors\":");
        out.append(std::to_string(q.base_errors));
        out.append(",\"target_errors\":");
        out.append(std::to_string(q.target_errors));
        out.append(",\"delta_errors\":");
        out.append(std::to_string(q.delta_errors));
        out.append(",\"base_n_plus_one\":");
        out.append(q.base_n_plus_one ? "true" : "false");
        out.append(",\"target_n_plus_one\":");
        out.append(q.target_n_plus_one ? "true" : "false");
        out.append(",\"n_plus_one_fixed\":");
        out.append(q.n_plus_one_fixed ? "true" : "false");
        out.append(",\"n_plus_one_new\":");
        out.append(q.n_plus_one_new ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(q.status));
        out.push_back('}');
    }

    out.append("],\"http_requests\":[");
    for (size_t i = 0; i < cmp.http_requests.size(); ++i) {
        const auto& h = cmp.http_requests[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, h.method);
        out.append(",\"host\":");
        append_json_string(out, h.host);
        out.append(",\"endpoint\":");
        append_json_string(out, h.endpoint);
        out.append(",\"origin_file\":");
        append_json_string(out, h.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(h.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, h.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(h.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(h.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(h.delta_count));
        out.append(",\"base_total_ns\":");
        out.append(std::to_string(h.base_total_ns));
        out.append(",\"target_total_ns\":");
        out.append(std::to_string(h.target_total_ns));
        out.append(",\"delta_total_ns\":");
        out.append(std::to_string(h.delta_total_ns));
        out.append(",\"base_errors\":");
        out.append(std::to_string(h.base_errors));
        out.append(",\"target_errors\":");
        out.append(std::to_string(h.target_errors));
        out.append(",\"delta_errors\":");
        out.append(std::to_string(h.delta_errors));
        out.append(",\"base_repeated\":");
        out.append(h.base_repeated ? "true" : "false");
        out.append(",\"target_repeated\":");
        out.append(h.target_repeated ? "true" : "false");
        out.append(",\"repeated_fixed\":");
        out.append(h.repeated_fixed ? "true" : "false");
        out.append(",\"repeated_new\":");
        out.append(h.repeated_new ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(h.status));
        out.push_back('}');
    }

    out.append("],\"errors\":[");
    for (size_t i = 0; i < cmp.errors.size(); ++i) {
        const auto& e = cmp.errors[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"kind\":");
        append_json_string(out, e.kind);
        out.append(",\"type\":");
        append_json_string(out, e.type_name);
        out.append(",\"severity\":");
        append_json_string(out, e.severity);
        out.append(",\"origin_file\":");
        append_json_string(out, e.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(e.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, e.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(e.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(e.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(e.delta_count));
        out.append(",\"base_uncaught\":");
        out.append(std::to_string(e.base_uncaught));
        out.append(",\"target_uncaught\":");
        out.append(std::to_string(e.target_uncaught));
        out.append(",\"delta_uncaught\":");
        out.append(std::to_string(e.delta_uncaught));
        out.append(",\"base_suppressed\":");
        out.append(std::to_string(e.base_suppressed));
        out.append(",\"target_suppressed\":");
        out.append(std::to_string(e.target_suppressed));
        out.append(",\"base_active\":");
        out.append(std::to_string(e.base_active));
        out.append(",\"target_active\":");
        out.append(std::to_string(e.target_active));
        out.append(",\"delta_active\":");
        out.append(std::to_string(e.delta_active));
        out.append(",\"base_repeated\":");
        out.append(e.base_repeated ? "true" : "false");
        out.append(",\"target_repeated\":");
        out.append(e.target_repeated ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(e.status));
        out.push_back('}');
    }

    out.append("],\"redis\":[");
    for (size_t i = 0; i < cmp.redis_commands.size(); ++i) {
        const auto& r = cmp.redis_commands[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"command\":");
        append_json_string(out, r.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, r.key_pattern);
        out.append(",\"host\":");
        append_json_string(out, r.host);
        out.append(",\"origin_file\":");
        append_json_string(out, r.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(r.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, r.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(r.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(r.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(r.delta_count));
        out.append(",\"base_total_ns\":");
        out.append(std::to_string(r.base_total_ns));
        out.append(",\"target_total_ns\":");
        out.append(std::to_string(r.target_total_ns));
        out.append(",\"delta_total_ns\":");
        out.append(std::to_string(r.delta_total_ns));
        out.append(",\"base_errors\":");
        out.append(std::to_string(r.base_errors));
        out.append(",\"target_errors\":");
        out.append(std::to_string(r.target_errors));
        out.append(",\"delta_errors\":");
        out.append(std::to_string(r.delta_errors));
        out.append(",\"base_hits\":");
        out.append(std::to_string(r.base_hits));
        out.append(",\"target_hits\":");
        out.append(std::to_string(r.target_hits));
        out.append(",\"base_misses\":");
        out.append(std::to_string(r.base_misses));
        out.append(",\"target_misses\":");
        out.append(std::to_string(r.target_misses));
        out.append(",\"base_repeated\":");
        out.append(r.base_repeated ? "true" : "false");
        out.append(",\"target_repeated\":");
        out.append(r.target_repeated ? "true" : "false");
        out.append(",\"repeated_fixed\":");
        out.append(r.repeated_fixed ? "true" : "false");
        out.append(",\"repeated_new\":");
        out.append(r.repeated_new ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(r.status));
        out.push_back('}');
    }

    auto append_u32_vec = [&](const std::vector<uint32_t>& vec) {
        out.push_back('[');
        for (size_t k = 0; k < vec.size(); ++k) {
            if (k > 0) {
                out.push_back(',');
            }
            out.append(std::to_string(vec[k]));
        }
        out.push_back(']');
    };

    const auto& ins = cmp.insights;
    out.append("],\"insights\":{\"base_primary_bottleneck\":");
    append_json_string(out, inspector::bottleneck_kind_str(ins.base_primary_bottleneck));
    out.append(",\"target_primary_bottleneck\":");
    append_json_string(out, inspector::bottleneck_kind_str(ins.target_primary_bottleneck));
    out.append(",\"base_headline\":");
    append_json_string(out, ins.base_headline);
    out.append(",\"target_headline\":");
    append_json_string(out, ins.target_headline);
    out.append(",\"base_total\":");
    out.append(std::to_string(ins.base_total));
    out.append(",\"target_total\":");
    out.append(std::to_string(ins.target_total));
    out.append(",\"base_critical\":");
    out.append(std::to_string(ins.base_critical));
    out.append(",\"target_critical\":");
    out.append(std::to_string(ins.target_critical));
    out.append(",\"base_warning\":");
    out.append(std::to_string(ins.base_warning));
    out.append(",\"target_warning\":");
    out.append(std::to_string(ins.target_warning));
    out.append(",\"fixed_count\":");
    out.append(std::to_string(ins.fixed_count));
    out.append(",\"new_count\":");
    out.append(std::to_string(ins.new_count));
    out.append(",\"regressed_count\":");
    out.append(std::to_string(ins.regressed_count));
    out.append(",\"improved_count\":");
    out.append(std::to_string(ins.improved_count));
    out.append(",\"unchanged_count\":");
    out.append(std::to_string(ins.unchanged_count));
    out.append(",\"incomplete_count\":");
    out.append(std::to_string(ins.incomplete_count));
    out.append(",\"items\":[");

    for (size_t i = 0; i < ins.items.size(); ++i) {
        const auto& item = ins.items[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"rule_id\":");
        append_json_string(out, item.rule_id);
        out.append(",\"category\":");
        append_json_string(out, inspector::diagnostic_category_str(item.category));
        out.append(",\"status\":");
        append_json_string(out, inspector::insight_diff_status_str(item.status));
        out.append(",\"in_base\":");
        out.append(item.in_base ? "true" : "false");
        out.append(",\"in_target\":");
        out.append(item.in_target ? "true" : "false");
        out.append(",\"base_severity\":");
        if (item.in_base) {
            append_json_string(out, inspector::diagnostic_severity_str(item.base_severity));
        } else {
            out.append("null");
        }
        out.append(",\"target_severity\":");
        if (item.in_target) {
            append_json_string(out, inspector::diagnostic_severity_str(item.target_severity));
        } else {
            out.append("null");
        }
        out.append(",\"base_confidence\":");
        if (item.in_base) {
            append_json_string(out, inspector::diagnostic_confidence_str(item.base_confidence));
        } else {
            out.append("null");
        }
        out.append(",\"target_confidence\":");
        if (item.in_target) {
            append_json_string(out, inspector::diagnostic_confidence_str(item.target_confidence));
        } else {
            out.append("null");
        }
        out.append(",\"base_impact_score\":");
        out.append(std::to_string(item.base_impact_score));
        out.append(",\"target_impact_score\":");
        out.append(std::to_string(item.target_impact_score));
        out.append(",\"delta_impact_score\":");
        out.append(std::to_string(item.delta_impact_score));
        out.append(",\"title\":");
        append_json_string(out, item.title);
        out.append(",\"description\":");
        append_json_string(out, item.description);
        out.append(",\"recommendation\":");
        append_json_string(out, item.recommendation);
        out.append(",\"origin_file\":");
        append_json_string(out, item.origin_file);
        out.append(",\"origin_func\":");
        append_json_string(out, item.origin_func);
        out.append(",\"origin_line\":");
        out.append(std::to_string(item.origin_line));
        out.append(",\"base_truncated\":");
        out.append(item.base_truncated ? "true" : "false");
        out.append(",\"target_truncated\":");
        out.append(item.target_truncated ? "true" : "false");
        out.append(",\"target_related_nodes\":");
        append_u32_vec(item.target_related_nodes);
        out.append(",\"target_related_queries\":");
        append_u32_vec(item.target_related_queries);
        out.append(",\"target_related_http\":");
        append_u32_vec(item.target_related_http);
        out.append(",\"target_related_symbols\":");
        append_u32_vec(item.target_related_symbols);
        out.append(",\"target_related_errors\":");
        append_u32_vec(item.target_related_errors);
        out.append(",\"target_related_redis\":");
        append_u32_vec(item.target_related_redis);
        out.push_back('}');
    }

    out.append("]}}");
    return out;
}

bool parse_positive_id(std::string_view s, int64_t& out_id) noexcept {
    if (s.empty()) {
        return false;
    }
    for (const unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v <= 0) {
        return false;
    }
    out_id = v;
    return true;
}

bool parse_trends_window(std::string_view s, int64_t& out_seconds) noexcept {
    if (s.empty()) {
        out_seconds = 3600;
        return true;
    }
    if (s == "15m") {
        out_seconds = 900;
        return true;
    }
    if (s == "1h") {
        out_seconds = 3600;
        return true;
    }
    if (s == "6h") {
        out_seconds = 21600;
        return true;
    }
    if (s == "24h" || s == "1d") {
        out_seconds = 86400;
        return true;
    }
    if (s == "7d") {
        out_seconds = 604800;
        return true;
    }
    if (s == "30d") {
        out_seconds = 2592000;
        return true;
    }
    if (s == "all") {
        out_seconds = 0;
        return true;
    }
    for (const unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    constexpr int64_t kMaxWindowSec = 315360000;  // 10 years
    if (ec != std::errc{} || ptr != s.data() + s.size() || v < 0 || v > kMaxWindowSec) {
        return false;
    }
    out_seconds = v;
    return true;
}

bool is_valid_trends_sort(std::string_view s) noexcept {
    return s.empty() || s == "p95" || s == "p50" || s == "p99" || s == "avg" || s == "count" ||
           s == "total_time" || s == "errors" || s == "n1";
}

bool parse_clamped_positive_size(std::string_view s,
                                 size_t min_v,
                                 size_t max_v,
                                 size_t& out_v) noexcept {
    if (s.empty()) {
        return true;
    }
    for (const unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    uint64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v == 0) {
        return false;
    }
    if (v < min_v) {
        out_v = min_v;
    } else if (v > max_v) {
        out_v = max_v;
    } else {
        out_v = static_cast<size_t>(v);
    }
    return true;
}

void append_budget_outcome_json(std::string& out, const inspector::AssertionOutcome& r) {
    out.append("{\"status\":");
    append_json_string(out, inspector::assertion_status_str(r.status));
    out.append(",\"metric\":");
    append_json_string(out, r.rule.metric);
    out.append(",\"label\":");
    append_json_string(out, r.rule.label);
    out.append(",\"operator\":");
    append_json_string(out, inspector::assert_op_str(r.rule.op));
    out.append(",\"threshold\":");
    inspector::append_json_exact_number(out, r.rule.threshold);
    out.append(",\"threshold_display\":");
    append_json_string(out, r.rule.threshold_display);
    out.append(",\"actual\":");
    if (r.has_actual) {
        inspector::append_json_exact_number(out, r.actual);
    } else {
        out.append("null");
    }
    out.append(",\"actual_display\":");
    append_json_string(out, r.actual_display);
    out.append(",\"reason\":");
    append_json_string(out, r.reason);
    out.push_back('}');
}

std::string build_budgets_json(const TrendsResult& r) {
    if (!r.budgets_configured) {
        return "{\"configured\":false}";
    }
    const auto& br = r.budget_report;
    std::string out;
    out.reserve(512 + br.routes.size() * 256);
    out.append("{\"configured\":true,\"config_path\":");
    append_json_string(out, br.config_path);
    out.append(",\"window_seconds\":");
    out.append(std::to_string(r.window_seconds));
    out.append(",\"status\":");
    append_json_string(out, br.routes.empty() ? "inconclusive"
                                               : inspector::assertion_status_str(br.overall_status()));
    out.append(",\"summary\":{\"passed\":");
    out.append(std::to_string(br.passed));
    out.append(",\"failed\":");
    out.append(std::to_string(br.failed));
    out.append(",\"inconclusive\":");
    out.append(std::to_string(br.inconclusive));
    out.append(",\"total\":");
    out.append(std::to_string(br.passed + br.failed + br.inconclusive));
    out.append("},\"routes\":[");
    for (size_t i = 0; i < br.routes.size(); ++i) {
        const auto& rbo = br.routes[i];
        if (i > 0) out.push_back(',');
        out.append("{\"route\":");
        append_json_string(out, rbo.route);
        out.append(",\"status\":");
        append_json_string(out, inspector::assertion_status_str(rbo.report.overall_status()));
        out.append(",\"target_samples\":");
        out.append(std::to_string(rbo.target_used));
        out.append(",\"target_total\":");
        out.append(std::to_string(rbo.target_total));
        out.append(",\"warmup\":");
        out.append(std::to_string(rbo.warmup));
        out.append(",\"target_endpoint\":");
        append_json_string(out, rbo.target_endpoint);
        out.append(",\"passed\":");
        out.append(std::to_string(rbo.report.passed));
        out.append(",\"failed\":");
        out.append(std::to_string(rbo.report.failed));
        out.append(",\"inconclusive\":");
        out.append(std::to_string(rbo.report.inconclusive));
        out.append(",\"results\":[");
        for (size_t j = 0; j < rbo.report.results.size(); ++j) {
            if (j > 0) out.push_back(',');
            append_budget_outcome_json(out, rbo.report.results[j]);
        }
        out.append("]}");
    }
    out.append("]}");
    return out;
}

std::string build_trends_json(const TrendsResult& r) {
    std::string out;
    out.reserve(2048 + r.buckets.size() * 140 + r.endpoints.size() * 240 +
                r.top_sql.size() * 220 + r.top_http.size() * 180 + r.top_redis.size() * 180);

    out.append("{\"window_seconds\":");
    out.append(std::to_string(r.window_seconds));
    out.append(",\"truncated\":");
    out.append(r.truncated ? "true" : "false");
    out.append(",\"scan_limit\":");
    out.append(std::to_string(r.scan_limit));
    out.append(",\"since_ts\":");
    out.append(std::to_string(r.since_ts));
    out.append(",\"until_ts\":");
    out.append(std::to_string(r.until_ts));
    out.append(",\"endpoint_filter\":");
    append_json_string(out, r.endpoint_filter);
    out.append(",\"sort_by\":");
    append_json_string(out, r.sort_by);

    const auto& ov = r.overview;
    out.append(",\"overview\":{\"total_requests\":");
    out.append(std::to_string(ov.total_requests));
    out.append(",\"unique_endpoints\":");
    out.append(std::to_string(ov.unique_endpoints));
    out.append(",\"p50_ns\":");
    out.append(std::to_string(ov.p50_ns));
    out.append(",\"p95_ns\":");
    out.append(std::to_string(ov.p95_ns));
    out.append(",\"p99_ns\":");
    out.append(std::to_string(ov.p99_ns));
    out.append(",\"avg_ns\":");
    out.append(std::to_string(ov.avg_ns));
    out.append(",\"max_ns\":");
    out.append(std::to_string(ov.max_ns));
    out.append(",\"min_ns\":");
    out.append(std::to_string(ov.min_ns));
    out.append(",\"avg_memory_bytes\":");
    out.append(std::to_string(ov.avg_memory_bytes));
    out.append(",\"max_memory_bytes\":");
    out.append(std::to_string(ov.max_memory_bytes));
    out.append(",\"error_requests\":");
    out.append(std::to_string(ov.error_requests));
    out.append(",\"error_rate_pct\":");
    append_json_double(out, ov.error_rate_pct);
    out.append(",\"n_plus_one_requests\":");
    out.append(std::to_string(ov.n_plus_one_requests));
    out.append(",\"total_queries\":");
    out.append(std::to_string(ov.total_queries));
    out.append(",\"total_http\":");
    out.append(std::to_string(ov.total_http));
    out.append(",\"total_redis\":");
    out.append(std::to_string(ov.total_redis));
    out.append(",\"has_trend\":");
    out.append(ov.has_trend ? "true" : "false");
    out.append(",\"prev_p50_ns\":");
    if (ov.has_trend) {
        out.append(std::to_string(ov.prev_p50_ns));
    } else {
        out.append("null");
    }
    out.append(",\"curr_p50_ns\":");
    if (ov.has_trend) {
        out.append(std::to_string(ov.curr_p50_ns));
    } else {
        out.append("null");
    }
    out.append(",\"trend_p50_pct\":");
    if (ov.has_trend) {
        append_json_double(out, ov.trend_p50_pct);
    } else {
        out.append("null");
    }

    out.append("},\"buckets\":[");
    for (size_t i = 0; i < r.buckets.size(); ++i) {
        const auto& b = r.buckets[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"bucket_start\":");
        out.append(std::to_string(b.bucket_start));
        out.append(",\"bucket_end\":");
        out.append(std::to_string(b.bucket_end));
        out.append(",\"count\":");
        out.append(std::to_string(b.count));
        out.append(",\"p50_ns\":");
        out.append(std::to_string(b.p50_ns));
        out.append(",\"p95_ns\":");
        out.append(std::to_string(b.p95_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(b.avg_ns));
        out.append(",\"error_count\":");
        out.append(std::to_string(b.error_count));
        out.append(",\"n_plus_one_count\":");
        out.append(std::to_string(b.n_plus_one_count));
        out.append(",\"avg_query_ns\":");
        out.append(std::to_string(b.avg_query_ns));
        out.append(",\"avg_http_ns\":");
        out.append(std::to_string(b.avg_http_ns));
        out.append(",\"avg_redis_ns\":");
        out.append(std::to_string(b.avg_redis_ns));
        out.push_back('}');
    }

    out.append("],\"endpoints\":[");
    for (size_t i = 0; i < r.endpoints.size(); ++i) {
        const auto& e = r.endpoints[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"endpoint\":");
        append_json_string(out, e.endpoint);
        out.append(",\"method\":");
        append_json_string(out, e.method);
        out.append(",\"request_count\":");
        out.append(std::to_string(e.request_count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(e.total_ns));
        out.append(",\"p50_ns\":");
        out.append(std::to_string(e.p50_ns));
        out.append(",\"p95_ns\":");
        out.append(std::to_string(e.p95_ns));
        out.append(",\"p99_ns\":");
        out.append(std::to_string(e.p99_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(e.avg_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(e.max_ns));
        out.append(",\"min_ns\":");
        out.append(std::to_string(e.min_ns));
        out.append(",\"avg_memory_bytes\":");
        out.append(std::to_string(e.avg_memory_bytes));
        out.append(",\"avg_queries\":");
        append_json_double(out, e.avg_queries);
        out.append(",\"avg_http\":");
        append_json_double(out, e.avg_http);
        out.append(",\"avg_redis\":");
        append_json_double(out, e.avg_redis);
        out.append(",\"n_plus_one_requests\":");
        out.append(std::to_string(e.n_plus_one_requests));
        out.append(",\"sql_error_requests\":");
        out.append(std::to_string(e.sql_error_requests));
        out.append(",\"http_error_requests\":");
        out.append(std::to_string(e.http_error_requests));
        out.append(",\"redis_error_requests\":");
        out.append(std::to_string(e.redis_error_requests));
        out.append(",\"error_requests\":");
        out.append(std::to_string(e.error_requests));
        out.append(",\"error_rate_pct\":");
        append_json_double(out, e.error_rate_pct);
        out.append(",\"has_trend\":");
        out.append(e.has_trend ? "true" : "false");
        out.append(",\"trend_p50_pct\":");
        if (e.has_trend) {
            append_json_double(out, e.trend_p50_pct);
        } else {
            out.append("null");
        }
        out.append(",\"last_trace_id\":");
        out.append(std::to_string(e.last_trace_id));
        out.append(",\"slowest_trace_id\":");
        out.append(std::to_string(e.slowest_trace_id));
        out.append(",\"last_seen_at\":");
        out.append(std::to_string(e.last_seen_at));
        out.append(",\"budget\":");
        if (e.budget.matched) {
            out.append("{\"route\":");
            append_json_string(out, e.budget.route);
            out.append(",\"status\":");
            append_json_string(out, inspector::assertion_status_str(e.budget.status));
            out.append(",\"passed\":");
            out.append(std::to_string(e.budget.passed));
            out.append(",\"failed\":");
            out.append(std::to_string(e.budget.failed));
            out.append(",\"inconclusive\":");
            out.append(std::to_string(e.budget.inconclusive));
            out.append(",\"results\":[");
            for (size_t bi = 0; bi < e.budget.results.size(); ++bi) {
                if (bi > 0) out.push_back(',');
                append_budget_outcome_json(out, e.budget.results[bi]);
            }
            out.append("]}");
        } else {
            out.append("null");
        }
        out.push_back('}');
    }

    out.append("],\"top_sql\":[");
    for (size_t i = 0; i < r.top_sql.size(); ++i) {
        const auto& q = r.top_sql[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"fingerprint\":");
        append_json_string(out, q.fingerprint);
        out.append(",\"driver\":");
        append_json_string(out, q.driver);
        out.append(",\"origin_file\":");
        append_json_string(out, q.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(q.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, q.origin_func);
        out.append(",\"total_executions\":");
        out.append(std::to_string(q.total_executions));
        out.append(",\"request_count\":");
        out.append(std::to_string(q.request_count));
        out.append(",\"n_plus_one_requests\":");
        out.append(std::to_string(q.n_plus_one_requests));
        out.append(",\"error_count\":");
        out.append(std::to_string(q.error_count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(q.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(q.max_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(q.avg_ns));
        out.append(",\"sample_trace_id\":");
        out.append(std::to_string(q.sample_trace_id));
        out.push_back('}');
    }

    out.append("],\"top_http\":[");
    for (size_t i = 0; i < r.top_http.size(); ++i) {
        const auto& h = r.top_http[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, h.method);
        out.append(",\"host\":");
        append_json_string(out, h.host);
        out.append(",\"endpoint\":");
        append_json_string(out, h.endpoint);
        out.append(",\"total_calls\":");
        out.append(std::to_string(h.total_calls));
        out.append(",\"request_count\":");
        out.append(std::to_string(h.request_count));
        out.append(",\"error_count\":");
        out.append(std::to_string(h.error_count));
        out.append(",\"error_rate_pct\":");
        append_json_double(out, h.error_rate_pct);
        out.append(",\"repeated_requests\":");
        out.append(std::to_string(h.repeated_requests));
        out.append(",\"total_ns\":");
        out.append(std::to_string(h.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(h.max_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(h.avg_ns));
        out.append(",\"sample_trace_id\":");
        out.append(std::to_string(h.sample_trace_id));
        out.push_back('}');
    }

    out.append("],\"top_redis\":[");
    for (size_t i = 0; i < r.top_redis.size(); ++i) {
        const auto& rd = r.top_redis[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"command\":");
        append_json_string(out, rd.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, rd.key_pattern);
        out.append(",\"client\":");
        append_json_string(out, rd.client);
        out.append(",\"total_calls\":");
        out.append(std::to_string(rd.total_calls));
        out.append(",\"request_count\":");
        out.append(std::to_string(rd.request_count));
        out.append(",\"error_count\":");
        out.append(std::to_string(rd.error_count));
        out.append(",\"repeated_requests\":");
        out.append(std::to_string(rd.repeated_requests));
        out.append(",\"hit_count\":");
        out.append(std::to_string(rd.hit_count));
        out.append(",\"miss_count\":");
        out.append(std::to_string(rd.miss_count));
        out.append(",\"hit_rate_pct\":");
        if (rd.hit_rate_pct >= 0.0) {
            append_json_double(out, rd.hit_rate_pct);
        } else {
            out.append("null");
        }
        out.append(",\"total_ns\":");
        out.append(std::to_string(rd.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(rd.max_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(rd.avg_ns));
        out.append(",\"sample_trace_id\":");
        out.append(std::to_string(rd.sample_trace_id));
        out.push_back('}');
    }

    out.append("],\"slowest_traces\":[");
    for (size_t i = 0; i < r.slowest_traces.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out.append(summary_to_json(r.slowest_traces[i]));
    }

    out.append("],\"recent_traces\":[");
    for (size_t i = 0; i < r.recent_traces.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out.append(summary_to_json(r.recent_traces[i]));
    }

    out.append("],\"budgets\":");
    out.append(build_budgets_json(r));
    out.push_back('}');
    return out;
}

}  // namespace

bool is_valid_auth_token(std::string_view token) noexcept {
    if (token.empty() || token.size() > 256) {
        return false;
    }
    for (const unsigned char c : token) {
        if (c <= 0x20 || c >= 0x7f || c == ';' || c == ',' || c == '"' || c == '\\') {
            return false;
        }
    }
    return true;
}

bool is_loopback_bind_host(std::string_view host) noexcept {
    if (host == "127.0.0.1" || host == "localhost" || host == "::1") {
        return true;
    }
    struct in_addr addr {};
    const std::string host_str(host);
    if (::inet_pton(AF_INET, host_str.c_str(), &addr) == 1) {
        const uint32_t ip = ntohl(addr.s_addr);
        return (ip >> 24) == 127U;
    }
    return false;
}

HttpServer::~HttpServer() {
    stop();
}

void HttpServer::set_auth_token(const std::string& token) {
    std::lock_guard<std::mutex> lock(policy_mu_);
    auth_token_ = token;
}

bool HttpServer::auth_required() const {
    std::lock_guard<std::mutex> lock(policy_mu_);
    return !auth_token_.empty();
}

HttpServerStats HttpServer::stats() const noexcept {
    return HttpServerStats{
        .total_requests = total_requests_.load(std::memory_order_relaxed),
        .auth_failures = auth_failures_.load(std::memory_order_relaxed),
        .csrf_rejections = csrf_rejections_.load(std::memory_order_relaxed),
        .bad_requests = bad_requests_.load(std::memory_order_relaxed),
        .sse_clients = sse_client_count_.load(std::memory_order_relaxed),
    };
}

bool HttpServer::start(const std::string& host,
                       uint16_t port,
                       const std::string& db_path,
                       const std::string& ui_dir) {
    stop();

    if (!storage_.open(db_path)) {
        return false;
    }

    wakeup_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wakeup_fd_ < 0) {
        stop();
        return false;
    }

    listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        stop();
        return false;
    }

    int opt = 1;
    (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (host.empty() || host == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        bind_non_loopback_ = true;
    } else if (host == "localhost") {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind_non_loopback_ = false;
    } else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        std::fprintf(stderr, "inspectord: invalid HTTP bind host: %s\n", host.c_str());
        stop();
        return false;
    } else {
        bind_non_loopback_ = !is_loopback_bind_host(host);
    }

    if (::bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::fprintf(stderr,
                     "inspectord: HTTP bind(%s:%u) failed: %s\n",
                     host.c_str(),
                     static_cast<unsigned>(port),
                     std::strerror(errno));
        stop();
        return false;
    }

    struct sockaddr_in bound {};
    socklen_t bound_len = sizeof(bound);
    if (::getsockname(listen_fd_, reinterpret_cast<struct sockaddr*>(&bound), &bound_len) == 0) {
        bound_port_ = ntohs(bound.sin_port);
    } else {
        bound_port_ = port;
    }

    if (::listen(listen_fd_, 64) != 0) {
        std::fprintf(stderr, "inspectord: HTTP listen() failed: %s\n", std::strerror(errno));
        stop();
        return false;
    }

    ui_dir_ = ui_dir;
    return true;
}

void HttpServer::stop() noexcept {
    for (const int fd : sse_clients_) {
        ::close(fd);
    }
    sse_clients_.clear();
    sse_client_count_.store(0, std::memory_order_relaxed);

    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (wakeup_fd_ >= 0) {
        ::close(wakeup_fd_);
        wakeup_fd_ = -1;
    }
    bound_port_ = 0;
    storage_.close();
}

void HttpServer::wakeup() noexcept {
    if (wakeup_fd_ >= 0) {
        const uint64_t one = 1;
        const ssize_t rc = ::write(wakeup_fd_, &one, sizeof(one));
        (void)rc;
    }
}

void HttpServer::set_retention_policy(const RetentionPolicy& policy) {
    std::lock_guard<std::mutex> lock(policy_mu_);
    retention_policy_ = policy;
}

void HttpServer::set_budget_config(const std::string& path,
                                   const inspector::BudgetConfig& config) {
    std::lock_guard<std::mutex> lock(policy_mu_);
    has_budget_config_ = true;
    budget_config_path_ = path;
    budget_config_ = config;
}

void HttpServer::notify_trace(const StoredTraceSummary& summary) {
    std::string msg = "event: trace\ndata: " + summary_to_json(summary) + "\n\n";
    {
        std::lock_guard<std::mutex> lock(sse_mu_);
        if (pending_sse_.size() >= kMaxPendingEvents) {
            pending_sse_.pop_front();
        }
        pending_sse_.push_back(std::move(msg));
    }
    wakeup();
}

void HttpServer::notify_storage(const StorageMetrics& metrics,
                                const CleanupStats& cleanup,
                                uint64_t just_deleted,
                                int64_t pin_change_id,
                                bool pin_change_val) {
    RetentionPolicy pol;
    {
        std::lock_guard<std::mutex> lock(policy_mu_);
        pol = retention_policy_;
    }
    std::string msg = "event: storage\ndata: " +
                      build_storage_json(metrics,
                                         pol,
                                         cleanup,
                                         true,
                                         just_deleted,
                                         pin_change_id,
                                         pin_change_val) +
                      "\n\n";
    {
        std::lock_guard<std::mutex> lock(sse_mu_);
        if (pending_sse_.size() >= kMaxPendingEvents) {
            pending_sse_.pop_front();
        }
        pending_sse_.push_back(std::move(msg));
    }
    wakeup();
}

void HttpServer::clear_pending_sse() {
    std::lock_guard<std::mutex> lock(sse_mu_);
    pending_sse_.clear();
}

void HttpServer::broadcast_pending_sse() {
    std::deque<std::string> batch;
    {
        std::lock_guard<std::mutex> lock(sse_mu_);
        batch.swap(pending_sse_);
    }
    if (batch.empty() || sse_clients_.empty()) {
        return;
    }

    std::string combined;
    for (const auto& msg : batch) {
        combined.append(msg);
    }

    auto it = sse_clients_.begin();
    while (it != sse_clients_.end()) {
        const int fd = *it;
        const ssize_t n =
            ::send(fd, combined.data(), combined.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 || static_cast<size_t>(n) != combined.size()) {
            ::close(fd);
            it = sse_clients_.erase(it);
        } else {
            ++it;
        }
    }
    sse_client_count_.store(sse_clients_.size(), std::memory_order_relaxed);
}

void HttpServer::send_sse_keepalive() {
    if (sse_clients_.empty()) {
        return;
    }
    constexpr const char kPing[] = ": ping\n\n";
    auto it = sse_clients_.begin();
    while (it != sse_clients_.end()) {
        const int fd = *it;
        const ssize_t n = ::send(fd, kPing, sizeof(kPing) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            ::close(fd);
            it = sse_clients_.erase(it);
        } else {
            ++it;
        }
    }
    sse_client_count_.store(sse_clients_.size(), std::memory_order_relaxed);
}

void HttpServer::handle_http_client(int fd) {
    total_requests_.fetch_add(1, std::memory_order_relaxed);

    struct timeval tv {};
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    const uint64_t deadline_ns = inspector::monotonic_now_ns() + kHttpReadTimeoutNs;

    auto poll_readable = [&](int& remaining_ms_out) -> bool {
        const uint64_t now = inspector::monotonic_now_ns();
        if (now >= deadline_ns) {
            return false;
        }
        const uint64_t rem_ns = deadline_ns - now;
        remaining_ms_out = static_cast<int>(std::max<uint64_t>(1, (rem_ns + 999'999ULL) / 1'000'000ULL));
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        while (true) {
            const int rc = ::poll(&pfd, 1, remaining_ms_out);
            if (rc > 0) {
                return true;
            }
            if (rc < 0 && errno == EINTR) {
                const uint64_t now2 = inspector::monotonic_now_ns();
                if (now2 >= deadline_ns) {
                    return false;
                }
                remaining_ms_out = static_cast<int>(
                    std::max<uint64_t>(1, ((deadline_ns - now2) + 999'999ULL) / 1'000'000ULL));
                continue;
            }
            return false;
        }
    };

    std::string req;
    req.reserve(1024);
    char buf[2048];
    size_t hdr_end = std::string::npos;
    size_t hdr_delim_len = 0;
    bool hit_hdr_cap = false;

    while (req.size() < kMaxHttpRequestBytes) {
        int rem_ms = 0;
        if (!poll_readable(rem_ms)) {
            break;
        }
        const size_t avail = kMaxHttpRequestBytes - req.size();
        const ssize_t n = ::recv(fd, buf, std::min(sizeof(buf), avail), 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        req.append(buf, static_cast<size_t>(n));
        const size_t crlf = req.find("\r\n\r\n");
        const size_t lflf = req.find("\n\n");
        if (crlf != std::string::npos && (lflf == std::string::npos || crlf < lflf)) {
            hdr_end = crlf;
            hdr_delim_len = 4;
            break;
        }
        if (lflf != std::string::npos) {
            hdr_end = lflf;
            hdr_delim_len = 2;
            break;
        }
        if (req.size() >= kMaxHttpRequestBytes) {
            hit_hdr_cap = true;
            break;
        }
    }

    if (hit_hdr_cap) {
        bad_requests_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(fd,
                           431,
                           "Request Header Fields Too Large",
                           "application/json",
                           "{\"error\":\"request headers too large\"}");
        ::close(fd);
        return;
    }

    if (hdr_end == std::string::npos) {
        if (!req.empty()) {
            bad_requests_.fetch_add(1, std::memory_order_relaxed);
            send_http_response(
                fd, 400, "Bad Request", "application/json", "{\"error\":\"incomplete request\"}");
        }
        ::close(fd);
        return;
    }

    const std::string_view header_block(req.data(), hdr_end);
    if (header_block.find('\0') != std::string_view::npos) {
        bad_requests_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(
            fd, 400, "Bad Request", "application/json", "{\"error\":\"malformed header\"}");
        ::close(fd);
        return;
    }

    const size_t line_end = header_block.find('\n');
    std::string_view req_line =
        (line_end == std::string_view::npos) ? header_block : header_block.substr(0, line_end);
    if (!req_line.empty() && req_line.back() == '\r') {
        req_line.remove_suffix(1);
    }

    const size_t sp1 = req_line.find(' ');
    if (sp1 == std::string_view::npos || sp1 == 0) {
        bad_requests_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(fd, 400, "Bad Request", "application/json", "{\"error\":\"bad request\"}");
        ::close(fd);
        return;
    }
    const size_t sp2 = req_line.find(' ', sp1 + 1);
    const std::string_view method = req_line.substr(0, sp1);
    const std::string_view target =
        (sp2 == std::string_view::npos) ? req_line.substr(sp1 + 1)
                                        : req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    if (target.empty() || target.front() != '/') {
        bad_requests_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(
            fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid request target\"}");
        ::close(fd);
        return;
    }

    const ParsedHttpHeaders headers = parse_http_headers(header_block);
    if (headers.invalid) {
        bad_requests_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(
            fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid headers\"}");
        ::close(fd);
        return;
    }
    if (headers.has_content_length && headers.content_length > kMaxHttpBodyBytes) {
        bad_requests_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(fd,
                           413,
                           "Payload Too Large",
                           "application/json",
                           "{\"error\":\"request body too large\"}");
        ::close(fd);
        return;
    }

    std::string body_bytes;
    if (headers.has_content_length && headers.content_length > 0) {
        const size_t body_start = hdr_end + hdr_delim_len;
        if (req.size() > body_start) {
            const size_t already = std::min(headers.content_length, req.size() - body_start);
            body_bytes.assign(req.data() + body_start, already);
        }
        while (body_bytes.size() < headers.content_length) {
            int rem_ms = 0;
            if (!poll_readable(rem_ms)) {
                break;
            }
            const size_t need = headers.content_length - body_bytes.size();
            const ssize_t n = ::recv(fd, buf, std::min(sizeof(buf), need), 0);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            body_bytes.append(buf, static_cast<size_t>(n));
        }
        if (body_bytes.size() < headers.content_length) {
            bad_requests_.fetch_add(1, std::memory_order_relaxed);
            send_http_response(
                fd, 400, "Bad Request", "application/json", "{\"error\":\"truncated request body\"}");
            ::close(fd);
            return;
        }
    }

    const size_t qpos = target.find('?');
    const std::string_view path = (qpos == std::string_view::npos) ? target : target.substr(0, qpos);
    const std::string_view query =
        (qpos == std::string_view::npos) ? std::string_view{} : target.substr(qpos + 1);

    // Cross-origin CSRF defense on all mutating endpoints (including localhost unauthenticated).
    if ((method == "POST" || method == "DELETE" || method == "PUT" || method == "PATCH") &&
        !is_same_origin_request(headers.origin, headers.host)) {
        csrf_rejections_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(fd,
                           403,
                           "Forbidden",
                           "application/json",
                           "{\"error\":\"cross-origin request rejected\"}");
        ::close(fd);
        return;
    }

    std::string required_token;
    {
        std::lock_guard<std::mutex> lock(policy_mu_);
        required_token = auth_token_;
    }
    const bool is_auth_required = !required_token.empty();
    bool is_authenticated = !is_auth_required;
    if (is_auth_required) {
        const std::string_view bearer = extract_bearer_token(headers.authorization);
        const std::string_view cookie_tok =
            extract_cookie_token(headers.cookie, "inspectord_token");
        if (constant_time_token_eq(bearer, required_token) ||
            constant_time_token_eq(cookie_tok, required_token)) {
            is_authenticated = true;
        }
    }

    // Auth status / login / logout endpoints (always reachable so Web UI can authenticate).
    if (method == "GET" && path == "/api/auth/status") {
        char body[128];
        std::snprintf(body,
                      sizeof(body),
                      "{\"auth_required\":%s,\"authenticated\":%s}",
                      is_auth_required ? "true" : "false",
                      is_authenticated ? "true" : "false");
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "POST" && path == "/api/auth/login") {
        if (!is_auth_required) {
            send_http_response(fd,
                               200,
                               "OK",
                               "application/json",
                               "{\"authenticated\":true,\"auth_required\":false}");
            ::close(fd);
            return;
        }
        std::string supplied;
        const std::string_view bearer = extract_bearer_token(headers.authorization);
        if (!bearer.empty()) {
            supplied.assign(bearer);
        } else if (!body_bytes.empty()) {
            (void)extract_json_token_field(body_bytes, supplied);
        }
        if (constant_time_token_eq(supplied, required_token)) {
            const std::string set_cookie =
                "Set-Cookie: inspectord_token=" + required_token +
                "; HttpOnly; SameSite=Strict; Path=/\r\n";
            send_http_response(fd,
                               200,
                               "OK",
                               "application/json",
                               "{\"authenticated\":true,\"auth_required\":true}",
                               set_cookie.c_str());
        } else {
            auth_failures_.fetch_add(1, std::memory_order_relaxed);
            send_http_response(fd,
                               401,
                               "Unauthorized",
                               "application/json",
                               "{\"error\":\"invalid token\",\"auth_required\":true}",
                               "WWW-Authenticate: Bearer realm=\"inspectord\"\r\n");
        }
        ::close(fd);
        return;
    }

    if (method == "POST" && path == "/api/auth/logout") {
        send_http_response(
            fd,
            200,
            "OK",
            "application/json",
            "{\"authenticated\":false}",
            "Set-Cookie: inspectord_token=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n");
        ::close(fd);
        return;
    }

    // Enforce authentication on all /api/* routes except /api/auth/* and minimal /api/health.
    if (is_auth_required && !is_authenticated && path.starts_with("/api/") &&
        !(method == "GET" && path == "/api/health")) {
        auth_failures_.fetch_add(1, std::memory_order_relaxed);
        send_http_response(fd,
                           401,
                           "Unauthorized",
                           "application/json",
                           "{\"error\":\"unauthorized\",\"auth_required\":true}",
                           "WWW-Authenticate: Bearer realm=\"inspectord\"\r\n");
        ::close(fd);
        return;
    }

    // Server-Sent Events stream for realtime request notifications.
    if (method == "GET" && path == "/api/events") {
        if (sse_clients_.size() >= kMaxSseClients) {
            send_http_response(
                fd, 503, "Service Unavailable", "application/json", "{\"error\":\"too many streams\"}");
            ::close(fd);
            return;
        }
        constexpr const char kSseHeader[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "Referrer-Policy: no-referrer\r\n"
            "Connection: keep-alive\r\n"
            "\r\n"
            ": connected\n\n";
        if (send_all(fd, kSseHeader, sizeof(kSseHeader) - 1)) {
            sse_clients_.push_back(fd);
            sse_client_count_.store(sse_clients_.size(), std::memory_order_relaxed);
            return;  // Keep fd open in sse_clients_
        }
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/health") {
        // Unauthenticated liveness probe when auth is enabled: return minimal OK without leaking
        // trace counts, OTLP endpoints, or internal daemon telemetry.
        if (is_auth_required && !is_authenticated) {
            send_http_response(fd,
                               200,
                               "OK",
                               "application/json",
                               "{\"status\":\"ok\",\"auth_required\":true}");
            ::close(fd);
            return;
        }
        const int64_t count = storage_.count_traces();
        bool has_budgets = false;
        {
            std::lock_guard<std::mutex> lock(policy_mu_);
            has_budgets = has_budget_config_;
        }
        OtlpBridgeStats otlp;
        if (otlp_stats_provider_) {
            otlp = otlp_stats_provider_();
        }
        const bool have_srv_stats = static_cast<bool>(server_stats_provider_);
        const ServerStats srv_stats = have_srv_stats ? server_stats_provider_() : ServerStats{};
        const HttpServerStats http_stats = stats();

        std::string body;
        body.reserve(512 + otlp.endpoint.size() + otlp.last_error.size());
        body.append("{\"status\":\"ok\",\"version\":");
        inspector::append_json_string(body, INSPECTOR_VERSION_STR);
        body.append(",\"auth_required\":");
        body.append(is_auth_required ? "true" : "false");
        body.append(",\"bind_non_loopback\":");
        body.append(bind_non_loopback_ ? "true" : "false");
        body.append(",\"traces\":");
        body.append(std::to_string(count));
        body.append(",\"budgets_configured\":");
        body.append(has_budgets ? "true" : "false");
        body.append(",\"http\":{\"total_requests\":");
        body.append(std::to_string(http_stats.total_requests));
        body.append(",\"auth_failures\":");
        body.append(std::to_string(http_stats.auth_failures));
        body.append(",\"csrf_rejections\":");
        body.append(std::to_string(http_stats.csrf_rejections));
        body.append(",\"bad_requests\":");
        body.append(std::to_string(http_stats.bad_requests));
        body.append(",\"sse_clients\":");
        body.append(std::to_string(http_stats.sse_clients));
        body.push_back('}');
        if (have_srv_stats) {
            body.append(",\"ingest\":{\"accepted_connections\":");
            body.append(std::to_string(srv_stats.accepted_connections));
            body.append(",\"ingested_traces\":");
            body.append(std::to_string(srv_stats.ingested_traces));
            body.append(",\"invalid_frames\":");
            body.append(std::to_string(srv_stats.invalid_frames));
            body.append(",\"storage_errors\":");
            body.append(std::to_string(srv_stats.storage_errors));
            body.append(",\"timed_out_connections\":");
            body.append(std::to_string(srv_stats.timed_out_connections));
            body.append(",\"dropped_overload\":");
            body.append(std::to_string(srv_stats.dropped_overload));
            body.append(",\"queued_frames\":");
            body.append(std::to_string(srv_stats.queued_frames));
            body.append(",\"queued_bytes\":");
            body.append(std::to_string(srv_stats.queued_bytes));
            body.append(",\"active_clients\":");
            body.append(std::to_string(srv_stats.active_clients));
            body.push_back('}');
        }
        body.append(",\"otlp\":{\"enabled\":");
        body.append(otlp.enabled ? "true" : "false");
        if (otlp.enabled) {
            body.append(",\"endpoint\":");
            inspector::append_json_string(body, otlp.endpoint);
            body.append(",\"queued\":");
            body.append(std::to_string(otlp.queued));
            body.append(",\"exported_traces\":");
            body.append(std::to_string(otlp.exported_traces));
            body.append(",\"exported_batches\":");
            body.append(std::to_string(otlp.exported_batches));
            body.append(",\"partial_batches\":");
            body.append(std::to_string(otlp.partial_batches));
            body.append(",\"partial_traces\":");
            body.append(std::to_string(otlp.partial_traces));
            body.append(",\"rejected_spans\":");
            body.append(std::to_string(otlp.rejected_spans));
            body.append(",\"failed_batches\":");
            body.append(std::to_string(otlp.failed_batches));
            body.append(",\"failed_traces\":");
            body.append(std::to_string(otlp.failed_traces));
            body.append(",\"dropped_traces\":");
            body.append(std::to_string(otlp.dropped_traces));
            body.append(",\"last_http_status\":");
            body.append(std::to_string(otlp.last_http_status));
            body.append(",\"last_error\":");
            inspector::append_json_string(body, otlp.last_error);
        }
        body.append("}}");
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/storage") {
        RetentionPolicy pol;
        CleanupStats cleanup;
        {
            std::lock_guard<std::mutex> lock(policy_mu_);
            pol = retention_policy_;
            cleanup = standalone_cleanup_stats_;
        }
        if (cleanup_stats_provider_) {
            cleanup = cleanup_stats_provider_();
        }
        const StorageMetrics metrics = storage_.get_metrics();
        const std::string body = build_storage_json(metrics, pol, cleanup, false, 0);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "POST" && path == "/api/storage/cleanup") {
        RetentionPolicy pol;
        {
            std::lock_guard<std::mutex> lock(policy_mu_);
            pol = retention_policy_;
        }
        CleanupStats pass;
        CleanupStats cumulative;
        if (cleanup_handler_) {
            if (!cleanup_handler_(&pass)) {
                send_http_response(fd,
                                   500,
                                   "Internal Server Error",
                                   "application/json",
                                   "{\"error\":\"cleanup failed\"}");
                ::close(fd);
                return;
            }
            cumulative = cleanup_stats_provider_ ? cleanup_stats_provider_() : pass;
        } else {
            pass = storage_.enforce_retention(pol);
            if (!pass.ok) {
                send_http_response(fd,
                                   500,
                                   "Internal Server Error",
                                   "application/json",
                                   "{\"error\":\"cleanup failed\"}");
                ::close(fd);
                return;
            }
            {
                std::lock_guard<std::mutex> lock(policy_mu_);
                standalone_cleanup_stats_.deleted_total += pass.deleted_total;
                standalone_cleanup_stats_.deleted_by_age += pass.deleted_by_age;
                standalone_cleanup_stats_.deleted_by_count += pass.deleted_by_count;
                standalone_cleanup_stats_.deleted_by_size += pass.deleted_by_size;
                standalone_cleanup_stats_.wal_checkpoints += pass.wal_checkpoints;
                standalone_cleanup_stats_.vacuum_steps += pass.vacuum_steps;
                standalone_cleanup_stats_.last_cleanup_ts = pass.last_cleanup_ts;
                standalone_cleanup_stats_.pinned_blocked = pass.pinned_blocked;
                cumulative = standalone_cleanup_stats_;
            }
            notify_storage(storage_.get_metrics(), cumulative, pass.deleted_total);
        }
        const StorageMetrics metrics = storage_.get_metrics();
        const std::string body =
            build_storage_json(metrics, pol, cumulative, true, pass.deleted_total);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "DELETE" && path == "/api/traces") {
        const std::string inc_s = get_query_param(query, "include_pinned");
        const bool include_pinned = (inc_s == "1" || inc_s == "true");
        const bool ok = clear_handler_ ? clear_handler_(include_pinned)
                                       : storage_.clear_traces(include_pinned);
        if (ok) {
            if (!clear_handler_) {
                clear_pending_sse();
                CleanupStats cleanup;
                {
                    std::lock_guard<std::mutex> lock(policy_mu_);
                    if (include_pinned) {
                        standalone_cleanup_stats_.pinned_blocked = false;
                    }
                    cleanup = standalone_cleanup_stats_;
                }
                notify_storage(storage_.get_metrics(), cleanup, 0);
            }
            const int64_t remaining = storage_.count_traces();
            const int64_t pinned_rem = storage_.count_pinned_traces();
            char body[192];
            std::snprintf(body,
                          sizeof(body),
                          "{\"cleared\":true,\"include_pinned\":%s,\"remaining_traces\":%" PRId64
                          ",\"pinned_traces\":%" PRId64 "}",
                          include_pinned ? "true" : "false",
                          remaining,
                          pinned_rem);
            send_http_response(fd, 200, "OK", "application/json", body);
        } else {
            send_http_response(
                fd, 500, "Internal Server Error", "application/json", "{\"error\":\"clear failed\"}");
        }
        ::close(fd);
        return;
    }

    if ((method == "POST" || method == "DELETE") && path.starts_with("/api/traces/")) {
        const std::string_view rest = path.substr(12);
        const size_t slash = rest.find('/');
        if (slash != std::string_view::npos && rest.substr(slash) == "/pin") {
            const std::string_view id_part = rest.substr(0, slash);
            int64_t trace_id = 0;
            if (!parse_positive_id(id_part, trace_id)) {
                send_http_response(
                    fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid id\"}");
                ::close(fd);
                return;
            }
            const bool want_pin = (method == "POST");
            bool found = false;
            const bool ok = storage_.set_trace_pinned(trace_id, want_pin, &found);
            if (!found && ok) {
                send_http_response(
                    fd, 404, "Not Found", "application/json", "{\"error\":\"trace not found\"}");
                ::close(fd);
                return;
            }
            if (!ok) {
                send_http_response(fd,
                                   500,
                                   "Internal Server Error",
                                   "application/json",
                                   "{\"error\":\"pin update failed\"}");
                ::close(fd);
                return;
            }
            CleanupStats cleanup;
            if (cleanup_stats_provider_) {
                cleanup = cleanup_stats_provider_();
            } else {
                std::lock_guard<std::mutex> lock(policy_mu_);
                cleanup = standalone_cleanup_stats_;
            }
            notify_storage(storage_.get_metrics(), cleanup, 0, trace_id, want_pin);
            char body[96];
            std::snprintf(body,
                          sizeof(body),
                          "{\"id\":%" PRId64 ",\"pinned\":%s}",
                          trace_id,
                          want_pin ? "true" : "false");
            send_http_response(fd, 200, "OK", "application/json", body);
            ::close(fd);
            return;
        }
    }

    if (method == "GET" && path == "/api/trends") {
        TrendsQuery tq;
        const std::string window_s = get_query_param(query, "window");
        if (!parse_trends_window(window_s, tq.window_seconds)) {
            send_http_response(
                fd,
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"invalid window (expected 15m, 1h, 6h, 24h, 7d, 30d, all, or seconds)\"}");
            ::close(fd);
            return;
        }
        const std::string sort_s = get_query_param(query, "sort");
        if (!is_valid_trends_sort(sort_s)) {
            send_http_response(
                fd,
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"invalid sort (expected p95, p50, p99, avg, count, total_time, errors, or n1)\"}");
            ::close(fd);
            return;
        }
        if (!sort_s.empty()) {
            tq.sort_by = sort_s;
        }
        const std::string limit_s = get_query_param(query, "limit");
        if (!parse_clamped_positive_size(limit_s, 1, 200, tq.limit)) {
            send_http_response(
                fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid limit\"}");
            ::close(fd);
            return;
        }
        const std::string buckets_s = get_query_param(query, "buckets");
        if (!parse_clamped_positive_size(buckets_s, 4, 120, tq.bucket_count)) {
            send_http_response(
                fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid buckets\"}");
            ::close(fd);
            return;
        }
        tq.endpoint_filter = get_query_param(query, "endpoint");

        bool has_budgets = false;
        std::string b_path;
        inspector::BudgetConfig b_cfg;
        {
            std::lock_guard<std::mutex> lock(policy_mu_);
            has_budgets = has_budget_config_;
            if (has_budgets) {
                b_path = budget_config_path_;
                b_cfg = budget_config_;
            }
        }

        const TrendsResult result = storage_.get_trends(
            tq, has_budgets ? &b_cfg : nullptr, b_path);
        if (!result.ok) {
            send_http_response(fd,
                               500,
                               "Internal Server Error",
                               "application/json",
                               "{\"error\":\"failed to compute trends\"}");
            ::close(fd);
            return;
        }
        const std::string body = build_trends_json(result);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/budgets") {
        TrendsQuery tq;
        const std::string window_s = get_query_param(query, "window");
        if (!parse_trends_window(window_s, tq.window_seconds)) {
            send_http_response(
                fd,
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"invalid window (expected 15m, 1h, 6h, 24h, 7d, 30d, all, or seconds)\"}");
            ::close(fd);
            return;
        }
        tq.endpoint_filter = get_query_param(query, "endpoint");
        tq.limit = 200;
        tq.bucket_count = 4;

        bool has_budgets = false;
        std::string b_path;
        inspector::BudgetConfig b_cfg;
        {
            std::lock_guard<std::mutex> lock(policy_mu_);
            has_budgets = has_budget_config_;
            if (has_budgets) {
                b_path = budget_config_path_;
                b_cfg = budget_config_;
            }
        }
        if (!has_budgets) {
            send_http_response(fd, 200, "OK", "application/json", "{\"configured\":false}");
            ::close(fd);
            return;
        }
        const TrendsResult result = storage_.get_trends(tq, &b_cfg, b_path);
        if (!result.ok) {
            send_http_response(fd,
                               500,
                               "Internal Server Error",
                               "application/json",
                               "{\"error\":\"failed to evaluate budgets\"}");
            ::close(fd);
            return;
        }
        const std::string body = build_budgets_json(result);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/compare") {
        int64_t base_id = 0;
        int64_t target_id = 0;
        const std::string base_s = get_query_param(query, "base");
        const std::string target_s = get_query_param(query, "target");
        if (!parse_positive_id(base_s, base_id) || !parse_positive_id(target_s, target_id)) {
            send_http_response(fd,
                               400,
                               "Bad Request",
                               "application/json",
                               "{\"error\":\"base and target must be positive trace ids\"}");
            ::close(fd);
            return;
        }

        StoredTraceSummary base_summary;
        StoredTraceSummary target_summary;
        std::vector<uint8_t> base_raw;
        std::vector<uint8_t> target_raw;
        if (!storage_.get_trace_summary(base_id, base_summary) ||
            !storage_.get_trace_blob(base_id, base_raw) ||
            !storage_.get_trace_summary(target_id, target_summary) ||
            !storage_.get_trace_blob(target_id, target_raw)) {
            send_http_response(
                fd, 404, "Not Found", "application/json", "{\"error\":\"trace not found\"}");
            ::close(fd);
            return;
        }

        inspector::TraceData base_trace;
        inspector::TraceData target_trace;
        if (!inspector::deserialize_trace(base_raw, base_trace) ||
            !inspector::deserialize_trace(target_raw, target_trace)) {
            send_http_response(
                fd, 500, "Internal Server Error", "application/json", "{\"error\":\"corrupt trace\"}");
            ::close(fd);
            return;
        }

        const inspector::AnalysisResult base_analysis = inspector::analyze_trace(base_trace);
        const inspector::AnalysisResult target_analysis = inspector::analyze_trace(target_trace);
        const inspector::CompareResult cmp =
            inspector::compare_traces(base_trace, base_analysis, target_trace, target_analysis);
        const std::string body = build_compare_json(base_summary, target_summary, cmp);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/traces") {
        size_t limit = 50;
        const std::string limit_s = get_query_param(query, "limit");
        if (!limit_s.empty()) {
            const unsigned long v = std::strtoul(limit_s.c_str(), nullptr, 10);
            if (v > 0 && v <= 500) {
                limit = static_cast<size_t>(v);
            }
        }
        int64_t after_id = 0;
        const std::string after_s = get_query_param(query, "after_id");
        if (!after_s.empty()) {
            after_id = std::strtoll(after_s.c_str(), nullptr, 10);
        }
        const std::string uri_filter = get_query_param(query, "uri");
        const std::string pinned_s = get_query_param(query, "pinned");
        const bool pinned_only = (pinned_s == "1" || pinned_s == "true");
        const std::string errors_s = get_query_param(query, "errors");
        const bool errors_only = (errors_s == "1" || errors_s == "true");
        const std::string redis_s = get_query_param(query, "redis");
        const bool redis_only = (redis_s == "1" || redis_s == "true");
        const std::string trig_s = get_query_param(query, "triggered");
        const bool triggered_only = (trig_s == "1" || trig_s == "true");
        const std::string trace_id_filter = get_query_param(query, "trace_id");

        const auto traces = storage_.list_traces(limit,
                                                 uri_filter,
                                                 after_id,
                                                 pinned_only,
                                                 errors_only,
                                                 redis_only,
                                                 triggered_only,
                                                 trace_id_filter);
        std::string body = "{\"traces\":[";
        for (size_t i = 0; i < traces.size(); ++i) {
            if (i > 0) {
                body.push_back(',');
            }
            body.append(summary_to_json(traces[i]));
        }
        body.append("]}");
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path.starts_with("/api/distributed/")) {
        const std::string_view rest = path.substr(17);
        const size_t slash = rest.find('/');
        const std::string_view tid_part =
            (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
        const std::string_view sub_part =
            (slash == std::string_view::npos) ? std::string_view{} : rest.substr(slash);

        if (!sub_part.empty() && sub_part != "/otlp") {
            send_http_response(fd, 404, "Not Found", "application/json", "{\"error\":\"not found\"}");
            ::close(fd);
            return;
        }

        uint64_t tid_hi = 0;
        uint64_t tid_lo = 0;
        if (!inspector::parse_trace_id_hex(tid_part, tid_hi, tid_lo)) {
            send_http_response(fd,
                               400,
                               "Bad Request",
                               "application/json",
                               "{\"error\":\"invalid trace_id (expected 32 lowercase hex chars)\"}");
            ::close(fd);
            return;
        }

        inspector::OtelExportOptions otel_opts;
        if (sub_part == "/otlp") {
            std::string qerr;
            if (!parse_otlp_query_options(query, false, otel_opts, qerr)) {
                send_http_response(fd,
                                   400,
                                   "Bad Request",
                                   "application/json",
                                   std::string("{\"error\":\"") + json_escape(qerr) + "\"}");
                ::close(fd);
                return;
            }
        }

        const DistributedTraceResult dist = storage_.get_distributed_trace(tid_part);
        if (!dist.ok) {
            send_http_response(fd,
                               500,
                               "Internal Server Error",
                               "application/json",
                               "{\"error\":\"failed to query distributed trace\"}");
            ::close(fd);
            return;
        }
        if (!dist.found) {
            send_http_response(fd,
                               404,
                               "Not Found",
                               "application/json",
                               "{\"error\":\"distributed trace not found\"}");
            ::close(fd);
            return;
        }

        if (sub_part == "/otlp") {
            if (dist.truncated) {
                send_http_response(fd, 409, "Conflict", "application/json",
                                   R"({"error":"distributed trace exceeds the 512 request export limit"})");
                ::close(fd);
                return;
            }
            inspector::OtelJsonBatch batch;
            for (const auto& sp : dist.spans) {
                std::vector<uint8_t> raw;
                inspector::TraceData tr;
                if (!storage_.get_trace_blob(sp.summary.id, raw)) {
                    send_http_response(fd, 409, "Conflict", "application/json",
                                       R"({"error":"distributed trace changed during export"})");
                    ::close(fd);
                    return;
                }
                if (!inspector::deserialize_trace(raw, tr)) {
                    send_http_response(fd, 500, "Internal Server Error", "application/json",
                                       R"({"error":"cannot decode distributed trace member"})");
                    ::close(fd);
                    return;
                }
                batch.append(tr, inspector::analyze_trace(tr), otel_opts);
            }
            const std::string body = std::move(batch).finish();
            std::string disp = "Content-Disposition: attachment; filename=\"distributed-";
            disp.append(tid_part);
            disp.append("-otlp.json\"\r\n");
            send_http_response(fd, 200, "OK", "application/json", body, disp.c_str());
            ::close(fd);
            return;
        }

        const std::string body = build_distributed_json(dist);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path.starts_with("/api/traces/")) {
        const std::string_view rest = path.substr(12);
        const size_t slash = rest.find('/');
        const std::string_view id_part =
            (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
        const std::string_view sub_part =
            (slash == std::string_view::npos) ? std::string_view{} : rest.substr(slash);

        if (id_part.empty()) {
            send_http_response(fd, 400, "Bad Request", "application/json", "{\"error\":\"missing id\"}");
            ::close(fd);
            return;
        }
        int64_t trace_id = 0;
        if (!parse_positive_id(id_part, trace_id)) {
            send_http_response(fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid id\"}");
            ::close(fd);
            return;
        }
        const bool valid_sub = sub_part.empty() || sub_part == "/chrome-trace" ||
                               sub_part == "/diagnosis" || sub_part == "/otlp";
        if (!valid_sub) {
            send_http_response(fd, 404, "Not Found", "application/json", "{\"error\":\"not found\"}");
            ::close(fd);
            return;
        }

        inspector::OtelExportOptions otel_opts;
        if (sub_part == "/otlp") {
            std::string qerr;
            if (!parse_otlp_query_options(query, true, otel_opts, qerr)) {
                send_http_response(fd,
                                   400,
                                   "Bad Request",
                                   "application/json",
                                   std::string("{\"error\":\"") + json_escape(qerr) + "\"}");
                ::close(fd);
                return;
            }
        }

        StoredTraceSummary summary;
        std::vector<uint8_t> raw;
        const bool found = sub_part.empty()
                               ? (storage_.get_trace_summary(trace_id, summary) &&
                                  storage_.get_trace_blob(trace_id, raw))
                               : storage_.get_trace_blob(trace_id, raw);
        if (!found) {
            send_http_response(fd, 404, "Not Found", "application/json", "{\"error\":\"trace not found\"}");
            ::close(fd);
            return;
        }

        inspector::TraceData trace;
        if (!inspector::deserialize_trace(raw, trace)) {
            send_http_response(
                fd, 500, "Internal Server Error", "application/json", "{\"error\":\"corrupt trace\"}");
            ::close(fd);
            return;
        }
        const inspector::AnalysisResult analysis = inspector::analyze_trace(trace);

        if (sub_part.empty()) {
            const std::string body = build_trace_detail_json(summary, trace, analysis);
            send_http_response(fd, 200, "OK", "application/json", body);
            ::close(fd);
            return;
        }
        if (sub_part == "/diagnosis") {
            const inspector::DiagnosisResult diag = inspector::diagnose_trace(trace, analysis);
            const std::string body = inspector::diagnosis_to_json(diag, false);
            send_http_response(fd, 200, "OK", "application/json", body);
            ::close(fd);
            return;
        }
        if (sub_part == "/chrome-trace") {
            const std::string body = build_chrome_trace_json(trace, analysis);
            char disp[128];
            std::snprintf(disp,
                          sizeof(disp),
                          "Content-Disposition: attachment; filename=\"trace-%" PRId64 ".json\"\r\n",
                          trace_id);
            send_http_response(fd, 200, "OK", "application/json", body, disp);
            ::close(fd);
            return;
        }
        if (sub_part == "/otlp") {
            const std::string body =
                inspector::export_trace_to_otlp_json(trace, analysis, otel_opts);
            char disp[128];
            std::snprintf(disp,
                          sizeof(disp),
                          "Content-Disposition: attachment; filename=\"trace-%" PRId64
                          "-otlp.json\"\r\n",
                          trace_id);
            send_http_response(fd, 200, "OK", "application/json", body, disp);
            ::close(fd);
            return;
        }
    }

    // Strict allowlisted static UI assets.
    if (method == "GET" && (path == "/" || path == "/index.html" || path == "/app.js" || path == "/style.css")) {
        const char* rel = "index.html";
        const char* mime = "text/html; charset=utf-8";
        if (path == "/app.js") {
            rel = "app.js";
            mime = "application/javascript; charset=utf-8";
        } else if (path == "/style.css") {
            rel = "style.css";
            mime = "text/css; charset=utf-8";
        }

        std::string content;
        if (!ui_dir_.empty() && read_file_bytes(ui_dir_ + "/" + rel, content)) {
            send_http_response(fd, 200, "OK", mime, content);
        } else if (std::strcmp(rel, "index.html") == 0) {
            constexpr const char kFallback[] =
                "<!doctype html><html><body><h1>inspectord</h1>"
                "<p>UI directory not found. Pass --ui-dir &lt;path-to-ui&gt; or query /api/traces.</p>"
                "</body></html>";
            send_http_response(fd, 200, "OK", mime, kFallback);
        } else {
            send_http_response(fd, 404, "Not Found", "text/plain", "not found");
        }
        ::close(fd);
        return;
    }

    send_http_response(fd, 404, "Not Found", "application/json", "{\"error\":\"not found\"}");
    ::close(fd);
}

void HttpServer::run(std::atomic<bool>& stop_flag) {
    uint64_t last_ping_ns = inspector::monotonic_now_ns();

    while (!stop_flag.load(std::memory_order_relaxed)) {
        struct pollfd pfds[2];
        pfds[0].fd = listen_fd_;
        pfds[0].events = POLLIN;
        pfds[1].fd = wakeup_fd_;
        pfds[1].events = POLLIN;

        const int rc = ::poll(pfds, 2, 200);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            uint64_t val = 0;
            while (::read(wakeup_fd_, &val, sizeof(val)) > 0) {
            }
            broadcast_pending_sse();
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            while (true) {
                const int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                handle_http_client(cfd);
            }
        }

        const uint64_t now = inspector::monotonic_now_ns();
        if (now - last_ping_ns >= 15'000'000'000ULL) {
            send_sse_keepalive();
            last_ping_ns = now;
        }
    }
}

}  // namespace inspectord
