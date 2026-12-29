#include "inspector/otel_exporter.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "inspector/event.hpp"
#include "inspector/json.hpp"
#include "inspector/trace_context.hpp"

#ifndef INSPECTOR_VERSION_STR
#define INSPECTOR_VERSION_STR "0.5.0"
#endif

namespace inspector {

namespace {

constexpr int kSpanKindInternal = 1;
constexpr int kSpanKindServer = 2;
constexpr int kSpanKindClient = 3;

constexpr int kStatusCodeUnset = 0;
constexpr int kStatusCodeError = 2;

uint64_t saturating_add_u64(uint64_t a, uint64_t b) noexcept {
    if (a > std::numeric_limits<uint64_t>::max() - b) {
        return std::numeric_limits<uint64_t>::max();
    }
    return a + b;
}

uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27U)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31U);
}

uint64_t fnv1a_64(std::string_view s, uint64_t seed = 14695981039346656037ULL) noexcept {
    uint64_t h = seed;
    for (const unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

void derive_fallback_trace_id(const TraceData& trace, uint64_t& hi, uint64_t& lo) noexcept {
    uint64_t h1 = fnv1a_64(trace.method, 0xcbf29ce484222325ULL);
    h1 = fnv1a_64(trace.uri, h1 ^ trace.header.wall_start_ns);
    h1 ^= splitmix64(trace.header.duration_ns ^
                     (static_cast<uint64_t>(trace.header.pid) << 32U));
    uint64_t h2 = splitmix64(h1 ^ (static_cast<uint64_t>(trace.header.event_count) << 16U) ^
                             static_cast<uint64_t>(trace.header.symbol_count));
    hi = splitmix64(h1);
    lo = splitmix64(h2);
    if (hi == 0 && lo == 0) {
        lo = 1;
    }
}

uint64_t allocate_unique_span_id(uint64_t seed_hi,
                                 uint64_t seed_lo,
                                 uint64_t tag,
                                 uint64_t index,
                                 std::unordered_set<uint64_t>& used) {
    uint64_t salt = 0;
    for (;;) {
        const uint64_t mix = splitmix64(seed_hi ^ (tag * 0x9e3779b97f4a7c15ULL) ^ index ^
                                        splitmix64(seed_lo + salt));
        const uint64_t candidate = (mix == 0) ? 1ULL : mix;
        if (used.insert(candidate).second) {
            return candidate;
        }
        ++salt;
    }
}

const char* mode_to_str(uint8_t mode) noexcept {
    switch (mode) {
        case 0:
            return "always_on";
        case 1:
            return "deep";
        case 2:
            return "observer_only";
        default:
            return "unknown";
    }
}

std::string_view strip_query_and_fragment(std::string_view uri) noexcept {
    const size_t cut = uri.find_first_of("?#");
    return (cut == std::string_view::npos) ? uri : uri.substr(0, cut);
}

struct ParsedHostPort {
    std::string host;
    int64_t port = -1;
};

ParsedHostPort split_host_port(std::string_view raw) {
    ParsedHostPort out;
    if (raw.empty()) {
        return out;
    }
    // IPv6 literal: [::1]:8080 or [::1]
    if (raw.front() == '[') {
        const size_t close = raw.find(']');
        if (close != std::string_view::npos) {
            out.host.assign(raw.substr(1, close - 1));
            if (close + 1 < raw.size() && raw[close + 1] == ':') {
                const std::string_view port_sv = raw.substr(close + 2);
                int64_t p = 0;
                const auto [ptr, ec] =
                    std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), p);
                if (ec == std::errc{} && ptr == port_sv.data() + port_sv.size() && p > 0 &&
                    p <= 65535) {
                    out.port = p;
                }
            }
            return out;
        }
    }

    const size_t first_colon = raw.find(':');
    const size_t last_colon = raw.rfind(':');
    if (first_colon != std::string_view::npos && first_colon == last_colon) {
        const std::string_view port_sv = raw.substr(last_colon + 1);
        int64_t p = 0;
        const auto [ptr, ec] =
            std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), p);
        if (ec == std::errc{} && ptr == port_sv.data() + port_sv.size() && p > 0 && p <= 65535) {
            out.host.assign(raw.substr(0, last_colon));
            out.port = p;
            return out;
        }
    }

    out.host.assign(raw);
    return out;
}

// Extract the leading SQL operation verb (e.g. SELECT, INSERT, UPDATE, DELETE, WITH)
// while skipping leading whitespace and SQL comments.
std::string extract_sql_operation(std::string_view sql, QueryOp fallback_op) {
    size_t i = 0;
    const size_t n = sql.size();
    while (i < n) {
        while (i < n && std::isspace(static_cast<unsigned char>(sql[i])) != 0) {
            ++i;
        }
        if (i + 1 < n && sql[i] == '-' && sql[i + 1] == '-') {
            i += 2;
            while (i < n && sql[i] != '\n') {
                ++i;
            }
            continue;
        }
        if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) {
                ++i;
            }
            i = (i + 1 < n) ? (i + 2) : n;
            continue;
        }
        if (i < n && sql[i] == '#') {
            ++i;
            while (i < n && sql[i] != '\n') {
                ++i;
            }
            continue;
        }
        break;
    }

    const size_t start = i;
    while (i < n && std::isalpha(static_cast<unsigned char>(sql[i])) != 0 && (i - start) < 24) {
        ++i;
    }
    if (i > start) {
        std::string verb;
        verb.reserve(i - start);
        for (size_t k = start; k < i; ++k) {
            verb.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(sql[k]))));
        }
        return verb;
    }
    std::string fb(query_op_str(fallback_op));
    for (char& ch : fb) {
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }
    return fb;
}

// Attribute array builder helper (valid OTLP JSON KeyValue objects).
class AttrWriter {
  public:
    explicit AttrWriter(std::string& out) : out_(out) {}

    void add_string(std::string_view key, std::string_view val) {
        begin_item(key);
        out_.append("{\"stringValue\":");
        append_json_string(out_, val);
        out_.append("}}");
    }

    void add_int(std::string_view key, int64_t val) {
        begin_item(key);
        out_.append("{\"intValue\":\"");
        append_i64(val);
        out_.append("\"}}");
    }

    void add_uint(std::string_view key, uint64_t val) {
        // OTLP AnyValue.intValue is protobuf int64; clamp above INT64_MAX cleanly.
        const int64_t clamped =
            (val > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
                ? std::numeric_limits<int64_t>::max()
                : static_cast<int64_t>(val);
        add_int(key, clamped);
    }

    void add_bool(std::string_view key, bool val) {
        begin_item(key);
        out_.append("{\"boolValue\":");
        out_.append(val ? "true" : "false");
        out_.append("}}");
    }

    [[nodiscard]] bool empty() const noexcept { return count_ == 0; }

  private:
    void begin_item(std::string_view key) {
        if (count_ > 0) {
            out_.push_back(',');
        }
        ++count_;
        out_.append("{\"key\":");
        append_json_string(out_, key);
        out_.append(",\"value\":");
    }

    void append_i64(int64_t v) {
        char buf[32];
        const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec == std::errc{}) {
            out_.append(buf, static_cast<size_t>(ptr - buf));
        } else {
            out_.push_back('0');
        }
    }

    std::string& out_;
    size_t count_ = 0;
};

void append_u64_decimal(std::string& out, uint64_t v) {
    char buf[32];
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        out.append(buf, static_cast<size_t>(ptr - buf));
    } else {
        out.push_back('0');
    }
}

void append_error_event(std::string& out,
                        uint64_t base_unix_ns,
                        const ErrorRecord& err,
                        bool include_raw_errors,
                        bool& first_event) {
    if (!first_event) {
        out.push_back(',');
    }
    first_event = false;

    const uint64_t ev_ts = saturating_add_u64(base_unix_ns, err.timestamp_ns);
    out.append("{\"timeUnixNano\":\"");
    append_u64_decimal(out, ev_ts);
    out.append("\",\"name\":\"exception\",\"attributes\":[");

    AttrWriter attrs(out);
    attrs.add_string("exception.type", err.type_name.empty() ? "Error" : err.type_name);
    if (include_raw_errors) {
        attrs.add_string("exception.message", err.message);
        if (!err.stack_trace.empty()) {
            attrs.add_string("exception.stacktrace", err.stack_trace);
        }
    }
    const bool escaped = (err.flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0;
    attrs.add_bool("exception.escaped", escaped);
    attrs.add_string("inspector.error.kind", error_kind_str(err.kind));
    attrs.add_string("inspector.error.severity", error_severity_str(err.severity));
    if ((err.flags & static_cast<uint8_t>(ErrorFlags::Suppressed)) != 0) {
        attrs.add_bool("inspector.error.suppressed", true);
    }
    if (err.rethrow_count > 0) {
        attrs.add_uint("inspector.error.rethrow_count", err.rethrow_count);
    }
    const std::string_view file = !err.file.empty() ? std::string_view(err.file)
                                                    : std::string_view(err.origin_file);
    const uint32_t line = !err.file.empty() ? err.line : err.origin_line;
    if (!file.empty()) {
        attrs.add_string("code.filepath", file);
    }
    if (line > 0) {
        attrs.add_uint("code.lineno", line);
    }
    if (!err.origin_func.empty()) {
        attrs.add_string("code.function", err.origin_func);
    }

    out.append("]}");
}

// Fast O(depth * log(branching)) lookup of the deepest CallNode enclosing timestamp `ts_ns`
// within a single Fiber's tree.
uint32_t find_deepest_node_in_roots(const AnalysisResult& analysis,
                                    const std::vector<uint32_t>& roots,
                                    uint64_t ts_ns) noexcept {
    if (roots.empty()) {
        return kNoParent;
    }

    // Binary search roots by start_ns: last root with start_ns <= ts_ns.
    auto it = std::upper_bound(
        roots.begin(),
        roots.end(),
        ts_ns,
        [&](uint64_t t, uint32_t nid) { return t < analysis.nodes[nid].start_ns; });
    if (it == roots.begin()) {
        return kNoParent;
    }
    --it;
    uint32_t cur = *it;
    const CallNode* node = &analysis.nodes[cur];
    if (ts_ns < node->start_ns || ts_ns > node->end_ns) {
        return kNoParent;
    }

    // Descend greedily along children sorted by start_ns.
    for (;;) {
        const auto& kids = node->children;
        if (kids.empty()) {
            return cur;
        }
        auto kit = std::upper_bound(
            kids.begin(),
            kids.end(),
            ts_ns,
            [&](uint64_t t, uint32_t nid) { return t < analysis.nodes[nid].start_ns; });
        if (kit == kids.begin()) {
            return cur;
        }
        --kit;
        const uint32_t child_id = *kit;
        const CallNode& child = analysis.nodes[child_id];
        if (ts_ns >= child.start_ns && ts_ns <= child.end_ns) {
            cur = child_id;
            node = &child;
        } else {
            return cur;
        }
    }
}

uint32_t nearest_exported_node(const AnalysisResult& analysis,
                               const std::vector<uint8_t>& exported,
                               uint32_t node_id) noexcept {
    uint32_t cur = node_id;
    while (cur != kNoParent && cur < exported.size()) {
        if (exported[cur] != 0) {
            return cur;
        }
        cur = analysis.nodes[cur].parent_id;
    }
    return kNoParent;
}

uint32_t find_enclosing_exported_node(
    const AnalysisResult& analysis,
    const std::unordered_map<uint32_t, std::vector<uint32_t>>& roots_by_fiber,
    const std::vector<uint8_t>& exported,
    uint64_t ts_ns,
    uint32_t fiber_id) noexcept {
    const auto it = roots_by_fiber.find(fiber_id);
    if (it == roots_by_fiber.end()) {
        return kNoParent;
    }
    const auto raw = find_deepest_node_in_roots(analysis, it->second, ts_ns);
    return nearest_exported_node(analysis, exported, raw);
}

void append_resource_span(std::string& out,
                          const TraceData& trace,
                          const AnalysisResult& analysis,
                          const OtelExportOptions& options,
                          OtelExportStats& stats) {
    ++stats.trace_count;

    // 1. Resolve W3C trace_id, root span_id, and parent_span_id.
    uint64_t trace_id_hi = trace.trace_context.trace_id_hi;
    uint64_t trace_id_lo = trace.trace_context.trace_id_lo;
    if (!trace.trace_context.has_trace_id()) {
        derive_fallback_trace_id(trace, trace_id_hi, trace_id_lo);
    }

    std::unordered_set<uint64_t> used_span_ids;
    used_span_ids.reserve(128 + trace.queries.size() + trace.http_requests.size() +
                          trace.redis_commands.size());
    used_span_ids.insert(0);

    const uint64_t parent_span_id = trace.trace_context.parent_span_id;
    if (parent_span_id != 0) {
        used_span_ids.insert(parent_span_id);
    }

    uint64_t root_span_id = trace.trace_context.span_id;
    if (root_span_id == 0 || !used_span_ids.insert(root_span_id).second) {
        root_span_id = allocate_unique_span_id(trace_id_hi, trace_id_lo, 1, 0, used_span_ids);
    }

    // Position i repeats across services. Use the request span as a namespace so
    // exporting a trace alone or in any batch order yields the same child IDs.
    const uint64_t request_seed = trace_id_lo ^ splitmix64(root_span_id);

    // Pre-reserve propagated outbound HTTP child_span_ids BEFORE deriving any synthetic IDs
    // so downstream services' parentSpanId always matches the outbound HTTP CLIENT spanId.
    std::vector<uint64_t> http_span_ids(trace.http_requests.size(), 0);
    for (size_t i = 0; i < trace.http_requests.size(); ++i) {
        const uint64_t cid = trace.http_requests[i].child_span_id;
        if (cid != 0 && used_span_ids.insert(cid).second) {
            http_span_ids[i] = cid;
        }
    }
    for (size_t i = 0; i < trace.http_requests.size(); ++i) {
        if (http_span_ids[i] == 0) {
            http_span_ids[i] = allocate_unique_span_id(
                trace_id_hi, request_seed, 4, static_cast<uint64_t>(i), used_span_ids);
        }
    }

    // 2. Symbol lookup map.
    std::unordered_map<uint32_t, const Symbol*> sym_by_id;
    sym_by_id.reserve(trace.symbols.size() * 2 + 1);
    for (const auto& sym : trace.symbols) {
        sym_by_id[sym.id] = &sym;
    }

    // 3. Select PHP spans to export (respecting include_php_spans, min_php_span_ns, max_php_spans).
    const size_t n_nodes = analysis.nodes.size();
    std::vector<uint8_t> php_exported(n_nodes, 0);
    std::vector<uint32_t> php_order;
    if (options.include_php_spans && n_nodes > 0) {
        std::vector<uint32_t> eligible;
        eligible.reserve(n_nodes);
        for (size_t i = 0; i < n_nodes; ++i) {
            const auto& node = analysis.nodes[i];
            const bool unwound = (node.flags & static_cast<uint8_t>(EventFlags::Unwound)) != 0;
            if (node.wall_ns >= options.min_php_span_ns || unwound) {
                eligible.push_back(static_cast<uint32_t>(i));
            }
        }
        if (options.max_php_spans > 0 && eligible.size() > options.max_php_spans) {
            std::partial_sort(
                eligible.begin(),
                eligible.begin() + static_cast<std::ptrdiff_t>(options.max_php_spans),
                eligible.end(),
                [&](uint32_t a, uint32_t b) {
                    const auto& na = analysis.nodes[a];
                    const auto& nb = analysis.nodes[b];
                    if (na.wall_ns != nb.wall_ns) {
                        return na.wall_ns > nb.wall_ns;
                    }
                    if (na.depth != nb.depth) {
                        return na.depth < nb.depth;
                    }
                    return a < b;
                });
            eligible.resize(options.max_php_spans);
            std::sort(eligible.begin(), eligible.end());
        }
        for (const uint32_t id : eligible) {
            php_exported[id] = 1;
        }
        php_order = std::move(eligible);
        stats.php_spans_pruned += static_cast<uint64_t>(n_nodes - php_order.size());
    } else if (n_nodes > 0) {
        stats.php_spans_pruned += static_cast<uint64_t>(n_nodes);
    }

    // Assign unique span IDs to exported PHP nodes.
    std::vector<uint64_t> php_span_ids(n_nodes, 0);
    for (const uint32_t nid : php_order) {
        php_span_ids[nid] = allocate_unique_span_id(
            trace_id_hi, request_seed, 2, static_cast<uint64_t>(nid), used_span_ids);
    }

    // Build per-Fiber sorted root index for fast O(depth * log B) enclosing-span lookup.
    std::unordered_map<uint32_t, std::vector<uint32_t>> roots_by_fiber;
    if (!php_order.empty()) {
        for (const uint32_t rid : analysis.root_nodes) {
            if (rid < n_nodes) {
                roots_by_fiber[analysis.nodes[rid].fiber_id].push_back(rid);
            }
        }
        for (auto& [fid, roots] : roots_by_fiber) {
            (void)fid;
            std::sort(roots.begin(), roots.end(), [&](uint32_t a, uint32_t b) {
                return analysis.nodes[a].start_ns < analysis.nodes[b].start_ns;
            });
        }
    }

    // SQL/HTTP lack a fiber_id. Use the FiberSwitch history at I/O start,
    // including switches back to main. Suspended frames overlap in wall time.
    std::vector<std::pair<uint64_t, uint32_t>> switches;
    if (!php_order.empty() && analysis.fiber_switches > 0 &&
        (!trace.queries.empty() || !trace.http_requests.empty())) {
        switches.reserve(analysis.fiber_switches);
        uint64_t ts = 0;
        for (const auto& ev : trace.events) {
            ts = std::max(ts, ev.timestamp_ns);
            if (ev.type == EventType::FiberSwitch) {
                switches.emplace_back(ts, ev.symbol_id);
            }
        }
    }
    auto active_fiber = [&](uint64_t ts) -> uint32_t {
        auto it = std::upper_bound(switches.begin(), switches.end(), ts,
                                   [](uint64_t t, const auto& sw) { return t < sw.first; });
        if (it == switches.begin()) return 0;
        return (--it)->second;
    };

    // 4. Map error records onto their enclosing exported PHP span (or root span).
    std::vector<size_t> root_error_indices;
    std::unordered_map<uint32_t, std::vector<size_t>> node_error_indices;
    for (size_t i = 0; i < trace.errors.size(); ++i) {
        const auto& err = trace.errors[i];
        const uint32_t enc = find_enclosing_exported_node(
            analysis,
            roots_by_fiber,
            php_exported,
            err.timestamp_ns,
            err.fiber_id);
        if (enc != kNoParent) {
            node_error_indices[enc].push_back(i);
        } else {
            root_error_indices.push_back(i);
        }
    }

    // 5. Resolve service.name.
    std::string service_name;
    if (options.override_service_name && !options.service_name.empty()) {
        service_name = sanitize_service_name(options.service_name);
    } else if (!trace.trace_context.service_name.empty()) {
        service_name = trace.trace_context.service_name;
    } else if (!options.service_name.empty()) {
        service_name = sanitize_service_name(options.service_name);
    }
    if (service_name.empty()) {
        service_name = "php-app";
    }

    const std::string trace_id_hex = format_trace_id(trace_id_hi, trace_id_lo);
    const std::string root_span_hex = format_span_id(root_span_id);
    const uint64_t base_unix_ns = trace.header.wall_start_ns;

    // 6. Emit ResourceSpans object.
    out.append("{\"resource\":{\"attributes\":[");
    {
        AttrWriter rattrs(out);
        rattrs.add_string("service.name", service_name);
        rattrs.add_string("telemetry.sdk.name", "inspectord");
        rattrs.add_string("telemetry.sdk.language", "php");
        rattrs.add_string("telemetry.sdk.version", INSPECTOR_VERSION_STR);
        if (trace.header.pid != 0) {
            rattrs.add_uint("process.pid", trace.header.pid);
        }
        std::unordered_set<std::string_view> extra_keys;
        for (const auto& [k, v] : options.resource_attributes) {
            if (k.empty() || k == "service.name" || k == "telemetry.sdk.name" ||
                k == "telemetry.sdk.language" || k == "telemetry.sdk.version" ||
                (k == "process.pid" && trace.header.pid != 0) || !extra_keys.insert(k).second) {
                continue;
            }
            rattrs.add_string(k, v);
        }
    }
    out.append("]},\"scopeSpans\":[{\"scope\":{\"name\":\"inspectord\",\"version\":");
    append_json_string(out, INSPECTOR_VERSION_STR);
    out.append("},\"spans\":[");

    bool first_span = true;
    auto begin_span = [&](const std::string& span_hex,
                          uint64_t parent_id,
                          std::string_view name,
                          int kind,
                          uint64_t start_unix_ns,
                          uint64_t end_unix_ns) {
        if (!first_span) {
            out.push_back(',');
        }
        first_span = false;
        ++stats.total_spans;

        if (end_unix_ns < start_unix_ns) {
            end_unix_ns = start_unix_ns;
        }

        out.append("{\"traceId\":\"");
        out.append(trace_id_hex);
        out.append("\",\"spanId\":\"");
        out.append(span_hex);
        out.push_back('"');
        if (parent_id != 0) {
            out.append(",\"parentSpanId\":\"");
            out.append(format_span_id(parent_id));
            out.push_back('"');
        }
        out.append(",\"name\":");
        append_json_string(out, name.empty() ? std::string_view("<unknown>") : name);
        out.append(",\"kind\":");
        out.append(std::to_string(kind));
        if (trace.trace_context.has_trace_id()) {
            out.append(",\"flags\":");
            append_u64_decimal(out, trace.trace_context.trace_flags);
        }
        out.append(",\"startTimeUnixNano\":\"");
        append_u64_decimal(out, start_unix_ns);
        out.append("\",\"endTimeUnixNano\":\"");
        append_u64_decimal(out, end_unix_ns);
        out.push_back('"');
    };

    // 7. Root request span.
    const bool is_cli = (trace.method == "CLI" || trace.method.empty());
    const std::string_view root_path_raw =
        is_cli ? std::string_view(trace.uri) : strip_query_and_fragment(trace.uri);
    std::string root_name;
    if (is_cli) {
        root_name = "CLI ";
        root_name.append(trace.uri.empty() ? "<script>" : trace.uri);
    } else {
        const std::string norm_path = normalize_http_path(root_path_raw);
        root_name = trace.method;
        root_name.push_back(' ');
        root_name.append(norm_path.empty() ? "/" : norm_path);
    }

    const uint64_t root_end_ns = saturating_add_u64(base_unix_ns, trace.header.duration_ns);
    begin_span(root_span_hex,
               parent_span_id,
               root_name,
               is_cli ? kSpanKindInternal : kSpanKindServer,
               base_unix_ns,
               root_end_ns);

    out.append(",\"attributes\":[");
    {
        AttrWriter attrs(out);
        if (!is_cli) {
            attrs.add_string("http.request.method", trace.method);
            attrs.add_string("url.path", root_path_raw.empty() ? "/" : root_path_raw);
        } else if (!trace.uri.empty()) {
            attrs.add_string("process.command_line", trace.uri);
        }
        attrs.add_string("inspector.mode", mode_to_str(trace.header.mode));
        if (trace.header.peak_memory_bytes > 0) {
            attrs.add_uint("inspector.peak_memory_bytes", trace.header.peak_memory_bytes);
        }
        attrs.add_uint("inspector.total_calls", analysis.total_calls);
        if (analysis.query_analysis.total_queries > 0) {
            attrs.add_uint("inspector.sql_count", analysis.query_analysis.total_queries);
        }
        if (analysis.http_analysis.total_requests > 0) {
            attrs.add_uint("inspector.http_count", analysis.http_analysis.total_requests);
        }
        if (analysis.redis_analysis.total_commands > 0) {
            attrs.add_uint("inspector.redis_count", analysis.redis_analysis.total_commands);
        }
        if (analysis.error_analysis.total_errors > 0) {
            attrs.add_uint("inspector.error_count", analysis.error_analysis.total_errors);
        }
        if (analysis.incomplete) {
            attrs.add_bool("inspector.incomplete", true);
        }
        if ((trace.header.flags & static_cast<uint8_t>(TraceFlags::Truncated)) != 0) {
            attrs.add_bool("inspector.truncated", true);
        }
        if (analysis.has_total_net_memory) {
            attrs.add_int("inspector.net_memory_bytes", analysis.total_net_memory_bytes);
        }
        if (analysis.has_total_alloc) {
            attrs.add_uint("inspector.alloc_bytes", analysis.total_alloc_bytes);
            attrs.add_uint("inspector.alloc_count", analysis.total_alloc_count);
            if (analysis.has_total_net_memory) {
                attrs.add_uint("inspector.freed_bytes", analysis.total_freed_bytes);
            }
        }
    }
    out.push_back(']');

    if (!root_error_indices.empty()) {
        out.append(",\"events\":[");
        bool first_ev = true;
        for (const size_t eidx : root_error_indices) {
            append_error_event(
                out, base_unix_ns, trace.errors[eidx], options.include_raw_errors, first_ev);
            ++stats.error_events;
        }
        out.push_back(']');
    }

    const bool root_error =
        analysis.error_analysis.uncaught_count > 0 || analysis.error_analysis.fatal_count > 0;
    if (root_error) {
        std::string err_msg = "PHP uncaught exception or fatal error";
        for (const auto& e : trace.errors) {
            const bool is_uncaught = (e.flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0;
            const bool is_fatal = (e.severity == ErrorSeverity::Fatal);
            if (is_uncaught || is_fatal) {
                err_msg = e.type_name.empty() ? "Error" : e.type_name;
                if (options.include_raw_errors && !e.message.empty()) {
                    err_msg.append(": ");
                    err_msg.append(e.message);
                }
                break;
            }
        }
        out.append(",\"status\":{\"code\":");
        out.append(std::to_string(kStatusCodeError));
        out.append(",\"message\":");
        append_json_string(out, err_msg);
        out.push_back('}');
    } else {
        out.append(",\"status\":{\"code\":");
        out.append(std::to_string(kStatusCodeUnset));
        out.push_back('}');
    }
    out.push_back('}');

    // 8. Exported PHP function spans (SPAN_KIND_INTERNAL).
    for (const uint32_t nid : php_order) {
        const auto& node = analysis.nodes[nid];
        const Symbol* sym = nullptr;
        const auto sit = sym_by_id.find(node.symbol_id);
        if (sit != sym_by_id.end()) {
            sym = sit->second;
        }

        // Re-parent cleanly to nearest exported ancestor or root_span_id.
        const uint32_t exp_parent = nearest_exported_node(analysis, php_exported, node.parent_id);
        const uint64_t pid_val = (exp_parent != kNoParent) ? php_span_ids[exp_parent] : root_span_id;

        const uint64_t s_ns = saturating_add_u64(base_unix_ns, node.start_ns);
        const uint64_t e_ns = saturating_add_u64(base_unix_ns, node.end_ns);
        const std::string_view fn_name =
            (sym != nullptr && !sym->name.empty()) ? std::string_view(sym->name)
                                                   : std::string_view("<unknown>");

        begin_span(format_span_id(php_span_ids[nid]), pid_val, fn_name, kSpanKindInternal, s_ns, e_ns);
        ++stats.php_spans;

        out.append(",\"attributes\":[");
        {
            AttrWriter attrs(out);
            attrs.add_string("code.function", fn_name);
            if (sym != nullptr && !sym->filename.empty()) {
                attrs.add_string("code.filepath", sym->filename);
            }
            if (sym != nullptr && sym->line > 0) {
                attrs.add_uint("code.lineno", sym->line);
            }
            attrs.add_uint("inspector.self_ns", node.observed_self_ns);
            attrs.add_uint("inspector.active_ns", node.active_ns);
            if (node.suspended_ns > 0) {
                attrs.add_uint("inspector.suspended_ns", node.suspended_ns);
            }
            if (node.fiber_id > 0) {
                attrs.add_uint("inspector.fiber_id", node.fiber_id);
            }
            if ((node.flags & static_cast<uint8_t>(EventFlags::Internal)) != 0) {
                attrs.add_bool("inspector.internal", true);
            }
            if (node.unclosed) {
                attrs.add_bool("inspector.unclosed", true);
            }
            if (analysis.has_memory) {
                attrs.add_int("inspector.net_memory_bytes", node.net_memory_bytes);
                attrs.add_int("inspector.self_memory_bytes", node.self_memory_bytes);
            }
            if (analysis.has_alloc) {
                attrs.add_uint("inspector.alloc_bytes", node.alloc_bytes);
                attrs.add_uint("inspector.self_alloc_bytes", node.self_alloc_bytes);
                attrs.add_uint("inspector.alloc_count", node.alloc_count);
                attrs.add_uint("inspector.self_alloc_count", node.self_alloc_count);
                if (analysis.has_memory) {
                    attrs.add_uint("inspector.freed_bytes", node.freed_bytes);
                }
            }
        }
        out.push_back(']');

        const auto eit = node_error_indices.find(nid);
        if (eit != node_error_indices.end() && !eit->second.empty()) {
            out.append(",\"events\":[");
            bool first_ev = true;
            for (const size_t eidx : eit->second) {
                append_error_event(
                    out, base_unix_ns, trace.errors[eidx], options.include_raw_errors, first_ev);
                ++stats.error_events;
            }
            out.push_back(']');
        }

        const bool unwound = (node.flags & static_cast<uint8_t>(EventFlags::Unwound)) != 0;
        if (unwound) {
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeError));
            out.append(",\"message\":\"exception unwound\"}");
        } else {
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeUnset));
            out.push_back('}');
        }
        out.push_back('}');
    }

    // 9. SQL query spans (SPAN_KIND_CLIENT).
    for (size_t i = 0; i < trace.queries.size(); ++i) {
        const auto& q = trace.queries[i];
        const uint64_t sid = allocate_unique_span_id(
            trace_id_hi, request_seed, 3, static_cast<uint64_t>(i), used_span_ids);
        const uint32_t enc = find_enclosing_exported_node(
            analysis,
            roots_by_fiber,
            php_exported,
            q.start_ns,
            active_fiber(q.start_ns));
        const uint64_t pid_val = (enc != kNoParent) ? php_span_ids[enc] : root_span_id;

        const std::string op_verb = extract_sql_operation(q.sql, q.op);
        std::string span_name = "SQL ";
        span_name.append(op_verb);

        const uint64_t s_ns = saturating_add_u64(base_unix_ns, q.start_ns);
        const uint64_t e_ns = saturating_add_u64(s_ns, q.duration_ns);
        begin_span(format_span_id(sid), pid_val, span_name, kSpanKindClient, s_ns, e_ns);
        ++stats.sql_spans;

        const QueryDriver drv = query_driver(q.flags);
        const char* db_system = (drv == QueryDriver::PgSQL)
                                    ? "postgresql"
                                    : (drv == QueryDriver::MySQLi ? "mysql" : "other_sql");
        const bool is_async = (q.flags & static_cast<uint8_t>(QueryFlags::Async)) != 0;
        const bool is_err = (q.flags & static_cast<uint8_t>(QueryFlags::Error)) != 0;
        const std::string query_text = options.include_raw_sql ? q.sql : fingerprint_sql(q.sql);

        out.append(",\"attributes\":[");
        {
            AttrWriter attrs(out);
            attrs.add_string("db.system", db_system);
            attrs.add_string("db.operation.name", op_verb);
            // A fingerprint is for grouping. Without the SQL dialect, quoted
            // identifiers may be literal values and escapes may be ambiguous.
            if (options.include_raw_sql || q.sql.find_first_of("\"$#\\\\") == std::string::npos) {
                attrs.add_string("db.query.text", query_text);
            }
            attrs.add_string("inspector.db.driver", query_driver_str(q.flags));
            attrs.add_string("inspector.db.op", query_op_str(q.op));
            if (is_async) {
                attrs.add_bool("inspector.db.async", true);
            }
            if (!q.origin_file.empty()) {
                attrs.add_string("code.filepath", q.origin_file);
            }
            if (q.origin_line > 0) {
                attrs.add_uint("code.lineno", q.origin_line);
            }
            if (!q.origin_func.empty()) {
                attrs.add_string("code.function", q.origin_func);
            }
        }
        out.push_back(']');

        if (is_err) {
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeError));
            out.append(",\"message\":\"SQL query error\"}");
        } else {
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeUnset));
            out.push_back('}');
        }
        out.push_back('}');
    }

    // 10. Outbound HTTP spans (SPAN_KIND_CLIENT, preserving W3C child_span_id for stitching).
    for (size_t i = 0; i < trace.http_requests.size(); ++i) {
        const auto& h = trace.http_requests[i];
        const uint64_t sid = http_span_ids[i];
        const uint32_t enc = find_enclosing_exported_node(
            analysis,
            roots_by_fiber,
            php_exported,
            h.start_ns,
            active_fiber(h.start_ns));
        const uint64_t pid_val = (enc != kNoParent) ? php_span_ids[enc] : root_span_id;

        const std::string_view http_method =
            h.method.empty() ? std::string_view("GET") : std::string_view(h.method);
        const std::string norm_path = normalize_http_path(h.path);
        std::string span_name(http_method);
        span_name.push_back(' ');
        span_name.append(norm_path.empty() ? "/" : norm_path);

        const uint64_t s_ns = saturating_add_u64(base_unix_ns, h.start_ns);
        const uint64_t e_ns = saturating_add_u64(s_ns, h.duration_ns);
        begin_span(format_span_id(sid), pid_val, span_name, kSpanKindClient, s_ns, e_ns);
        ++stats.http_spans;

        const ParsedHostPort hp = split_host_port(h.host);
        const bool is_err = (h.flags & static_cast<uint8_t>(HttpFlags::Error)) != 0 ||
                            h.curl_errno != 0 || h.status_code >= 400;

        out.append(",\"attributes\":[");
        {
            AttrWriter attrs(out);
            attrs.add_string("http.request.method", http_method);
            if (!hp.host.empty()) {
                attrs.add_string("server.address", hp.host);
            }
            if (hp.port > 0) {
                attrs.add_int("server.port", hp.port);
            }
            attrs.add_string("url.path", h.path.empty() ? "/" : h.path);
            if (h.status_code > 0) {
                attrs.add_uint("http.response.status_code", h.status_code);
            }
            if (h.curl_errno > 0) {
                attrs.add_uint("inspector.http.curl_errno", h.curl_errno);
                attrs.add_string("error.type", "curl_errno_" + std::to_string(h.curl_errno));
            } else if (h.status_code >= 400) {
                attrs.add_string("error.type", std::to_string(h.status_code));
            }
            if ((h.flags & static_cast<uint8_t>(HttpFlags::Async)) != 0) {
                attrs.add_bool("inspector.http.async", true);
            }
            if (h.dns_ns > 0) attrs.add_uint("inspector.http.dns_ns", h.dns_ns);
            if (h.connect_ns > 0) attrs.add_uint("inspector.http.connect_ns", h.connect_ns);
            if (h.tls_ns > 0) attrs.add_uint("inspector.http.tls_ns", h.tls_ns);
            if (h.ttfb_ns > 0) attrs.add_uint("inspector.http.ttfb_ns", h.ttfb_ns);
            if (h.download_ns > 0) attrs.add_uint("inspector.http.download_ns", h.download_ns);
            if (h.upload_bytes > 0) attrs.add_uint("inspector.http.upload_bytes", h.upload_bytes);
            if (h.download_bytes > 0) {
                attrs.add_uint("inspector.http.download_bytes", h.download_bytes);
            }
            if (!h.origin_file.empty()) {
                attrs.add_string("code.filepath", h.origin_file);
            }
            if (h.origin_line > 0) {
                attrs.add_uint("code.lineno", h.origin_line);
            }
            if (!h.origin_func.empty()) {
                attrs.add_string("code.function", h.origin_func);
            }
        }
        out.push_back(']');

        if (is_err) {
            std::string msg = h.curl_errno > 0
                                  ? ("cURL error #" + std::to_string(h.curl_errno))
                                  : (h.status_code >= 400
                                         ? ("HTTP " + std::to_string(h.status_code))
                                         : "HTTP request error");
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeError));
            out.append(",\"message\":");
            append_json_string(out, msg);
            out.push_back('}');
        } else {
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeUnset));
            out.push_back('}');
        }
        out.push_back('}');
    }

    // 11. Redis command spans (SPAN_KIND_CLIENT).
    for (size_t i = 0; i < trace.redis_commands.size(); ++i) {
        const auto& r = trace.redis_commands[i];
        const uint64_t sid = allocate_unique_span_id(
            trace_id_hi, request_seed, 5, static_cast<uint64_t>(i), used_span_ids);
        const uint32_t enc = find_enclosing_exported_node(
            analysis,
            roots_by_fiber,
            php_exported,
            r.start_ns,
            r.fiber_id);
        const uint64_t pid_val = (enc != kNoParent) ? php_span_ids[enc] : root_span_id;

        const std::string_view cmd =
            r.command.empty() ? std::string_view("REDIS") : std::string_view(r.command);
        std::string span_name = "REDIS ";
        span_name.append(cmd);

        const uint64_t s_ns = saturating_add_u64(base_unix_ns, r.start_ns);
        const uint64_t e_ns = saturating_add_u64(s_ns, r.duration_ns);
        begin_span(format_span_id(sid), pid_val, span_name, kSpanKindClient, s_ns, e_ns);
        ++stats.redis_spans;

        const bool is_err = (r.flags & static_cast<uint8_t>(RedisFlags::Error)) != 0;
        const bool is_pipe = (r.flags & static_cast<uint8_t>(RedisFlags::Pipeline)) != 0;
        const bool is_hit = (r.flags & static_cast<uint8_t>(RedisFlags::Hit)) != 0;
        const bool is_miss = (r.flags & static_cast<uint8_t>(RedisFlags::Miss)) != 0;
        const ParsedHostPort hp = split_host_port(r.host);

        std::string stmt(cmd);
        if (!r.key_pattern.empty()) {
            stmt.push_back(' ');
            stmt.append(r.key_pattern);
        }

        out.append(",\"attributes\":[");
        {
            AttrWriter attrs(out);
            attrs.add_string("db.system", "redis");
            attrs.add_string("db.operation.name", cmd);
            attrs.add_string("db.query.text", stmt);
            attrs.add_uint("db.redis.database_index", r.db_index);
            if (!hp.host.empty()) {
                attrs.add_string("server.address", hp.host);
            }
            if (hp.port > 0) {
                attrs.add_int("server.port", hp.port);
            }
            attrs.add_string("inspector.redis.client", redis_client_str(r.client));
            if (!r.key_pattern.empty()) {
                attrs.add_string("inspector.redis.key_pattern", r.key_pattern);
            }
            if (is_pipe) {
                attrs.add_bool("inspector.redis.pipeline", true);
            }
            if (r.batch_size > 1) {
                attrs.add_uint("inspector.redis.batch_size", r.batch_size);
            }
            if (is_hit || is_miss) {
                attrs.add_bool("inspector.redis.cache_hit", is_hit);
            }
            if (!r.origin_file.empty()) {
                attrs.add_string("code.filepath", r.origin_file);
            }
            if (r.origin_line > 0) {
                attrs.add_uint("code.lineno", r.origin_line);
            }
            if (!r.origin_func.empty()) {
                attrs.add_string("code.function", r.origin_func);
            }
        }
        out.push_back(']');

        if (is_err) {
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeError));
            out.append(",\"message\":\"Redis command error\"}");
        } else {
            out.append(",\"status\":{\"code\":");
            out.append(std::to_string(kStatusCodeUnset));
            out.push_back('}');
        }
        out.push_back('}');
    }

    out.append("]}]}");
}

}  // namespace

std::string export_resource_span_json(const TraceData& trace,
                                      const AnalysisResult& analysis,
                                      const OtelExportOptions& options,
                                      OtelExportStats* stats) {
    OtelExportStats local_stats;
    std::string out;
    out.reserve(4096);
    append_resource_span(out, trace, analysis, options, local_stats);
    if (stats != nullptr) {
        *stats = local_stats;
    }
    return out;
}

std::string export_trace_to_otlp_json(const TraceData& trace,
                                      const AnalysisResult& analysis,
                                      const OtelExportOptions& options,
                                      OtelExportStats* stats) {
    const OtelTraceInput input{&trace, &analysis};
    return export_traces_to_otlp_json(std::span<const OtelTraceInput>(&input, 1), options, stats);
}

std::string export_traces_to_otlp_json(std::span<const OtelTraceInput> traces,
                                       const OtelExportOptions& options,
                                       OtelExportStats* stats) {
    OtelJsonBatch batch;
    for (const auto& item : traces) {
        if (item.trace != nullptr && item.analysis != nullptr) {
            batch.append(*item.trace, *item.analysis, options);
        }
    }
    return std::move(batch).finish(stats);
}

void OtelJsonBatch::append(const TraceData& trace, const AnalysisResult& analysis,
                           const OtelExportOptions& options) {
    if (stats_.trace_count != 0) out_.push_back(',');
    append_resource_span(out_, trace, analysis, options, stats_);
}

std::string OtelJsonBatch::finish(OtelExportStats* stats) && {
    out_.append("]}");
    if (stats != nullptr) *stats = stats_;
    return std::move(out_);
}

}  // namespace inspector
