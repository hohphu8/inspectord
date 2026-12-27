#include "inspector/budget_config.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>

#include "inspector/trigger.hpp"

namespace inspector {

namespace {

std::string_view trim_sv(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

std::string to_upper_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string strip_yaml_comment(std::string_view line) {
    bool in_single = false;
    bool in_double = false;
    bool escape = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_double) {
            if (escape) {
                escape = false;
            } else if (c == '\\') {
                escape = true;
            } else if (c == '"') {
                in_double = false;
            }
            continue;
        }
        if (in_single) {
            if (c == '\'') {
                if (i + 1 < line.size() && line[i + 1] == '\'') {
                    ++i;  // Escaped '' inside single quotes
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if (c == '"') {
            in_double = true;
        } else if (c == '\'') {
            in_single = true;
        } else if (c == '#' && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
            return std::string(line.substr(0, i));
        }
    }
    return std::string(line);
}

bool unquote_yaml_scalar(std::string_view raw, std::string& out, std::string& err) {
    raw = trim_sv(raw);
    out.clear();
    if (raw.empty()) {
        return true;
    }
    if (raw.front() == '"') {
        if (raw.size() < 2 || raw.back() != '"') {
            err = "unterminated double-quoted string";
            return false;
        }
        out.reserve(raw.size() - 2);
        for (size_t i = 1; i + 1 < raw.size(); ++i) {
            if (raw[i] == '\\' && i + 2 < raw.size()) {
                ++i;
                switch (raw[i]) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case 'n': out.push_back('\n'); break;
                    case 't': out.push_back('\t'); break;
                    case 'r': out.push_back('\r'); break;
                    default: out.push_back(raw[i]); break;
                }
            } else {
                out.push_back(raw[i]);
            }
        }
        return true;
    }
    if (raw.front() == '\'') {
        if (raw.size() < 2 || raw.back() != '\'') {
            err = "unterminated single-quoted string";
            return false;
        }
        out.reserve(raw.size() - 2);
        for (size_t i = 1; i + 1 < raw.size(); ++i) {
            if (raw[i] == '\'' && i + 2 < raw.size() && raw[i + 1] == '\'') {
                out.push_back('\'');
                ++i;
            } else {
                out.push_back(raw[i]);
            }
        }
        return true;
    }
    out.assign(raw);
    return true;
}

// Splits a YAML mapping line "key: value" respecting quoted keys (e.g. "GET /api/posts":).
bool split_yaml_kv(std::string_view content,
                   std::string& key_out,
                   std::string_view& val_out,
                   std::string& err) {
    bool in_single = false;
    bool in_double = false;
    bool escape = false;
    size_t colon = std::string_view::npos;

    for (size_t i = 0; i < content.size(); ++i) {
        const char c = content[i];
        if (in_double) {
            if (escape) {
                escape = false;
            } else if (c == '\\') {
                escape = true;
            } else if (c == '"') {
                in_double = false;
            }
            continue;
        }
        if (in_single) {
            if (c == '\'') {
                if (i + 1 < content.size() && content[i + 1] == '\'') {
                    ++i;
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if (c == '"') {
            in_double = true;
        } else if (c == '\'') {
            in_single = true;
        } else if (c == ':' && (i + 1 == content.size() || content[i + 1] == ' ' || content[i + 1] == '\t')) {
            colon = i;
            break;
        }
    }

    if (in_single || in_double) {
        err = "unterminated quoted key";
        return false;
    }
    if (colon == std::string_view::npos) {
        err = "expected 'key: value' mapping entry";
        return false;
    }

    const std::string_view raw_key = trim_sv(content.substr(0, colon));
    if (raw_key.empty()) {
        err = "empty mapping key";
        return false;
    }
    if (!unquote_yaml_scalar(raw_key, key_out, err)) {
        return false;
    }
    if (key_out.empty()) {
        err = "empty mapping key";
        return false;
    }
    val_out = trim_sv(content.substr(colon + 1));
    return true;
}

bool parse_u32_strict(std::string_view s, uint32_t& out) noexcept {
    s = trim_sv(s);
    if (s.empty() || s.front() == '-' || s.front() == '+') {
        return false;
    }
    uint32_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return false;
    }
    out = v;
    return true;
}

bool parse_bool_strict(std::string_view s, bool& out) {
    const std::string lc = to_lower_ascii(trim_sv(s));
    if (lc == "true" || lc == "yes" || lc == "on" || lc == "1") {
        out = true;
        return true;
    }
    if (lc == "false" || lc == "no" || lc == "off" || lc == "0") {
        out = false;
        return true;
    }
    return false;
}

struct ShorthandMapping {
    std::string_view yaml_key;
    std::string_view metric;
    std::string_view op;
};

constexpr ShorthandMapping kShorthands[] = {
    {"p50_duration",          "duration.p50",       "<="},
    {"p95_duration",          "duration.p95",       "<="},
    {"p99_duration",          "duration.p99",       "<="},
    {"max_duration",          "duration.max",       "<="},
    {"p50_peak_memory",       "peak_memory.p50",    "<="},
    {"p95_peak_memory",       "peak_memory.p95",    "<="},
    {"max_peak_memory",       "peak_memory.max",    "<="},
    {"max_net_memory",        "net_memory.max",     "<="},
    {"p95_alloc_bytes",       "alloc_bytes.p95",    "<="},
    {"max_alloc_bytes",       "alloc_bytes.max",    "<="},
    {"max_alloc_count",       "alloc_count.max",    "<="},
    {"p95_queries",           "queries.p95",        "<="},
    {"max_queries",           "queries.max",        "<="},
    {"p95_sql_time",          "sql_time.p95",       "<="},
    {"max_sql_time",          "sql_time.max",       "<="},
    {"max_n_plus_one",        "n_plus_one",         "<="},
    {"max_sql_errors",        "sql_errors",         "<="},
    {"max_http_requests",     "http_requests.max",  "<="},
    {"p95_http_wall",         "http_wall.p95",      "<="},
    {"max_http_wall",         "http_wall.max",      "<="},
    {"max_http_errors",       "http_errors",        "<="},
    {"max_redis_commands",    "redis_commands.max", "<="},
    {"max_redis_time",        "redis_time.max",     "<="},
    {"max_redis_errors",      "redis_errors",       "<="},
    {"max_errors",            "errors",             "<="},
    {"max_uncaught_errors",   "uncaught_errors",    "<="},
    {"max_error_rate",        "error_rate",         "<="},
    {"max_critical_insights", "critical_insights",  "<="},
};

const ShorthandMapping* find_shorthand(std::string_view key) noexcept {
    for (const auto& s : kShorthands) {
        if (s.yaml_key == key) {
            return &s;
        }
    }
    return nullptr;
}

std::string line_err(size_t line_no, std::string_view msg) {
    return "line " + std::to_string(line_no) + ": " + std::string(msg);
}

}  // namespace

bool parse_route_pattern(std::string_view raw,
                         std::string& method_out,
                         std::string& uri_out,
                         std::string& error_out) {
    method_out.clear();
    uri_out.clear();
    error_out.clear();

    raw = trim_sv(raw);
    if (raw.empty()) {
        error_out = "empty route pattern";
        return false;
    }

    // Check for optional leading HTTP method followed by space (e.g. "GET /api/posts" or "* /api/*").
    const size_t sp = raw.find_first_of(" \t");
    if (sp != std::string_view::npos) {
        const std::string_view m_sv = trim_sv(raw.substr(0, sp));
        const std::string_view u_sv = trim_sv(raw.substr(sp + 1));
        if (u_sv.empty()) {
            error_out = "route pattern '" + std::string(raw) + "' missing URI after method";
            return false;
        }
        if (u_sv.find_first_of(" \t") != std::string_view::npos) {
            error_out = "route pattern '" + std::string(raw) + "' contains unexpected whitespace";
            return false;
        }
        if (m_sv != "*") {
            for (char c : m_sv) {
                if (!std::isalpha(static_cast<unsigned char>(c))) {
                    error_out = "invalid HTTP method '" + std::string(m_sv) + "' in route pattern";
                    return false;
                }
            }
            method_out = to_upper_ascii(m_sv);
        }
        uri_out = std::string(u_sv);
        return true;
    }

    uri_out = std::string(raw);
    return true;
}

bool route_matches_trace(std::string_view method_filter,
                         std::string_view uri_pattern,
                         std::string_view trace_method,
                         std::string_view trace_uri) noexcept {
    if (!method_filter.empty() && method_filter != "*") {
        if (method_filter.size() != trace_method.size()) {
            return false;
        }
        for (size_t i = 0; i < method_filter.size(); ++i) {
            if (std::toupper(static_cast<unsigned char>(method_filter[i])) !=
                std::toupper(static_cast<unsigned char>(trace_method[i]))) {
                return false;
            }
        }
    }
    std::string_view path = trace_uri;
    const size_t qpos = path.find_first_of("?#");
    if (qpos != std::string_view::npos) {
        path = path.substr(0, qpos);
    }
    return match_uri_glob(path, uri_pattern);
}

bool parse_budget_yaml(std::string_view yaml_text,
                       BudgetConfig& out,
                       std::string& error_out) {
    out = BudgetConfig{};
    error_out.clear();

    // Strip UTF-8 BOM if present.
    if (yaml_text.size() >= 3 &&
        static_cast<unsigned char>(yaml_text[0]) == 0xEF &&
        static_cast<unsigned char>(yaml_text[1]) == 0xBB &&
        static_cast<unsigned char>(yaml_text[2]) == 0xBF) {
        yaml_text.remove_prefix(3);
    }

    enum class TopSection { None, Defaults, Routes };
    enum class ListTarget { None, DefaultAssertions, DefaultCompare, RouteAssertions, RouteCompare };

    TopSection top = TopSection::None;
    ListTarget list_target = ListTarget::None;
    size_t defaults_indent = 0;
    size_t routes_indent = 0;
    size_t route_body_indent = 0;
    size_t list_indent = 0;
    bool has_version = false;
    std::set<std::string> seen_routes;
    std::set<std::string> top_keys, default_keys, route_keys;

    size_t pos = 0;
    size_t line_no = 0;

    while (pos <= yaml_text.size()) {
        const size_t nl = yaml_text.find('\n', pos);
        const std::string_view raw_line =
            (nl == std::string_view::npos) ? yaml_text.substr(pos) : yaml_text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? (yaml_text.size() + 1) : (nl + 1);
        ++line_no;

        // Check indentation for tabs before stripping comments.
        size_t indent = 0;
        while (indent < raw_line.size() && (raw_line[indent] == ' ' || raw_line[indent] == '\t')) {
            if (raw_line[indent] == '\t') {
                error_out = line_err(line_no, "tabs are not allowed for YAML indentation");
                return false;
            }
            ++indent;
        }

        const std::string no_comment = strip_yaml_comment(raw_line.substr(indent));
        const std::string_view content = trim_sv(no_comment);
        if (content.empty()) {
            continue;
        }

        // Handle list item ("- ...")
        if (content.starts_with("- ") || content == "-") {
            if (list_target == ListTarget::None) {
                error_out = line_err(line_no, "unexpected list item outside 'assertions' or 'compare'");
                return false;
            }
            if (list_indent == 0) {
                if (indent < (top == TopSection::Defaults ? defaults_indent : route_body_indent)) {
                    error_out = line_err(line_no, "invalid indentation for list item");
                    return false;
                }
                list_indent = indent;
            } else if (indent != list_indent) {
                error_out = line_err(line_no, "inconsistent list item indentation");
                return false;
            }

            std::string item_str;
            std::string uerr;
            const std::string_view item_raw = (content.size() > 1) ? trim_sv(content.substr(1)) : "";
            if (!unquote_yaml_scalar(item_raw, item_str, uerr)) {
                error_out = line_err(line_no, uerr);
                return false;
            }
            if (item_str.empty()) {
                error_out = line_err(line_no, "empty assertion entry");
                return false;
            }

            AssertionRule rule;
            std::string rerr;
            if (!parse_assertion_rule(item_str, rule, rerr)) {
                error_out = line_err(line_no, "invalid assertion '" + item_str + "': " + rerr);
                return false;
            }

            const bool is_compare_list =
                (list_target == ListTarget::DefaultCompare || list_target == ListTarget::RouteCompare);
            if (!is_compare_list && rule.requires_compare) {
                error_out = line_err(
                    line_no,
                    "compare-only metric '" + rule.metric + "' must be placed under 'compare:'");
                return false;
            }

            if (list_target == ListTarget::DefaultAssertions) {
                out.default_assertions.push_back(std::move(rule));
            } else if (list_target == ListTarget::DefaultCompare) {
                out.default_compare_assertions.push_back(std::move(rule));
            } else if (list_target == ListTarget::RouteAssertions) {
                out.routes.back().assertions.push_back(std::move(rule));
            } else if (list_target == ListTarget::RouteCompare) {
                out.routes.back().compare_assertions.push_back(std::move(rule));
            }
            continue;
        }

        // Non-list line ends any active list.
        list_target = ListTarget::None;
        list_indent = 0;

        // Top-level mapping (indent == 0)
        if (indent == 0) {
            std::string key;
            std::string_view val_sv;
            std::string kerr;
            if (!split_yaml_kv(content, key, val_sv, kerr)) {
                error_out = line_err(line_no, kerr);
                return false;
            }
            if (!top_keys.insert(key).second) {
                error_out = line_err(line_no, "duplicate budget key '" + key + "'");
                return false;
            }
            if (key == "version") {
                uint32_t ver = 0;
                if (!parse_u32_strict(val_sv, ver) || ver != 1) {
                    error_out = line_err(line_no, "unsupported config version (expected 'version: 1')");
                    return false;
                }
                out.version = ver;
                has_version = true;
                top = TopSection::None;
            } else if (key == "defaults") {
                if (!val_sv.empty()) {
                    error_out = line_err(line_no, "'defaults' must be a mapping block");
                    return false;
                }
                top = TopSection::Defaults;
                defaults_indent = 0;
            } else if (key == "routes") {
                if (!val_sv.empty()) {
                    error_out = line_err(line_no, "'routes' must be a mapping block");
                    return false;
                }
                top = TopSection::Routes;
                routes_indent = 0;
                route_body_indent = 0;
            } else {
                error_out = line_err(line_no, "unknown top-level key '" + key + "'");
                return false;
            }
            continue;
        }

        // Inside defaults:
        if (top == TopSection::Defaults) {
            if (defaults_indent == 0) {
                defaults_indent = indent;
            } else if (indent != defaults_indent) {
                error_out = line_err(line_no, "inconsistent indentation under 'defaults'");
                return false;
            }

            std::string key;
            std::string_view val_sv;
            std::string kerr;
            if (!split_yaml_kv(content, key, val_sv, kerr)) {
                error_out = line_err(line_no, kerr);
                return false;
            }

            if (!default_keys.insert(key).second) {
                error_out = line_err(line_no, "duplicate budget key '" + key + "'");
                return false;
            }
            if (key == "warmup") {
                uint32_t w = 0;
                if (!parse_u32_strict(val_sv, w)) {
                    error_out = line_err(line_no, "invalid warmup value (expected non-negative integer)");
                    return false;
                }
                out.default_warmup = w;
            } else if (key == "min_samples") {
                uint32_t ms = 0;
                if (!parse_u32_strict(val_sv, ms) || ms == 0) {
                    error_out = line_err(line_no, "invalid min_samples value (expected positive integer)");
                    return false;
                }
                out.default_min_samples = ms;
            } else if (key == "allow_inconclusive") {
                bool ai = false;
                if (!parse_bool_strict(val_sv, ai)) {
                    error_out = line_err(line_no, "invalid boolean for allow_inconclusive");
                    return false;
                }
                out.allow_inconclusive = ai;
            } else if (key == "allow_endpoint_mismatch") {
                bool aem = false;
                if (!parse_bool_strict(val_sv, aem)) {
                    error_out = line_err(line_no, "invalid boolean for allow_endpoint_mismatch");
                    return false;
                }
                out.allow_endpoint_mismatch = aem;
            } else if (key == "assertions") {
                if (!val_sv.empty()) {
                    error_out = line_err(line_no, "'assertions' must be a YAML list");
                    return false;
                }
                list_target = ListTarget::DefaultAssertions;
            } else if (key == "compare") {
                if (!val_sv.empty()) {
                    error_out = line_err(line_no, "'compare' must be a YAML list");
                    return false;
                }
                list_target = ListTarget::DefaultCompare;
            } else if (const auto* sh = find_shorthand(key)) {
                std::string val_str;
                std::string uerr;
                if (!unquote_yaml_scalar(val_sv, val_str, uerr) || val_str.empty()) {
                    error_out = line_err(line_no, uerr.empty() ? ("missing value for '" + key + "'") : uerr);
                    return false;
                }
                const std::string expr = std::string(sh->metric) + " " + std::string(sh->op) + " " + val_str;
                AssertionRule rule;
                std::string rerr;
                if (!parse_assertion_rule(expr, rule, rerr)) {
                    error_out = line_err(line_no, "invalid budget '" + key + ": " + val_str + "': " + rerr);
                    return false;
                }
                out.default_assertions.push_back(std::move(rule));
            } else {
                error_out = line_err(line_no, "unknown key '" + key + "' under 'defaults'");
                return false;
            }
            continue;
        }

        // Inside routes:
        if (top == TopSection::Routes) {
            if (routes_indent == 0) {
                routes_indent = indent;
            }
            if (indent == routes_indent) {
                std::string route_key;
                std::string_view val_sv;
                std::string kerr;
                if (!split_yaml_kv(content, route_key, val_sv, kerr)) {
                    error_out = line_err(line_no, kerr);
                    return false;
                }
                if (!val_sv.empty()) {
                    error_out = line_err(line_no, "route entry '" + route_key + "' must be a mapping block");
                    return false;
                }

                RouteBudget rb;
                rb.route_pattern = route_key;
                std::string perr;
                if (!parse_route_pattern(route_key, rb.method_filter, rb.uri_pattern, perr)) {
                    error_out = line_err(line_no, perr);
                    return false;
                }
                const std::string dedup_key = rb.method_filter + "\x1f" + rb.uri_pattern;
                if (!seen_routes.insert(dedup_key).second) {
                    error_out = line_err(line_no, "duplicate route budget '" + route_key + "'");
                    return false;
                }
                route_keys.clear();
                out.routes.push_back(std::move(rb));
                route_body_indent = 0;
                continue;
            }

            if (out.routes.empty() || indent < routes_indent) {
                error_out = line_err(line_no, "invalid indentation under 'routes'");
                return false;
            }
            if (route_body_indent == 0) {
                route_body_indent = indent;
            } else if (indent != route_body_indent) {
                error_out = line_err(line_no, "inconsistent indentation inside route block");
                return false;
            }

            std::string key;
            std::string_view val_sv;
            std::string kerr;
            if (!split_yaml_kv(content, key, val_sv, kerr)) {
                error_out = line_err(line_no, kerr);
                return false;
            }

            if (!route_keys.insert(key).second) {
                error_out = line_err(line_no, "duplicate budget key '" + key + "'");
                return false;
            }
            auto& rb = out.routes.back();
            if (key == "warmup") {
                uint32_t w = 0;
                if (!parse_u32_strict(val_sv, w)) {
                    error_out = line_err(line_no, "invalid warmup value (expected non-negative integer)");
                    return false;
                }
                rb.has_warmup = true;
                rb.warmup = w;
            } else if (key == "min_samples") {
                uint32_t ms = 0;
                if (!parse_u32_strict(val_sv, ms) || ms == 0) {
                    error_out = line_err(line_no, "invalid min_samples value (expected positive integer)");
                    return false;
                }
                rb.has_min_samples = true;
                rb.min_samples = ms;
            } else if (key == "assertions") {
                if (!val_sv.empty()) {
                    error_out = line_err(line_no, "'assertions' must be a YAML list");
                    return false;
                }
                list_target = ListTarget::RouteAssertions;
            } else if (key == "compare") {
                if (!val_sv.empty()) {
                    error_out = line_err(line_no, "'compare' must be a YAML list");
                    return false;
                }
                list_target = ListTarget::RouteCompare;
            } else if (const auto* sh = find_shorthand(key)) {
                std::string val_str;
                std::string uerr;
                if (!unquote_yaml_scalar(val_sv, val_str, uerr) || val_str.empty()) {
                    error_out = line_err(line_no, uerr.empty() ? ("missing value for '" + key + "'") : uerr);
                    return false;
                }
                const std::string expr = std::string(sh->metric) + " " + std::string(sh->op) + " " + val_str;
                AssertionRule rule;
                std::string rerr;
                if (!parse_assertion_rule(expr, rule, rerr)) {
                    error_out = line_err(line_no, "invalid budget '" + key + ": " + val_str + "': " + rerr);
                    return false;
                }
                rb.assertions.push_back(std::move(rule));
            } else {
                error_out = line_err(line_no, "unknown key '" + key + "' in route '" + rb.route_pattern + "'");
                return false;
            }
            continue;
        }

        error_out = line_err(line_no, "unexpected indented line");
        return false;
    }

    (void)has_version;
    return true;
}

bool load_budget_file(std::string_view path,
                      BudgetConfig& out,
                      std::string& error_out) {
    std::ifstream in{std::string(path)};
    if (!in.is_open()) {
        error_out = "failed to open budget config file: " + std::string(path);
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    if (in.bad()) {
        error_out = "failed to read budget config file: " + std::string(path);
        return false;
    }
    return parse_budget_yaml(ss.str(), out, error_out);
}

}  // namespace inspector
