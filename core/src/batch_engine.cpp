#include "inspector/batch_engine.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <filesystem>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <string>
#include <string_view>

#include "inspector/compare.hpp"
#include "inspector/json.hpp"
#include "inspector/runtime.hpp"

namespace inspector {

namespace {

namespace fs = std::filesystem;

struct Rat {
    bool has_exact = false;
    int64_t num = 0;
    int64_t den = 1;
    double val = 0.0;
};

uint64_t abs_u64(int64_t v) noexcept {
    if (v == std::numeric_limits<int64_t>::min()) {
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL;
    }
    return static_cast<uint64_t>(v < 0 ? -v : v);
}

bool safe_mul_u64(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a == 0 || b == 0) {
        out = 0;
        return true;
    }
    if (a > std::numeric_limits<uint64_t>::max() / b) {
        return false;
    }
    out = a * b;
    return true;
}

Rat make_rat_i64(int64_t v) noexcept {
    return Rat{true, v, 1, static_cast<double>(v)};
}

Rat make_rat_u64(uint64_t v) noexcept {
    Rat r;
    r.val = static_cast<double>(v);
    if (v <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        r.has_exact = true;
        r.num = static_cast<int64_t>(v);
        r.den = 1;
    }
    return r;
}

Rat reduce_rat(int64_t num, int64_t den) noexcept {
    Rat r;
    if (den <= 0) {
        return r;
    }
    if (num == 0) {
        return Rat{true, 0, 1, 0.0};
    }
    const uint64_t g = std::gcd(abs_u64(num), static_cast<uint64_t>(den));
    const int64_t rn = num / static_cast<int64_t>(g);
    const int64_t rd = den / static_cast<int64_t>(g);
    r.has_exact = true;
    r.num = rn;
    r.den = rd;
    r.val = (rd == 1) ? static_cast<double>(rn) : (static_cast<double>(rn) / static_cast<double>(rd));
    return r;
}

// Exact rational linear percentile matching daemon/src/storage.cpp linear_percentile().
// pct is in {50, 95, 99, 100}.
Rat exact_percentile_i64(std::vector<int64_t> vals, uint64_t pct) {
    if (vals.empty()) {
        return Rat{};
    }
    std::sort(vals.begin(), vals.end());
    if (vals.size() == 1 || pct == 0) {
        return make_rat_i64(vals.front());
    }
    if (pct >= 100) {
        return make_rat_i64(vals.back());
    }

    const uint64_t pos = pct * static_cast<uint64_t>(vals.size() - 1);
    const size_t lo = static_cast<size_t>(pos / 100ULL);
    const uint64_t rem = pos % 100ULL;
    if (rem == 0) {
        return make_rat_i64(vals[lo]);
    }
    const size_t hi = lo + 1;
    const int64_t vlo = vals[lo];
    const int64_t vhi = vals[hi];
    if (vlo == vhi) {
        return make_rat_i64(vlo);
    }

    // Exact value = vlo + (vhi - vlo) * rem / 100
    const uint64_t g = std::gcd(rem, 100ULL);
    const uint64_t r_red = rem / g;
    const uint64_t d_red = 100ULL / g;

    // Check overflow for vlo * d_red + (vhi - vlo) * r_red
    const double approx =
        static_cast<double>(vlo) +
        (static_cast<double>(vhi) - static_cast<double>(vlo)) * (static_cast<double>(rem) / 100.0);

    constexpr uint64_t kMaxI64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    const uint64_t diff_u = static_cast<uint64_t>(vhi) - static_cast<uint64_t>(vlo);
    uint64_t scaled_vlo = 0;
    uint64_t scaled_diff = 0;
    if (safe_mul_u64(abs_u64(vlo), d_red, scaled_vlo) &&
        safe_mul_u64(diff_u, r_red, scaled_diff) &&
        scaled_vlo <= kMaxI64 && scaled_diff <= kMaxI64) {
        const int64_t base_term = (vlo < 0) ? -static_cast<int64_t>(scaled_vlo)
                                            : static_cast<int64_t>(scaled_vlo);
        const int64_t diff_term = static_cast<int64_t>(scaled_diff);
        // Check signed addition overflow (diff_term >= 0)
        if (base_term <= std::numeric_limits<int64_t>::max() - diff_term) {
            return reduce_rat(base_term + diff_term, static_cast<int64_t>(d_red));
        }
    }
    return Rat{false, 0, 1, approx};
}

Rat rat_sub(const Rat& a, const Rat& b) noexcept {
    if (a.has_exact && b.has_exact) {
        const uint64_t g = std::gcd(static_cast<uint64_t>(a.den), static_cast<uint64_t>(b.den));
        const uint64_t ma = static_cast<uint64_t>(b.den) / g;
        const uint64_t mb = static_cast<uint64_t>(a.den) / g;
        uint64_t lcm = 0;
        uint64_t an_m = 0;
        uint64_t bn_m = 0;
        constexpr uint64_t kMaxI64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        if (safe_mul_u64(static_cast<uint64_t>(a.den), ma, lcm) && lcm <= kMaxI64 &&
            safe_mul_u64(abs_u64(a.num), ma, an_m) && an_m <= kMaxI64 &&
            safe_mul_u64(abs_u64(b.num), mb, bn_m) && bn_m <= kMaxI64) {
            const int64_t sa = (a.num < 0) ? -static_cast<int64_t>(an_m) : static_cast<int64_t>(an_m);
            const int64_t sb = (b.num < 0) ? -static_cast<int64_t>(bn_m) : static_cast<int64_t>(bn_m);
            // Overflow check for sa - sb
            const bool ovf = (sb < 0 && sa > std::numeric_limits<int64_t>::max() + sb) ||
                             (sb > 0 && sa < std::numeric_limits<int64_t>::min() + sb);
            if (!ovf) {
                return reduce_rat(sa - sb, static_cast<int64_t>(lcm));
            }
        }
    }
    return Rat{false, 0, 1, a.val - b.val};
}

// Computes 100 * (target - base) / base as an exact rational when representable.
Rat rat_regression_pct(const Rat& base, const Rat& target, const Rat& delta) noexcept {
    if (delta.has_exact && base.has_exact && base.num > 0) {
        // pct = 100 * (delta.num / delta.den) / (base.num / base.den)
        //     = (100 * delta.num * base.den) / (delta.den * base.num)
        const bool neg = delta.num < 0;
        uint64_t num_a = 100ULL;
        uint64_t num_b = abs_u64(delta.num);
        uint64_t num_c = static_cast<uint64_t>(base.den);
        uint64_t den_a = static_cast<uint64_t>(delta.den);
        uint64_t den_b = static_cast<uint64_t>(base.num);

        auto cancel = [](uint64_t& n, uint64_t& d) {
            const uint64_t g = std::gcd(n, d);
            n /= g;
            d /= g;
        };
        cancel(num_a, den_a);
        cancel(num_a, den_b);
        cancel(num_b, den_a);
        cancel(num_b, den_b);
        cancel(num_c, den_a);
        cancel(num_c, den_b);

        uint64_t n1 = 0, n2 = 0, d = 0;
        constexpr uint64_t kMaxI64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        if (safe_mul_u64(num_a, num_b, n1) && safe_mul_u64(n1, num_c, n2) && n2 <= kMaxI64 &&
            safe_mul_u64(den_a, den_b, d) && d > 0 && d <= kMaxI64) {
            return reduce_rat(neg ? -static_cast<int64_t>(n2) : static_cast<int64_t>(n2),
                              static_cast<int64_t>(d));
        }
    }
    const double pct = (base.val != 0.0) ? ((target.val - base.val) / base.val) * 100.0 : 0.0;
    return Rat{false, 0, 1, pct};
}

Rat rat_pct_of(uint64_t part, uint64_t total) noexcept {
    if (total == 0) {
        return Rat{};
    }
    uint64_t mult = 100ULL;
    uint64_t den = total;
    const uint64_t g1 = std::gcd(mult, den);
    mult /= g1;
    den /= g1;
    const uint64_t g2 = std::gcd(part, den);
    const uint64_t p_red = part / g2;
    den /= g2;
    uint64_t num = 0;
    constexpr uint64_t kMaxI64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    if (safe_mul_u64(p_red, mult, num) && num <= kMaxI64 && den > 0 && den <= kMaxI64) {
        return reduce_rat(static_cast<int64_t>(num), static_cast<int64_t>(den));
    }
    return Rat{false, 0, 1, (static_cast<double>(part) / static_cast<double>(total)) * 100.0};
}

bool has_flag(const TraceData& tr, TraceFlags f) noexcept {
    return (tr.header.flags & static_cast<uint8_t>(f)) != 0;
}

bool version_ok(const TraceData& tr, uint32_t min_v) noexcept {
    return tr.header.version == 0 || tr.header.version >= min_v;
}

bool is_obs(const TraceData& tr) noexcept {
    return tr.header.mode == static_cast<uint8_t>(Mode::ObserverOnly);
}

bool is_ev_incomplete(const TraceData& tr, const AnalysisResult& an) noexcept {
    if (tr.header.dropped_events > 0 ||
        (tr.header.flags & (static_cast<uint8_t>(TraceFlags::Truncated) |
                            static_cast<uint8_t>(TraceFlags::Incomplete))) != 0 ||
        an.unclosed_frames > 0 || an.mismatched_ends > 0) {
        return true;
    }
    return an.incomplete && !an.queries_truncated && !an.http_truncated &&
           !an.errors_truncated && !an.redis_truncated;
}

uint64_t active_errors_of(const ErrorAnalysis& ea) noexcept {
    return (ea.total_errors >= ea.suppressed_count) ? (ea.total_errors - ea.suppressed_count) : 0ULL;
}

uint64_t uncaught_or_fatal_of(const TraceData& tr) noexcept {
    uint64_t c = 0;
    for (const auto& e : tr.errors) {
        if ((e.flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0 ||
            e.severity == ErrorSeverity::Fatal) {
            ++c;
        }
    }
    return c;
}

uint64_t query_errors_of(const AnalysisResult& an) noexcept {
    uint64_t c = 0;
    for (const auto& g : an.query_analysis.groups) {
        c += g.error_count;
    }
    return c;
}

bool trace_has_any_error(const LoadedTrace& lt) noexcept {
    return active_errors_of(lt.analysis.error_analysis) > 0 ||
           uncaught_or_fatal_of(lt.trace) > 0 ||
           query_errors_of(lt.analysis) > 0 ||
           lt.analysis.http_analysis.error_count > 0 ||
           lt.analysis.redis_analysis.error_count > 0;
}

std::string_view stable_func(std::string_view name) noexcept {
    return name.find("{closure:") == std::string_view::npos ? name : std::string_view{};
}

// Parse metric family and percentile suffix:
// e.g. "duration.p95.regression_pct" -> base="duration", pct=95, kind="regression_pct"
struct ParsedMetricName {
    std::string base;
    uint64_t pct = 50;  // 50, 95, 99, 100 (for .max)
    bool is_delta = false;
    bool is_regression_pct = false;
};

ParsedMetricName decompose_metric(std::string_view metric) {
    ParsedMetricName pm;
    std::string_view s = metric;
    if (s.ends_with(".regression_pct")) {
        pm.is_regression_pct = true;
        s.remove_suffix(15);
    } else if (s.ends_with(".delta")) {
        pm.is_delta = true;
        s.remove_suffix(6);
    }
    if (s.ends_with(".p50")) {
        pm.pct = 50;
        s.remove_suffix(4);
    } else if (s.ends_with(".p95")) {
        pm.pct = 95;
        s.remove_suffix(4);
    } else if (s.ends_with(".p99")) {
        pm.pct = 99;
        s.remove_suffix(4);
    } else if (s.ends_with(".max")) {
        pm.pct = 100;
        s.remove_suffix(4);
    }
    pm.base = std::string(s);
    return pm;
}

struct BatchMetricEval {
    bool available = false;
    bool truncated = false;
    bool lower_bounded = false;
    Rat val;
    bool has_guard = false;
    Rat guard;
    std::string reason;
};

int cmp_rat_vs_rule(const Rat& r, const AssertionRule& rule) noexcept {
    if (r.has_exact && rule.has_exact_threshold) {
        return cmp_exact_rational(r.num, r.den, rule.threshold_num, rule.threshold_den);
    }
    if (r.val < rule.threshold) return -1;
    if (r.val > rule.threshold) return 1;
    return 0;
}

bool guard_below(const Rat& g, const AssertionRule& rule) noexcept {
    if (g.has_exact && rule.has_exact_min_delta) {
        return cmp_exact_rational(g.num, g.den, rule.min_delta_num, rule.min_delta_den) < 0;
    }
    return g.val < rule.min_delta;
}

AssertionOutcome finalize_batch_outcome(const AssertionRule& rule, const BatchMetricEval& ev) {
    AssertionOutcome out;
    out.rule = rule;
    const bool signed_disp = metric_uses_signed_display(rule.metric);

    if (!ev.available) {
        out.status = AssertionStatus::Inconclusive;
        out.has_actual = false;
        out.actual_display = "N/A";
        out.reason = ev.reason.empty() ? "metric unavailable" : ev.reason;
        return out;
    }

    out.has_actual = true;
    out.actual = ev.val.val;
    out.actual_display = format_assert_value(ev.val.val, rule.unit, signed_disp);

    const int cmp = cmp_rat_vs_rule(ev.val, rule);
    const bool cmp_pass = eval_assert_op(cmp, rule.op);

    if (ev.truncated) {
        const bool proven_fail =
            ev.lower_bounded &&
            ((rule.op == AssertOp::Le && cmp > 0) ||
             (rule.op == AssertOp::Lt && cmp >= 0) ||
             (rule.op == AssertOp::Eq && cmp > 0));
        if (proven_fail) {
            out.status = AssertionStatus::Fail;
            out.reason = ev.reason + " (violation already confirmed)";
            return out;
        }
        out.status = AssertionStatus::Inconclusive;
        out.reason = ev.reason;
        return out;
    }

    if (cmp_pass) {
        out.status = AssertionStatus::Pass;
        return out;
    }

    if (rule.has_min_delta && ev.has_guard &&
        (rule.op == AssertOp::Le || rule.op == AssertOp::Lt) &&
        rule.threshold >= 0.0 && guard_below(ev.guard, rule)) {
        out.status = AssertionStatus::Pass;
        out.reason = "within min_delta noise guard (" + rule.min_delta_display + ")";
        return out;
    }

    out.status = AssertionStatus::Fail;
    return out;
}

void tally(AssertionReport& rep, AssertionOutcome&& o) {
    switch (o.status) {
        case AssertionStatus::Pass:         ++rep.passed; break;
        case AssertionStatus::Fail:         ++rep.failed; break;
        case AssertionStatus::Inconclusive: ++rep.inconclusive; break;
    }
    rep.results.push_back(std::move(o));
}

std::vector<const LoadedTrace*> filter_and_trim(const std::vector<LoadedTrace>& traces,
                                                std::string_view method_filter,
                                                std::string_view uri_pattern,
                                                uint32_t warmup,
                                                uint32_t& matched_total_out,
                                                std::string_view selection) {
    std::string sel_method, sel_uri, err;
    if (!selection.empty() && !parse_route_pattern(selection, sel_method, sel_uri, err)) {
        matched_total_out = 0;
        return {};
    }
    std::vector<const LoadedTrace*> matched;
    matched.reserve(traces.size());
    for (const auto& lt : traces) {
        if (!uri_pattern.empty()) {
            if (!route_matches_trace(method_filter, uri_pattern, lt.trace.method, lt.trace.uri)) {
                continue;
            }
        }
        if (!sel_uri.empty() && !route_matches_trace(sel_method, sel_uri, lt.trace.method, lt.trace.uri))
            continue;
        matched.push_back(&lt);
    }
    matched_total_out = static_cast<uint32_t>(matched.size());
    if (warmup >= matched.size()) {
        return {};
    }
    matched.erase(matched.begin(), matched.begin() + static_cast<std::ptrdiff_t>(warmup));
    return matched;
}

// Extracts a single-batch metric across `batch` (non-empty).
BatchMetricEval extract_batch_single_metric(std::string_view metric,
                                            const std::vector<const LoadedTrace*>& batch) {
    BatchMetricEval m;
    const ParsedMetricName pm = decompose_metric(metric);

    if (pm.base == "duration") {
        std::vector<int64_t> vals;
        vals.reserve(batch.size());
        for (const auto* lt : batch) {
            vals.push_back(static_cast<int64_t>(lt->trace.header.duration_ns));
        }
        m.available = true;
        m.val = exact_percentile_i64(std::move(vals), pm.pct);
        return m;
    }
    if (pm.base == "peak_memory") {
        std::vector<int64_t> vals;
        vals.reserve(batch.size());
        for (const auto* lt : batch) {
            if (lt->trace.header.peak_memory_bytes == 0) {
                m.available = false;
                m.reason = "peak memory unavailable in batch (peak_memory_bytes is 0)";
                return m;
            }
            vals.push_back(static_cast<int64_t>(lt->trace.header.peak_memory_bytes));
        }
        m.available = true;
        m.val = exact_percentile_i64(std::move(vals), pm.pct);
        return m;
    }
    if (pm.base == "net_memory") {
        std::vector<int64_t> vals;
        vals.reserve(batch.size());
        for (const auto* lt : batch) {
            if (!lt->analysis.has_total_net_memory) {
                m.available = false;
                m.reason = lt->analysis.has_memory
                               ? "net memory is partial in batch (missing RequestEnd)"
                               : "memory capture disabled in batch";
                return m;
            }
            vals.push_back(lt->analysis.total_net_memory_bytes);
        }
        m.available = true;
        m.val = exact_percentile_i64(std::move(vals), pm.pct);
        return m;
    }
    if (pm.base == "alloc_bytes" || pm.base == "alloc_count" || pm.base == "freed_bytes") {
        std::vector<int64_t> vals;
        vals.reserve(batch.size());
        for (const auto* lt : batch) {
            if (!lt->analysis.has_total_alloc ||
                (pm.base == "freed_bytes" && !lt->analysis.has_total_net_memory)) {
                m.available = false;
                m.reason = lt->analysis.has_alloc
                               ? "allocator tracking is partial in batch (missing RequestEnd)"
                               : "allocator tracking disabled in batch";
                return m;
            }
            const uint64_t raw = (pm.base == "alloc_bytes")
                                     ? lt->analysis.total_alloc_bytes
                                     : (pm.base == "alloc_count" ? lt->analysis.total_alloc_count
                                                                 : lt->analysis.total_freed_bytes);
            vals.push_back(static_cast<int64_t>(
                std::min<uint64_t>(raw, static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))));
        }
        m.available = true;
        m.val = exact_percentile_i64(std::move(vals), pm.pct);
        return m;
    }

    // All remaining metrics require instrumentation hooks.
    for (const auto* lt : batch) {
        if (is_obs(lt->trace)) {
            m.available = false;
            m.reason = "batch contains observer_only trace (instrumentation disabled)";
            return m;
        }
    }

    if (pm.base == "calls") {
        std::vector<int64_t> vals;
        vals.reserve(batch.size());
        bool any_trunc = false;
        for (const auto* lt : batch) {
            if (is_ev_incomplete(lt->trace, lt->analysis)) any_trunc = true;
            vals.push_back(static_cast<int64_t>(lt->analysis.total_calls));
        }
        m.available = true;
        m.lower_bounded = true;
        m.val = exact_percentile_i64(std::move(vals), pm.pct);
        if (any_trunc) {
            m.truncated = true;
            m.reason = "event buffer was truncated in batch";
        }
        return m;
    }

    if (pm.base == "queries" || pm.base == "sql_time" || pm.base == "n_plus_one" ||
        pm.base == "duplicate_queries" || pm.base == "sql_errors") {
        bool any_trunc = false;
        for (const auto* lt : batch) {
            if (!version_ok(lt->trace, kTraceFormatVersionV2)) {
                m.available = false;
                m.reason = "batch contains v1 trace without SQL capture";
                return m;
            }
            if (has_flag(lt->trace, TraceFlags::QueriesTruncated)) any_trunc = true;
        }
        m.available = true;
        m.lower_bounded = true;
        if (any_trunc) {
            m.truncated = true;
            m.reason = "SQL queries were truncated in batch";
        }
        if (pm.base == "queries" || pm.base == "sql_time") {
            std::vector<int64_t> vals;
            vals.reserve(batch.size());
            for (const auto* lt : batch) {
                vals.push_back(static_cast<int64_t>(
                    pm.base == "queries" ? lt->analysis.query_analysis.total_queries
                                         : lt->analysis.query_analysis.total_query_ns));
            }
            m.val = exact_percentile_i64(std::move(vals), pm.pct);
        } else if (pm.base == "n_plus_one") {
            uint64_t worst = 0;
            for (const auto* lt : batch) {
                worst = std::max<uint64_t>(worst, lt->analysis.query_analysis.n_plus_one_groups);
            }
            m.val = make_rat_u64(worst);
        } else if (pm.base == "duplicate_queries") {
            uint64_t worst = 0;
            for (const auto* lt : batch) {
                worst = std::max<uint64_t>(worst, lt->analysis.query_analysis.duplicate_queries);
            }
            m.val = make_rat_u64(worst);
        } else {
            uint64_t sum = 0;
            for (const auto* lt : batch) {
                sum += query_errors_of(lt->analysis);
            }
            m.val = make_rat_u64(sum);
        }
        return m;
    }

    if (pm.base == "http_requests" || pm.base == "http_wall" || pm.base == "http_errors" ||
        pm.base == "http_repeated") {
        bool any_trunc = false;
        for (const auto* lt : batch) {
            if (!version_ok(lt->trace, kTraceFormatVersionV3)) {
                m.available = false;
                m.reason = "batch contains trace preceding HTTP capture (requires v3+)";
                return m;
            }
            if (has_flag(lt->trace, TraceFlags::HttpTruncated)) any_trunc = true;
        }
        m.available = true;
        m.lower_bounded = true;
        if (any_trunc) {
            m.truncated = true;
            m.reason = "HTTP requests were truncated in batch";
        }
        if (pm.base == "http_requests" || pm.base == "http_wall") {
            std::vector<int64_t> vals;
            vals.reserve(batch.size());
            for (const auto* lt : batch) {
                vals.push_back(static_cast<int64_t>(
                    pm.base == "http_requests" ? lt->analysis.http_analysis.total_requests
                                               : lt->analysis.http_analysis.http_wall_ns));
            }
            m.val = exact_percentile_i64(std::move(vals), pm.pct);
        } else if (pm.base == "http_repeated") {
            uint64_t worst = 0;
            for (const auto* lt : batch) {
                worst = std::max<uint64_t>(worst, lt->analysis.http_analysis.repeated_groups);
            }
            m.val = make_rat_u64(worst);
        } else {
            uint64_t sum = 0;
            for (const auto* lt : batch) {
                sum += lt->analysis.http_analysis.error_count;
            }
            m.val = make_rat_u64(sum);
        }
        return m;
    }

    if (pm.base == "redis_commands" || pm.base == "redis_time" || pm.base == "redis_errors" ||
        pm.base == "redis_n_plus_one" || pm.base == "redis_hit_rate") {
        bool any_trunc = false;
        for (const auto* lt : batch) {
            if (!version_ok(lt->trace, kTraceFormatVersionV6)) {
                m.available = false;
                m.reason = "batch contains trace preceding Redis capture (requires v6+)";
                return m;
            }
            if (has_flag(lt->trace, TraceFlags::RedisTruncated)) any_trunc = true;
        }
        if (pm.base == "redis_hit_rate") {
            if (any_trunc) {
                m.available = false;
                m.reason = "Redis commands were truncated in batch";
                return m;
            }
            uint64_t hits = 0;
            uint64_t misses = 0;
            for (const auto* lt : batch) {
                hits += lt->analysis.redis_analysis.hit_count;
                misses += lt->analysis.redis_analysis.miss_count;
            }
            if (hits + misses == 0) {
                m.available = false;
                m.reason = "no Redis cache lookups observed in batch";
                return m;
            }
            m.available = true;
            m.val = rat_pct_of(hits, hits + misses);
            return m;
        }
        m.available = true;
        m.lower_bounded = true;
        if (any_trunc) {
            m.truncated = true;
            m.reason = "Redis commands were truncated in batch";
        }
        if (pm.base == "redis_commands" || pm.base == "redis_time") {
            std::vector<int64_t> vals;
            vals.reserve(batch.size());
            for (const auto* lt : batch) {
                vals.push_back(static_cast<int64_t>(
                    pm.base == "redis_commands" ? lt->analysis.redis_analysis.total_commands
                                                : lt->analysis.redis_analysis.total_redis_ns));
            }
            m.val = exact_percentile_i64(std::move(vals), pm.pct);
        } else if (pm.base == "redis_n_plus_one") {
            uint64_t worst = 0;
            for (const auto* lt : batch) {
                worst = std::max<uint64_t>(worst, lt->analysis.redis_analysis.repeated_groups);
            }
            m.val = make_rat_u64(worst);
        } else {
            uint64_t sum = 0;
            for (const auto* lt : batch) {
                sum += lt->analysis.redis_analysis.error_count;
            }
            m.val = make_rat_u64(sum);
        }
        return m;
    }

    if (pm.base == "errors" || pm.base == "uncaught_errors") {
        bool any_trunc = false;
        for (const auto* lt : batch) {
            if (!version_ok(lt->trace, kTraceFormatVersionV5)) {
                m.available = false;
                m.reason = "batch contains trace preceding error capture (requires v5+)";
                return m;
            }
            if (has_flag(lt->trace, TraceFlags::ErrorsTruncated)) any_trunc = true;
        }
        m.available = true;
        m.lower_bounded = true;
        if (any_trunc) {
            m.truncated = true;
            m.reason = "PHP errors were truncated in batch";
        }
        uint64_t sum = 0;
        for (const auto* lt : batch) {
            sum += (pm.base == "errors") ? active_errors_of(lt->analysis.error_analysis)
                                         : uncaught_or_fatal_of(lt->trace);
        }
        m.val = make_rat_u64(sum);
        return m;
    }

    if (pm.base == "error_rate") {
        bool any_trunc = false;
        uint64_t err_reqs = 0;
        for (const auto* lt : batch) {
            if (has_flag(lt->trace, TraceFlags::QueriesTruncated) ||
                has_flag(lt->trace, TraceFlags::HttpTruncated) ||
                has_flag(lt->trace, TraceFlags::ErrorsTruncated) ||
                has_flag(lt->trace, TraceFlags::RedisTruncated)) {
                any_trunc = true;
            }
            if (trace_has_any_error(*lt)) {
                ++err_reqs;
            } else if (!version_ok(lt->trace, kTraceFormatVersionV6)) {
                any_trunc = true;
            }
        }
        m.available = true;
        m.lower_bounded = true;
        m.val = rat_pct_of(err_reqs, batch.size());
        if (any_trunc) {
            m.truncated = true;
            m.reason = "incomplete error/IO capture in batch (truncated or pre-v6)";
        }
        return m;
    }

    if (pm.base == "critical_insights" || pm.base == "warning_insights" || pm.base == "max_impact") {
        bool any_inc = false;
        uint64_t worst = 0;
        for (const auto* lt : batch) {
            if (lt->diagnosis.summary.incomplete_trace) any_inc = true;
            const uint64_t v = (pm.base == "critical_insights")
                                   ? lt->diagnosis.summary.critical_count
                                   : (pm.base == "warning_insights"
                                          ? lt->diagnosis.summary.warning_count
                                          : lt->diagnosis.summary.max_impact_score);
            worst = std::max(worst, v);
        }
        m.available = true;
        m.lower_bounded = false;
        m.val = make_rat_u64(worst);
        if (any_inc) {
            m.truncated = true;
            m.reason = "batch contains truncated trace; diagnosis evidence is partial";
        }
        return m;
    }

    m.available = false;
    m.reason = "unsupported metric";
    return m;
}

using SigKey = std::array<std::string, 5>;

// Extracts a compare-batch metric across non-empty base and target batches.
BatchMetricEval extract_batch_compare_metric(std::string_view metric,
                                             const std::vector<const LoadedTrace*>& base,
                                             const std::vector<const LoadedTrace*>& target) {
    const ParsedMetricName pm = decompose_metric(metric);

    // Handle percentile/aggregate .delta and .regression_pct metrics uniformly by reusing
    // extract_batch_single_metric on base and target.
    if (pm.is_delta || pm.is_regression_pct) {
        const std::string single_name =
            (pm.base == "error_rate" || pm.base == "calls" || pm.base == "sql_errors" ||
             pm.base == "http_errors" || pm.base == "redis_errors" || pm.base == "errors")
                ? pm.base
                : (pm.base + (pm.pct == 100 ? ".max"
                                            : (pm.pct == 99 ? ".p99"
                                                            : (pm.pct == 95 ? ".p95" : ".p50"))));

        // Mode mismatch check for calls.delta
        if (pm.base == "calls") {
            const uint8_t b_mode = base.front()->trace.header.mode;
            for (const auto* lt : base) {
                if (lt->trace.header.mode != b_mode) {
                    BatchMetricEval err;
                    err.available = false;
                    err.reason = "base batch mixes different tracing modes";
                    return err;
                }
            }
            for (const auto* lt : target) {
                if (lt->trace.header.mode != b_mode) {
                    BatchMetricEval err;
                    err.available = false;
                    err.reason = "base and target used different tracing modes";
                    return err;
                }
            }
        }

        const BatchMetricEval bm = extract_batch_single_metric(single_name, base);
        if (!bm.available) {
            BatchMetricEval out;
            out.available = false;
            out.reason = "base: " + bm.reason;
            return out;
        }
        const BatchMetricEval tm = extract_batch_single_metric(single_name, target);
        if (!tm.available) {
            BatchMetricEval out;
            out.available = false;
            out.reason = "target: " + tm.reason;
            return out;
        }

        BatchMetricEval out;
        if (pm.is_regression_pct) {
            if ((bm.val.has_exact && bm.val.num == 0) || (!bm.val.has_exact && bm.val.val == 0.0)) {
                out.available = false;
                out.reason = "base metric value is 0";
                return out;
            }
            const Rat delta = rat_sub(tm.val, bm.val);
            out.available = true;
            out.val = rat_regression_pct(bm.val, tm.val, delta);
            out.has_guard = true;
            out.guard = delta;
        } else {
            out.available = true;
            out.val = rat_sub(tm.val, bm.val);
        }

        if (bm.truncated || tm.truncated) {
            out.truncated = true;
            out.lower_bounded = (!bm.truncated && tm.lower_bounded);
            out.reason = bm.truncated ? ("base: " + bm.reason) : ("target: " + tm.reason);
        }
        return out;
    }

    // Batch-level new_* regression detectors (compare signature sets / max-per-request across batches)
    if (metric == "new_n_plus_one" || metric == "new_sql_errors" ||
        metric == "new_http_repeated" || metric == "new_http_errors" ||
        metric == "new_redis_n_plus_one" || metric == "new_redis_errors" ||
        metric == "new_errors" || metric == "new_uncaught_errors") {
        BatchMetricEval out;
        for (const auto* lt : base) {
            if (is_obs(lt->trace)) {
                out.available = false;
                out.reason = "base batch contains observer_only trace";
                return out;
            }
        }
        for (const auto* lt : target) {
            if (is_obs(lt->trace)) {
                out.available = false;
                out.reason = "target batch contains observer_only trace";
                return out;
            }
        }

        auto check_domain = [&](uint32_t min_ver, TraceFlags tflag, std::string_view dom_name,
                                bool& base_trunc, bool& target_trunc) -> bool {
            base_trunc = false;
            target_trunc = false;
            for (const auto* lt : base) {
                if (!version_ok(lt->trace, min_ver)) {
                    out.available = false;
                    out.reason = "base batch contains trace preceding " + std::string(dom_name) + " capture";
                    return false;
                }
                if (has_flag(lt->trace, tflag)) base_trunc = true;
            }
            for (const auto* lt : target) {
                if (!version_ok(lt->trace, min_ver)) {
                    out.available = false;
                    out.reason = "target batch contains trace preceding " + std::string(dom_name) + " capture";
                    return false;
                }
                if (has_flag(lt->trace, tflag)) target_trunc = true;
            }
            return true;
        };

        bool b_trunc = false;
        bool t_trunc = false;
        uint64_t count = 0;

        if (metric == "new_n_plus_one" || metric == "new_sql_errors") {
            if (!check_domain(kTraceFormatVersionV2, TraceFlags::QueriesTruncated, "SQL", b_trunc, t_trunc)) {
                return out;
            }
            if (metric == "new_n_plus_one") {
                std::set<SigKey> b_set, t_set;
                for (const auto* lt : base) {
                    for (const auto& g : lt->analysis.query_analysis.groups) {
                        if (g.is_n_plus_one) {
                            b_set.insert(SigKey{g.fingerprint, g.origin_file, std::string(stable_func(g.origin_func))});
                        }
                    }
                }
                for (const auto* lt : target) {
                    for (const auto& g : lt->analysis.query_analysis.groups) {
                        if (g.is_n_plus_one) {
                            t_set.insert(SigKey{g.fingerprint, g.origin_file, std::string(stable_func(g.origin_func))});
                        }
                    }
                }
                for (const auto& k : t_set) {
                    if (!b_set.contains(k)) ++count;
                }
            } else {
                std::map<SigKey, uint64_t> b_max, t_max;
                auto collect = [](const std::vector<const LoadedTrace*>& vec, std::map<SigKey, uint64_t>& dst) {
                    for (const auto* lt : vec) {
                        std::map<SigKey, uint64_t> per_req;
                        for (const auto& g : lt->analysis.query_analysis.groups) {
                            if (g.error_count > 0) {
                                per_req[SigKey{g.fingerprint, g.origin_file, std::string(stable_func(g.origin_func))}] += g.error_count;
                            }
                        }
                        for (const auto& [k, v] : per_req) dst[k] = std::max(dst[k], v);
                    }
                };
                collect(base, b_max);
                collect(target, t_max);
                for (const auto& [k, tv] : t_max) {
                    const uint64_t bv = b_max.contains(k) ? b_max[k] : 0;
                    if (tv > bv) count += (tv - bv);
                }
            }
        } else if (metric == "new_http_repeated" || metric == "new_http_errors") {
            if (!check_domain(kTraceFormatVersionV3, TraceFlags::HttpTruncated, "HTTP", b_trunc, t_trunc)) {
                return out;
            }
            if (metric == "new_http_repeated") {
                std::set<SigKey> b_set, t_set;
                for (const auto* lt : base) {
                    for (const auto& g : lt->analysis.http_analysis.groups) {
                        if (g.is_repeated) {
                            b_set.insert(SigKey{g.method, g.host, g.endpoint, g.origin_file, std::string(stable_func(g.origin_func))});
                        }
                    }
                }
                for (const auto* lt : target) {
                    for (const auto& g : lt->analysis.http_analysis.groups) {
                        if (g.is_repeated) {
                            t_set.insert(SigKey{g.method, g.host, g.endpoint, g.origin_file, std::string(stable_func(g.origin_func))});
                        }
                    }
                }
                for (const auto& k : t_set) {
                    if (!b_set.contains(k)) ++count;
                }
            } else {
                std::map<SigKey, uint64_t> b_max, t_max;
                auto collect = [](const std::vector<const LoadedTrace*>& vec, std::map<SigKey, uint64_t>& dst) {
                    for (const auto* lt : vec) {
                        std::map<SigKey, uint64_t> per_req;
                        for (const auto& g : lt->analysis.http_analysis.groups) {
                            if (g.error_count > 0) {
                                per_req[SigKey{g.method, g.host, g.endpoint, g.origin_file, std::string(stable_func(g.origin_func))}] += g.error_count;
                            }
                        }
                        for (const auto& [k, v] : per_req) dst[k] = std::max(dst[k], v);
                    }
                };
                collect(base, b_max);
                collect(target, t_max);
                for (const auto& [k, tv] : t_max) {
                    const uint64_t bv = b_max.contains(k) ? b_max[k] : 0;
                    if (tv > bv) count += (tv - bv);
                }
            }
        } else if (metric == "new_redis_n_plus_one" || metric == "new_redis_errors") {
            if (!check_domain(kTraceFormatVersionV6, TraceFlags::RedisTruncated, "Redis", b_trunc, t_trunc)) {
                return out;
            }
            if (metric == "new_redis_n_plus_one") {
                std::set<SigKey> b_set, t_set;
                for (const auto* lt : base) {
                    for (const auto& g : lt->analysis.redis_analysis.groups) {
                        if (g.is_repeated) {
                            b_set.insert(SigKey{g.command, g.key_pattern, g.origin_file, std::string(stable_func(g.origin_func))});
                        }
                    }
                }
                for (const auto* lt : target) {
                    for (const auto& g : lt->analysis.redis_analysis.groups) {
                        if (g.is_repeated) {
                            t_set.insert(SigKey{g.command, g.key_pattern, g.origin_file, std::string(stable_func(g.origin_func))});
                        }
                    }
                }
                for (const auto& k : t_set) {
                    if (!b_set.contains(k)) ++count;
                }
            } else {
                std::map<SigKey, uint64_t> b_max, t_max;
                auto collect = [](const std::vector<const LoadedTrace*>& vec, std::map<SigKey, uint64_t>& dst) {
                    for (const auto* lt : vec) {
                        std::map<SigKey, uint64_t> per_req;
                        for (const auto& g : lt->analysis.redis_analysis.groups) {
                            if (g.error_count > 0) {
                                per_req[SigKey{g.command, g.key_pattern, g.origin_file, std::string(stable_func(g.origin_func))}] += g.error_count;
                            }
                        }
                        for (const auto& [k, v] : per_req) dst[k] = std::max(dst[k], v);
                    }
                };
                collect(base, b_max);
                collect(target, t_max);
                for (const auto& [k, tv] : t_max) {
                    const uint64_t bv = b_max.contains(k) ? b_max[k] : 0;
                    if (tv > bv) count += (tv - bv);
                }
            }
        } else {
            if (!check_domain(kTraceFormatVersionV5, TraceFlags::ErrorsTruncated, "error", b_trunc, t_trunc)) {
                return out;
            }
            if (metric == "new_errors") {
                std::set<SigKey> b_set, t_set;
                auto collect_active = [](const std::vector<const LoadedTrace*>& vec, std::set<SigKey>& dst) {
                    for (const auto* lt : vec) {
                        for (const auto& g : lt->analysis.error_analysis.groups) {
                            const uint64_t act = (g.count > g.suppressed_count) ? (g.count - g.suppressed_count) : 0;
                            if (act > 0) {
                                const std::string& ef = !g.origin_file.empty() ? g.origin_file : g.file;
                                dst.insert(SigKey{error_kind_str(g.kind), g.type_name, ef, std::string(stable_func(g.origin_func))});
                            }
                        }
                    }
                };
                collect_active(base, b_set);
                collect_active(target, t_set);
                for (const auto& k : t_set) {
                    if (!b_set.contains(k)) ++count;
                }
            } else {
                std::map<SigKey, uint64_t> b_max, t_max;
                auto collect_uf = [](const std::vector<const LoadedTrace*>& vec, std::map<SigKey, uint64_t>& dst) {
                    for (const auto* lt : vec) {
                        std::map<SigKey, uint64_t> per_req;
                        for (const auto& g : lt->analysis.error_analysis.groups) {
                            const bool is_php_fatal =
                                (g.kind == ErrorKind::PhpError && g.severity == ErrorSeverity::Fatal);
                            const uint64_t uf = is_php_fatal ? g.count : g.uncaught_count;
                            if (uf > 0) {
                                const std::string& ef = !g.origin_file.empty() ? g.origin_file : g.file;
                                per_req[SigKey{error_kind_str(g.kind), g.type_name, ef, std::string(stable_func(g.origin_func))}] += uf;
                            }
                        }
                        for (const auto& [k, v] : per_req) dst[k] = std::max(dst[k], v);
                    }
                };
                collect_uf(base, b_max);
                collect_uf(target, t_max);
                for (const auto& [k, tv] : t_max) {
                    const uint64_t bv = b_max.contains(k) ? b_max[k] : 0;
                    if (tv > bv) count += (tv - bv);
                }
            }
        }

        out.available = true;
        out.val = make_rat_u64(count);
        if (b_trunc || t_trunc) {
            out.truncated = true;
            out.lower_bounded = !b_trunc;
            out.reason = b_trunc ? "domain was truncated in base batch"
                                 : "domain was truncated in target batch";
        }
        return out;
    }

    if (metric == "new_insights" || metric == "regressed_insights" ||
        metric == "new_critical_insights") {
        BatchMetricEval out;
        for (const auto* lt : base) {
            if (is_obs(lt->trace)) {
                out.available = false;
                out.reason = "base batch contains observer_only trace";
                return out;
            }
        }
        for (const auto* lt : target) {
            if (is_obs(lt->trace)) {
                out.available = false;
                out.reason = "target batch contains observer_only trace";
                return out;
            }
        }
        bool any_inc = false;
        // Both sides must be able to observe each diagnostic being compared.
        // Unrelated domains (e.g. SQL when memory is off) remain comparable.
        const auto mode = base.front()->trace.header.mode;
        const bool alloc_flag0 = base.front()->analysis.has_alloc;
        bool same_mode = true, have_mem = true, have_net = true;
        bool have_alloc = true, have_total_alloc = true, same_alloc = true;
        bool have_db = true, have_http = true, have_errors = true, have_redis = true;
        auto coverage = [&](const auto& batch) {
            for (const auto* lt : batch) {
                same_mode &= lt->trace.header.mode == mode;
                have_mem &= lt->analysis.has_memory;
                have_net &= lt->analysis.has_total_net_memory;
                have_alloc &= lt->analysis.has_alloc;
                have_total_alloc &= lt->analysis.has_total_alloc;
                same_alloc &= (lt->analysis.has_alloc == alloc_flag0);
                have_db &= version_ok(lt->trace, kTraceFormatVersionV2);
                have_http &= version_ok(lt->trace, kTraceFormatVersionV3);
                have_errors &= version_ok(lt->trace, kTraceFormatVersionV5);
                have_redis &= version_ok(lt->trace, kTraceFormatVersionV6);
            }
        };
        coverage(base);
        coverage(target);
        auto comparable = [&](const Diagnostic& d) {
            if (d.category == DiagnosticCategory::Database) return have_db;
            if (d.category == DiagnosticCategory::Network) return have_http;
            if (d.category == DiagnosticCategory::Errors) return have_errors;
            if (d.category == DiagnosticCategory::Redis) return have_redis;
            if (d.rule_id == "mem.hotspot") return same_mode && have_mem;
            if (d.rule_id == "mem.churn") return same_mode && have_mem && same_alloc;
            if (d.rule_id == "mem.alloc_hotspot") return same_mode && have_alloc;
            if (d.rule_id == "mem.excessive_allocations") return have_total_alloc;
            if (d.category == DiagnosticCategory::Php) return same_mode;
            return true;
        };
        using Peak = std::pair<DiagnosticSeverity, uint32_t>;
        const DiagnosisConfig cfg{};
        auto collect = [&](const auto& batch, bool& from_peak) {
            std::map<std::string, Peak> peaks;
            for (const auto* lt : batch) {
                any_inc |= lt->diagnosis.summary.incomplete_trace;
                for (const auto& d : lt->diagnosis.diagnostics) {
                    if (!comparable(d)) {
                        any_inc = true;
                        continue;
                    }
                    if (d.rule_id == "mem.excessive_growth" &&
                        lt->trace.header.peak_memory_bytes >= cfg.mem_peak_warn_bytes) from_peak = true;
                    auto& peak = peaks[insight_signature(d)];
                    peak = std::max(peak, Peak{d.severity, d.impact_score});
                }
            }
            return peaks;
        };
        bool base_peak = false, target_peak = false;
        const auto baseline = collect(base, base_peak);
        const auto current = collect(target, target_peak);
        // Peak is recorded independently of memory snapshots. Only an unmatched
        // net-only diagnostic needs complete net capture on the opposite side.
        const std::string growth = "mem.excessive_growth:request";
        if (!have_net && baseline.contains(growth) != current.contains(growth) &&
            !base_peak && !target_peak) any_inc = true;
        uint64_t cnt = 0;
        for (const auto& [key, value] : current) {
            const auto it = baseline.find(key);
            const bool added = it == baseline.end();
            const bool worse = !added && (value.first > it->second.first ||
                                           value.second >= it->second.second + 5U);
            if ((metric == "new_insights" && added) ||
                (metric == "regressed_insights" && worse) ||
                (metric == "new_critical_insights" && (added || worse) &&
                 value.first == DiagnosticSeverity::Critical)) ++cnt;
        }
        out.available = true;
        out.lower_bounded = false;
        out.val = make_rat_u64(cnt);
        if (any_inc) {
            out.truncated = true;
            out.reason = "batch comparison contains incomplete or incompatible insight domains";
        }
        return out;
    }

    // Fallback: single-batch metric evaluated on target batch.
    return extract_batch_single_metric(metric, target);
}

AssertionReport make_insufficient_report(bool is_compare,
                                         const std::vector<AssertionRule>& rules,
                                         std::string_view base_label,
                                         std::string_view target_label,
                                         uint32_t base_samples,
                                         uint32_t target_samples,
                                         uint32_t warmup,
                                         const std::string& reason) {
    AssertionReport rep;
    rep.is_compare = is_compare;
    rep.base_label = std::string(base_label);
    rep.target_label = std::string(target_label);
    rep.base_samples = base_samples;
    rep.target_samples = target_samples;
    rep.warmup_trimmed = warmup;
    rep.results.reserve(rules.size());
    for (const auto& rule : rules) {
        BatchMetricEval ev;
        ev.available = false;
        ev.reason = reason;
        tally(rep, finalize_batch_outcome(rule, ev));
    }
    return rep;
}

std::set<std::string> collect_batch_endpoints(const std::vector<const LoadedTrace*>& batch) {
    std::set<std::string> eps;
    for (const auto* lt : batch) {
        std::string ep = canonical_trace_endpoint(lt->trace.method, lt->trace.uri);
        if (!ep.empty()) {
            eps.insert(std::move(ep));
        }
    }
    return eps;
}

std::string summarize_endpoints(const std::set<std::string>& eps) {
    if (eps.empty()) return {};
    std::string out;
    size_t idx = 0;
    for (const auto& ep : eps) {
        if (idx >= 3) {
            out.append(" (+");
            out.append(std::to_string(eps.size() - 3));
            out.append(" more)");
            break;
        }
        if (idx > 0) out.append(", ");
        out.append(ep);
        ++idx;
    }
    return out;
}

std::string fmt_u32(uint32_t v) {
    char buf[16];
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    return (ec == std::errc{}) ? std::string(buf, static_cast<size_t>(ptr - buf)) : "0";
}

std::string esc_md_cell(std::string_view sv) {
    std::string s;
    s.reserve(sv.size());
    for (char c : sv) {
        if (c == '|') s.append("\\|");
        else if (c == '`' || c == '\r' || c == '\n') s.push_back(' ');
        else s.push_back(c);
    }
    return s;
}

}  // namespace

bool load_trace_batch(std::string_view path,
                      std::vector<LoadedTrace>& out,
                      bool& is_directory_out,
                      std::string& error_out) {
    out.clear();
    is_directory_out = false;
    error_out.clear();

    std::error_code ec;
    const fs::path p{std::string(path)};
    if (!fs::exists(p, ec)) {
        error_out = "trace path does not exist: " + std::string(path);
        return false;
    }

    if (fs::is_directory(p, ec)) {
        is_directory_out = true;
        std::vector<fs::path> files;
        for (const auto& entry : fs::directory_iterator(p, ec)) {
            if (ec) {
                error_out = "failed to iterate trace directory: " + std::string(path);
                return false;
            }
            if (entry.is_regular_file(ec) && entry.path().extension() == ".itrace") {
                files.push_back(entry.path());
            }
        }
        if (files.empty()) {
            error_out = "no .itrace files found in directory: " + std::string(path);
            return false;
        }
        std::sort(files.begin(), files.end());

        out.reserve(files.size());
        for (const auto& f : files) {
            LoadedTrace lt;
            lt.path = f.string();
            if (!read_trace_file(lt.path, lt.trace)) {
                error_out = "failed to read trace file: " + lt.path;
                out.clear();
                return false;
            }
            lt.analysis = analyze_trace(lt.trace);
            lt.diagnosis = diagnose_trace(lt.trace, lt.analysis);
            out.push_back(std::move(lt));
        }

        // Deterministic chronological ordering by wall_start_ns, tie-broken by filename.
        std::stable_sort(out.begin(), out.end(), [](const LoadedTrace& a, const LoadedTrace& b) {
            if (a.trace.header.wall_start_ns != b.trace.header.wall_start_ns) {
                return a.trace.header.wall_start_ns < b.trace.header.wall_start_ns;
            }
            return a.path < b.path;
        });
        return true;
    }

    LoadedTrace lt;
    lt.path = std::string(path);
    if (!read_trace_file(lt.path, lt.trace)) {
        error_out = "failed to read trace file: " + lt.path;
        return false;
    }
    lt.analysis = analyze_trace(lt.trace);
    lt.diagnosis = diagnose_trace(lt.trace, lt.analysis);
    out.push_back(std::move(lt));
    return true;
}

AssertionReport evaluate_batch_single(const std::vector<LoadedTrace>& traces,
                                      const std::vector<AssertionRule>& rules,
                                      const BatchEvalOptions& opts,
                                      std::string_view target_label) {
    std::string method_f, uri_f, perr;
    if (!opts.route_filter.empty()) {
        if (!parse_route_pattern(opts.route_filter, method_f, uri_f, perr)) {
            return make_insufficient_report(false, rules, "", target_label, 0, 0, opts.warmup, perr);
        }
    }

    uint32_t matched_total = 0;
    const auto used = filter_and_trim(traces, method_f, uri_f, opts.warmup, matched_total, opts.selection_filter);
    const uint32_t min_s = std::max<uint32_t>(1, opts.min_samples);

    if (used.size() < min_s) {
        const std::string reason =
            "matched " + fmt_u32(matched_total) + " traces, " +
            fmt_u32(static_cast<uint32_t>(used.size())) + " remaining after warmup=" +
            fmt_u32(opts.warmup) + " (min_samples=" + fmt_u32(min_s) + ")";
        return make_insufficient_report(
            false, rules, "", target_label, 0, static_cast<uint32_t>(used.size()), opts.warmup, reason);
    }

    if (used.size() == 1 && opts.warmup == 0) {
        AssertionReport rep = evaluate_assertions_single(
            used[0]->trace, used[0]->analysis, used[0]->diagnosis, rules, target_label);
        rep.target_samples = 1;
        return rep;
    }

    AssertionReport rep;
    rep.is_compare = false;
    rep.target_label = std::string(target_label);
    rep.target_endpoint = summarize_endpoints(collect_batch_endpoints(used));
    rep.target_samples = static_cast<uint32_t>(used.size());
    rep.warmup_trimmed = opts.warmup;
    rep.results.reserve(rules.size());

    for (const auto& rule : rules) {
        if (rule.requires_compare) {
            BatchMetricEval ev;
            ev.available = false;
            ev.reason = "metric '" + rule.metric + "' requires --compare <target>";
            tally(rep, finalize_batch_outcome(rule, ev));
            continue;
        }
        const BatchMetricEval ev = extract_batch_single_metric(rule.metric, used);
        tally(rep, finalize_batch_outcome(rule, ev));
    }
    return rep;
}

AssertionReport evaluate_batch_compare(const std::vector<LoadedTrace>& base_traces,
                                       const std::vector<LoadedTrace>& target_traces,
                                       const std::vector<AssertionRule>& rules,
                                       const BatchEvalOptions& opts,
                                       std::string_view base_label,
                                       std::string_view target_label) {
    std::string method_f, uri_f, perr;
    if (!opts.route_filter.empty()) {
        if (!parse_route_pattern(opts.route_filter, method_f, uri_f, perr)) {
            return make_insufficient_report(true, rules, base_label, target_label, 0, 0, opts.warmup, perr);
        }
    }

    uint32_t base_total = 0;
    uint32_t target_total = 0;
    const auto base_used = filter_and_trim(base_traces, method_f, uri_f, opts.warmup, base_total, opts.selection_filter);
    const auto target_used = filter_and_trim(target_traces, method_f, uri_f, opts.warmup, target_total, opts.selection_filter);
    const uint32_t min_s = std::max<uint32_t>(1, opts.min_samples);

    if (base_used.size() < min_s || target_used.size() < min_s) {
        const std::string reason =
            "insufficient samples after warmup=" + fmt_u32(opts.warmup) +
            " (base=" + fmt_u32(static_cast<uint32_t>(base_used.size())) + "/" + fmt_u32(base_total) +
            ", target=" + fmt_u32(static_cast<uint32_t>(target_used.size())) + "/" + fmt_u32(target_total) +
            ", min_samples=" + fmt_u32(min_s) + ")";
        auto report = make_insufficient_report(
            true, rules, base_label, target_label,
            static_cast<uint32_t>(base_used.size()), static_cast<uint32_t>(target_used.size()),
            opts.warmup, reason);
        report.base_endpoint = summarize_endpoints(collect_batch_endpoints(base_used));
        report.target_endpoint = summarize_endpoints(collect_batch_endpoints(target_used));
        return report;
    }

    // 1-vs-1 exact delegation to CK26.1 single-trace compare engine.
    // Note: if an explicit wildcard route pattern grouped both sides (e.g. "/api/orders/*"),
    // allow differing concrete IDs within that matched route.
    auto methods = [](const auto& used) {
        std::set<std::string> result;
        for (const auto* lt : used) result.insert(canonical_trace_endpoint(lt->trace.method, ""));
        return result;
    };
    const bool wildcard_route = uri_f.find('*') != std::string::npos;
    const bool effective_allow_mismatch = opts.allow_endpoint_mismatch ||
        (wildcard_route && methods(base_used) == methods(target_used));

    if (base_used.size() == 1 && target_used.size() == 1) {
        const CompareResult cmp = compare_traces(
            base_used[0]->trace, base_used[0]->analysis,
            target_used[0]->trace, target_used[0]->analysis);
        AssertionReport rep = evaluate_assertions_compare(
            base_used[0]->trace, base_used[0]->analysis,
            target_used[0]->trace, target_used[0]->analysis,
            target_used[0]->diagnosis, cmp, rules, base_label, target_label,
            effective_allow_mismatch);
        rep.base_samples = 1;
        rep.target_samples = 1;
        rep.warmup_trimmed = opts.warmup;
        return rep;
    }

    const auto base_eps = collect_batch_endpoints(base_used);
    const auto target_eps = collect_batch_endpoints(target_used);

    AssertionReport rep;
    rep.is_compare = true;
    rep.base_label = std::string(base_label);
    rep.target_label = std::string(target_label);
    rep.base_endpoint = summarize_endpoints(base_eps);
    rep.target_endpoint = summarize_endpoints(target_eps);
    rep.base_samples = static_cast<uint32_t>(base_used.size());
    rep.target_samples = static_cast<uint32_t>(target_used.size());
    rep.warmup_trimmed = opts.warmup;
    rep.results.reserve(rules.size());

    if (!effective_allow_mismatch && !base_eps.empty() && !target_eps.empty() &&
        base_eps != target_eps) {
        rep.endpoint_mismatch = true;
        const std::string mismatch_reason =
            "endpoint mismatch: base '" + rep.base_endpoint + "' vs target '" +
            rep.target_endpoint + "' (pass --allow-endpoint-mismatch to override)";
        for (const auto& rule : rules) {
            BatchMetricEval ev;
            ev.available = false;
            ev.reason = mismatch_reason;
            tally(rep, finalize_batch_outcome(rule, ev));
        }
        return rep;
    }

    for (const auto& rule : rules) {
        const BatchMetricEval ev = extract_batch_compare_metric(rule.metric, base_used, target_used);
        tally(rep, finalize_batch_outcome(rule, ev));
    }
    return rep;
}

namespace {

BudgetReport evaluate_budget_impl(bool is_compare,
                                  const BudgetConfig& config,
                                  const std::vector<LoadedTrace>& base_traces,
                                  const std::vector<LoadedTrace>& target_traces,
                                  const std::vector<AssertionRule>& extra_rules,
                                  bool override_warmup,
                                  uint32_t warmup_override,
                                  std::string_view route_filter,
                                  std::string_view config_path,
                                  std::string_view base_label,
                                  std::string_view target_label,
                                  bool allow_endpoint_mismatch) {
    BudgetReport out;
    out.is_compare = is_compare;
    out.config_path = std::string(config_path);
    out.base_label = std::string(base_label);
    out.target_label = std::string(target_label);

    auto add_route_outcome = [&](RouteBudgetOutcome&& rbo) {
        out.passed += rbo.report.passed;
        out.failed += rbo.report.failed;
        out.inconclusive += rbo.report.inconclusive;
        if (rbo.report.endpoint_mismatch) {
            out.endpoint_mismatch = true;
        }
        out.routes.push_back(std::move(rbo));
    };

    // Build effective list of routes to evaluate.
    std::vector<RouteBudget> effective_routes;
    if (config.routes.empty()) {
        RouteBudget wildcard;
        wildcard.route_pattern = route_filter.empty() ? "*" : std::string(route_filter);
        if (!route_filter.empty()) {
            std::string perr;
            parse_route_pattern(route_filter, wildcard.method_filter, wildcard.uri_pattern, perr);
        } else {
            wildcard.uri_pattern = "*";
        }
        effective_routes.push_back(std::move(wildcard));
    } else {
        for (const auto& rb : config.routes) {
            if (!route_filter.empty()) {
                // Match against route_pattern text or method+uri glob
                std::string rf_m, rf_u, perr;
                if (!parse_route_pattern(route_filter, rf_m, rf_u, perr)) continue;
                if (!rf_m.empty() && !rb.method_filter.empty() && rf_m != rb.method_filter) continue;
                auto matches_both = [&](const LoadedTrace& lt) {
                    return route_matches_trace(rf_m, rf_u, lt.trace.method, lt.trace.uri) &&
                           route_matches_trace(rb.method_filter, rb.uri_pattern, lt.trace.method, lt.trace.uri);
                };
                if (!route_matches_trace("", rf_u, "", rb.uri_pattern) &&
                    !route_matches_trace("", rb.uri_pattern, "", rf_u) &&
                    !std::any_of(base_traces.begin(), base_traces.end(), matches_both) &&
                    !std::any_of(target_traces.begin(), target_traces.end(), matches_both)) continue;
            }
            effective_routes.push_back(rb);
        }
    }

    if (effective_routes.empty()) {
        RouteBudgetOutcome rbo;
        rbo.route = std::string(route_filter);
        AssertionRule placeholder;
        placeholder.metric = "route";
        placeholder.label = "Route filter";
        placeholder.raw = std::string(route_filter);
        placeholder.threshold_display = "matched";
        BatchMetricEval ev;
        ev.available = false;
        ev.reason = "no route in budget config matched --route '" + std::string(route_filter) + "'";
        rbo.report.is_compare = is_compare;
        rbo.report.base_label = std::string(base_label);
        rbo.report.target_label = std::string(target_label);
        tally(rbo.report, finalize_batch_outcome(placeholder, ev));
        add_route_outcome(std::move(rbo));
        return out;
    }

    for (const auto& rb : effective_routes) {
        std::vector<AssertionRule> rules;
        rules.reserve(config.default_assertions.size() + rb.assertions.size() +
                      extra_rules.size() +
                      (is_compare ? config.default_compare_assertions.size() + rb.compare_assertions.size() : 0));
        rules.insert(rules.end(), config.default_assertions.begin(), config.default_assertions.end());
        rules.insert(rules.end(), rb.assertions.begin(), rb.assertions.end());
        if (is_compare) {
            rules.insert(rules.end(), config.default_compare_assertions.begin(),
                         config.default_compare_assertions.end());
            rules.insert(rules.end(), rb.compare_assertions.begin(), rb.compare_assertions.end());
        }
        rules.insert(rules.end(), extra_rules.begin(), extra_rules.end());

        BatchEvalOptions opts;
        opts.warmup = override_warmup ? warmup_override
                                      : (rb.has_warmup ? rb.warmup : config.default_warmup);
        opts.min_samples = rb.has_min_samples ? rb.min_samples : config.default_min_samples;
        opts.route_filter = (rb.route_pattern == "*") ? "" : rb.route_pattern;
        opts.selection_filter = std::string(route_filter);
        opts.allow_endpoint_mismatch = allow_endpoint_mismatch || config.allow_endpoint_mismatch;

        RouteBudgetOutcome rbo;
        rbo.route = rb.route_pattern;
        rbo.warmup = opts.warmup;

        // Compute matched totals for reporting.
        uint32_t t_tot = 0;
        const auto t_used = filter_and_trim(
            target_traces, rb.method_filter, rb.uri_pattern, opts.warmup, t_tot, opts.selection_filter);
        rbo.target_total = t_tot;
        rbo.target_used = static_cast<uint32_t>(t_used.size());
        rbo.target_endpoint = summarize_endpoints(collect_batch_endpoints(t_used));

        if (is_compare) {
            uint32_t b_tot = 0;
            const auto b_used = filter_and_trim(
                base_traces, rb.method_filter, rb.uri_pattern, opts.warmup, b_tot, opts.selection_filter);
            rbo.base_total = b_tot;
            rbo.base_used = static_cast<uint32_t>(b_used.size());
            rbo.base_endpoint = summarize_endpoints(collect_batch_endpoints(b_used));
            rbo.report = evaluate_batch_compare(
                base_traces, target_traces, rules, opts, base_label, target_label);
        } else {
            rbo.report = evaluate_batch_single(target_traces, rules, opts, target_label);
        }
        add_route_outcome(std::move(rbo));
    }

    return out;
}

}  // namespace

BudgetReport evaluate_budget_single(
    const BudgetConfig& config,
    const std::vector<LoadedTrace>& traces,
    const std::vector<AssertionRule>& extra_rules,
    bool override_warmup,
    uint32_t warmup_override,
    std::string_view route_filter,
    std::string_view config_path,
    std::string_view target_label) {
    static const std::vector<LoadedTrace> kEmpty;
    return evaluate_budget_impl(false, config, kEmpty, traces, extra_rules, override_warmup,
                                warmup_override, route_filter, config_path, "", target_label, false);
}

BudgetReport evaluate_budget_compare(
    const BudgetConfig& config,
    const std::vector<LoadedTrace>& base_traces,
    const std::vector<LoadedTrace>& target_traces,
    const std::vector<AssertionRule>& extra_rules,
    bool override_warmup,
    uint32_t warmup_override,
    std::string_view route_filter,
    std::string_view config_path,
    std::string_view base_label,
    std::string_view target_label,
    bool allow_endpoint_mismatch) {
    return evaluate_budget_impl(true, config, base_traces, target_traces, extra_rules, override_warmup,
                                warmup_override, route_filter, config_path, base_label, target_label,
                                allow_endpoint_mismatch);
}

std::string format_budget_report_text(const BudgetReport& report) {
    std::string out;
    out.append(report.is_compare ? "Performance Budget Regression Report\n"
                                 : "Performance Budget Report\n");
    if (!report.config_path.empty()) {
        out.append("Config: ");
        out.append(report.config_path);
        out.push_back('\n');
    }
    if (report.is_compare) {
        out.append("Base:   ");
        out.append(report.base_label);
        out.append("\nTarget: ");
        out.append(report.target_label);
        out.push_back('\n');
    } else if (!report.target_label.empty()) {
        out.append("Target: ");
        out.append(report.target_label);
        out.push_back('\n');
    }

    for (const auto& rbo : report.routes) {
        out.append("\nRoute: ");
        out.append(rbo.route);
        out.append(" (");
        if (report.is_compare) {
            out.append("base=");
            out.append(fmt_u32(rbo.base_used));
            out.push_back('/');
            out.append(fmt_u32(rbo.base_total));
            out.append(", target=");
            out.append(fmt_u32(rbo.target_used));
            out.push_back('/');
            out.append(fmt_u32(rbo.target_total));
        } else {
            out.append("samples=");
            out.append(fmt_u32(rbo.target_used));
            out.push_back('/');
            out.append(fmt_u32(rbo.target_total));
        }
        if (rbo.warmup > 0) {
            out.append(", warmup=");
            out.append(fmt_u32(rbo.warmup));
        }
        out.append(")\n");

        if (report.is_compare) {
            out.append("  Base endpoint: ").append(rbo.base_endpoint.empty() ? "none" : rbo.base_endpoint).push_back('\n');
        }
        out.append("  Target endpoint: ").append(rbo.target_endpoint.empty() ? "none" : rbo.target_endpoint).push_back('\n');

        auto fmt_cond = [](const AssertionRule& rule) {
            std::string cond = std::string(assert_op_str(rule.op)) + " " + rule.threshold_display;
            if (rule.has_min_delta) {
                cond += ", min_delta=" + rule.min_delta_display;
            }
            return cond;
        };

        size_t label_w = 18;
        size_t actual_w = 10;
        size_t cond_w = 10;
        for (const auto& r : rbo.report.results) {
            label_w = std::max(label_w, r.rule.label.size());
            actual_w = std::max(actual_w, r.actual_display.size());
            cond_w = std::max(cond_w, fmt_cond(r.rule).size());
        }
        auto pad = [&](const std::string& s, size_t w) {
            out.append(s);
            if (s.size() < w) out.append(w - s.size(), ' ');
        };
        for (const auto& r : rbo.report.results) {
            const char* tag = (r.status == AssertionStatus::Pass)
                                  ? " PASS"
                                  : (r.status == AssertionStatus::Fail ? " FAIL" : "INCON");
            out.append(tag);
            out.append("  ");
            pad(r.rule.label, label_w);
            out.append("  ");
            pad(r.actual_display, actual_w);
            out.append("  ");
            const std::string cond = fmt_cond(r.rule);
            if (!r.reason.empty()) {
                pad(cond, cond_w);
                out.append("  (");
                out.append(r.reason);
                out.push_back(')');
            } else {
                out.append(cond);
            }
            out.push_back('\n');
        }
    }

    out.push_back('\n');
    out.append(fmt_u32(report.passed));
    out.append(" passed, ");
    out.append(fmt_u32(report.failed));
    out.append(" failed");
    if (report.inconclusive > 0) {
        out.append(", ");
        out.append(fmt_u32(report.inconclusive));
        out.append(" inconclusive");
    }
    out.push_back('\n');
    return out;
}

std::string format_budget_report_markdown(const BudgetReport& report) {
    std::string out;
    out.append(report.is_compare ? "## Performance Budget Regression Report\n\n"
                                 : "## Performance Budget Report\n\n");
    if (!report.config_path.empty()) {
        out.append("- **Config**: `");
        out.append(esc_md_cell(report.config_path));
        out.append("`\n");
    }
    if (report.is_compare) {
        out.append("- **Base**: `");
        out.append(esc_md_cell(report.base_label));
        out.append("`\n- **Target**: `");
        out.append(esc_md_cell(report.target_label));
        out.append("`\n\n");
    } else if (!report.target_label.empty()) {
        out.append("- **Target**: `");
        out.append(esc_md_cell(report.target_label));
        out.append("`\n\n");
    }

    for (const auto& rbo : report.routes) {
        out.append("### `");
        out.append(esc_md_cell(rbo.route));
        out.append("` (");
        if (report.is_compare) {
            out.append("base=");
            out.append(fmt_u32(rbo.base_used));
            out.push_back('/');
            out.append(fmt_u32(rbo.base_total));
            out.append(", target=");
            out.append(fmt_u32(rbo.target_used));
            out.push_back('/');
            out.append(fmt_u32(rbo.target_total));
        } else {
            out.append("samples=");
            out.append(fmt_u32(rbo.target_used));
            out.push_back('/');
            out.append(fmt_u32(rbo.target_total));
        }
        if (rbo.warmup > 0) {
            out.append(", warmup=");
            out.append(fmt_u32(rbo.warmup));
        }
        out.append(")\n");
        if (report.is_compare && (!rbo.base_endpoint.empty() || !rbo.target_endpoint.empty())) {
            out.append("\n- Base endpoint: `");
            out.append(esc_md_cell(rbo.base_endpoint.empty() ? "none" : rbo.base_endpoint));
            out.append("` | Target endpoint: `");
            out.append(esc_md_cell(rbo.target_endpoint.empty() ? "none" : rbo.target_endpoint));
            out.append("`\n");
        } else if (!report.is_compare && !rbo.target_endpoint.empty()) {
            out.append("\n- Endpoint: `");
            out.append(esc_md_cell(rbo.target_endpoint));
            out.append("`\n");
        }
        out.append("\n| Status | Metric | Actual | Threshold | Note |\n");
        out.append("|---|---|---:|---|---|\n");
        for (const auto& r : rbo.report.results) {
            const char* badge = (r.status == AssertionStatus::Pass)
                                    ? "PASS"
                                    : (r.status == AssertionStatus::Fail ? "FAIL" : "INCONCLUSIVE");
            out.append("| **");
            out.append(badge);
            out.append("** | ");
            out.append(r.rule.label);
            out.append(" (`");
            out.append(r.rule.metric);
            out.append("`) | ");
            out.append(r.actual_display);
            out.append(" | `");
            out.append(assert_op_str(r.rule.op));
            out.push_back(' ');
            out.append(r.rule.threshold_display);
            if (r.rule.has_min_delta) {
                out.append(", min_delta=");
                out.append(r.rule.min_delta_display);
            }
            out.append("` | ");
            out.append(r.reason.empty() ? "-" : esc_md_cell(r.reason));
            out.append(" |\n");
        }
        out.push_back('\n');
    }

    out.append("**Summary:** ");
    out.append(fmt_u32(report.passed));
    out.append(" passed, ");
    out.append(fmt_u32(report.failed));
    out.append(" failed, ");
    out.append(fmt_u32(report.inconclusive));
    out.append(" inconclusive.\n");
    return out;
}

std::string budget_report_to_json(const BudgetReport& report, bool pretty) {
    std::string out;
    out.reserve(1024 + report.routes.size() * 512);
    const char* nl = pretty ? "\n" : "";
    const char* sp = pretty ? " " : "";
    const char* ind1 = pretty ? "  " : "";
    const char* ind2 = pretty ? "    " : "";
    const char* ind3 = pretty ? "      " : "";
    const char* ind4 = pretty ? "        " : "";

    out.push_back('{');
    out.append(nl);
    out.append(ind1);
    out.append("\"mode\":");
    out.append(sp);
    append_json_string(out, report.is_compare ? "budget_compare" : "budget");
    out.push_back(',');
    out.append(nl);

    out.append(ind1);
    out.append("\"status\":");
    out.append(sp);
    append_json_string(out, assertion_status_str(report.overall_status()));
    out.push_back(',');
    out.append(nl);

    out.append(ind1);
    out.append("\"config\":");
    out.append(sp);
    append_json_string(out, report.config_path);
    out.push_back(',');
    out.append(nl);

    if (report.is_compare) {
        out.append(ind1);
        out.append("\"base\":");
        out.append(sp);
        append_json_string(out, report.base_label);
        out.push_back(',');
        out.append(nl);
    }

    out.append(ind1);
    out.append("\"target\":");
    out.append(sp);
    append_json_string(out, report.target_label);
    out.push_back(',');
    out.append(nl);

    out.append(ind1);
    out.append("\"summary\":");
    out.append(sp);
    out.push_back('{');
    out.append("\"passed\":");
    out.append(sp);
    out.append(fmt_u32(report.passed));
    out.append(",\"failed\":");
    out.append(sp);
    out.append(fmt_u32(report.failed));
    out.append(",\"inconclusive\":");
    out.append(sp);
    out.append(fmt_u32(report.inconclusive));
    out.append(",\"total\":");
    out.append(sp);
    out.append(fmt_u32(report.passed + report.failed + report.inconclusive));
    out.append("},");
    out.append(nl);

    out.append(ind1);
    out.append("\"routes\":");
    out.append(sp);
    out.push_back('[');
    if (!report.routes.empty()) out.append(nl);

    for (size_t ri = 0; ri < report.routes.size(); ++ri) {
        const auto& rbo = report.routes[ri];
        out.append(ind2);
        out.push_back('{');
        out.append(nl);

        out.append(ind3);
        out.append("\"route\":");
        out.append(sp);
        append_json_string(out, rbo.route);
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"status\":");
        out.append(sp);
        append_json_string(out, assertion_status_str(rbo.report.overall_status()));
        out.push_back(',');
        out.append(nl);

        if (report.is_compare) {
            out.append(ind3);
            out.append("\"base_samples\":");
            out.append(sp);
            out.append(fmt_u32(rbo.base_used));
            out.append(",\"base_total\":");
            out.append(sp);
            out.append(fmt_u32(rbo.base_total));
            if (!rbo.base_endpoint.empty()) {
                out.append(",\"base_endpoint\":");
                out.append(sp);
                append_json_string(out, rbo.base_endpoint);
            }
            out.push_back(',');
            out.append(nl);
        }

        out.append(ind3);
        out.append("\"target_samples\":");
        out.append(sp);
        out.append(fmt_u32(rbo.target_used));
        out.append(",\"target_total\":");
        out.append(sp);
        out.append(fmt_u32(rbo.target_total));
        out.append(",\"warmup\":");
        out.append(sp);
        out.append(fmt_u32(rbo.warmup));
        if (!rbo.target_endpoint.empty()) {
            out.append(",\"target_endpoint\":");
            out.append(sp);
            append_json_string(out, rbo.target_endpoint);
        }
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"results\":");
        out.append(sp);
        out.push_back('[');
        if (!rbo.report.results.empty()) out.append(nl);
        for (size_t i = 0; i < rbo.report.results.size(); ++i) {
            const auto& r = rbo.report.results[i];
            out.append(ind4);
            out.push_back('{');
            out.append("\"status\":");
            out.append(sp);
            append_json_string(out, assertion_status_str(r.status));
            out.append(",\"metric\":");
            out.append(sp);
            append_json_string(out, r.rule.metric);
            out.append(",\"label\":");
            out.append(sp);
            append_json_string(out, r.rule.label);
            out.append(",\"expression\":");
            out.append(sp);
            append_json_string(out, r.rule.raw);
            out.append(",\"operator\":");
            out.append(sp);
            append_json_string(out, assert_op_str(r.rule.op));
            out.append(",\"unit\":");
            out.append(sp);
            append_json_string(out, assert_unit_str(r.rule.unit));
            out.append(",\"threshold\":");
            out.append(sp);
            append_json_exact_number(out, r.rule.threshold);
            out.append(",\"threshold_display\":");
            out.append(sp);
            append_json_string(out, r.rule.threshold_display);
            out.append(",\"actual\":");
            out.append(sp);
            if (r.has_actual) {
                append_json_exact_number(out, r.actual);
            } else {
                out.append("null");
            }
            out.append(",\"actual_display\":");
            out.append(sp);
            append_json_string(out, r.actual_display);
            if (r.rule.has_min_delta) {
                out.append(",\"min_delta\":");
                out.append(sp);
                append_json_exact_number(out, r.rule.min_delta);
            }
            out.append(",\"reason\":");
            out.append(sp);
            append_json_string(out, r.reason);
            out.push_back('}');
            if (i + 1 < rbo.report.results.size()) out.push_back(',');
            out.append(nl);
        }
        if (!rbo.report.results.empty()) out.append(ind3);
        out.push_back(']');
        out.append(nl);

        out.append(ind2);
        out.push_back('}');
        if (ri + 1 < report.routes.size()) out.push_back(',');
        out.append(nl);
    }

    if (!report.routes.empty()) out.append(ind1);
    out.push_back(']');
    out.append(nl);
    out.push_back('}');
    return out;
}

}  // namespace inspector
