#include "inspector/query.hpp"

#include <algorithm>
#include <cctype>
#include <unordered_map>

namespace inspector {

namespace {

bool is_ident_char(unsigned char c) noexcept {
    return std::isalnum(c) != 0 || c == '_' || c == '$';
}

bool is_word_boundary_before(const std::string& out) noexcept {
    if (out.empty()) {
        return true;
    }
    const unsigned char prev = static_cast<unsigned char>(out.back());
    return !is_ident_char(prev);
}

void append_space_if_needed(std::string& out) {
    if (!out.empty() && out.back() != ' ' && out.back() != '(') {
        out.push_back(' ');
    }
}

void collapse_in_lists(std::string& sql) {
    // Collapse "(?, ?, ...)" placeholder lists into "(?)".
    std::string out;
    out.reserve(sql.size());

    size_t i = 0;
    while (i < sql.size()) {
        if (sql[i] == '(') {
            size_t j = i + 1;
            size_t q_count = 0;
            bool valid = true;
            bool expect_q = true;

            while (j < sql.size() && sql[j] != ')') {
                const unsigned char ch = static_cast<unsigned char>(sql[j]);
                if (std::isspace(ch) != 0) {
                    ++j;
                    continue;
                }
                if (expect_q) {
                    if (sql[j] == '?') {
                        ++q_count;
                        expect_q = false;
                        ++j;
                    } else {
                        valid = false;
                        break;
                    }
                } else {
                    if (sql[j] == ',') {
                        expect_q = true;
                        ++j;
                    } else {
                        valid = false;
                        break;
                    }
                }
            }

            if (valid && !expect_q && q_count >= 2 && j < sql.size() && sql[j] == ')') {
                out.append("(?)");
                i = j + 1;
                continue;
            }
        }
        out.push_back(sql[i]);
        ++i;
    }

    sql.swap(out);
}

bool is_select_like(std::string_view fp) noexcept {
    size_t i = 0;
    while (i < fp.size() && std::isspace(static_cast<unsigned char>(fp[i])) != 0) {
        ++i;
    }
    auto starts_ci = [&](std::string_view kw) {
        if (fp.size() - i < kw.size()) {
            return false;
        }
        for (size_t k = 0; k < kw.size(); ++k) {
            if (std::tolower(static_cast<unsigned char>(fp[i + k])) != kw[k]) {
                return false;
            }
        }
        if (i + kw.size() < fp.size() &&
            is_ident_char(static_cast<unsigned char>(fp[i + kw.size()]))) {
            return false;
        }
        return true;
    };
    return starts_ci("select") || starts_ci("with");
}

}  // namespace

std::string fingerprint_sql(std::string_view sql) {
    std::string out;
    out.reserve(sql.size());

    size_t i = 0;
    const size_t n = sql.size();

    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(sql[i]);

        // Whitespace -> single space.
        if (std::isspace(c) != 0) {
            append_space_if_needed(out);
            while (i < n && std::isspace(static_cast<unsigned char>(sql[i])) != 0) {
                ++i;
            }
            continue;
        }

        // Line comment: -- ...
        if (c == '-' && i + 1 < n && sql[i + 1] == '-') {
            i += 2;
            while (i < n && sql[i] != '\n') {
                ++i;
            }
            append_space_if_needed(out);
            continue;
        }

        // Block comment: /* ... */
        if (c == '/' && i + 1 < n && sql[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) {
                ++i;
            }
            i = (i + 1 < n) ? (i + 2) : n;
            append_space_if_needed(out);
            continue;
        }

        // PostgreSQL escape string E'...' / e'...' -> ?
        if ((c == 'E' || c == 'e') && i + 1 < n && sql[i + 1] == '\'' &&
            is_word_boundary_before(out)) {
            ++i;
            // Fall through to single-quoted string literal below.
        }

        // Single-quoted SQL string literal -> ?
        if (static_cast<unsigned char>(sql[i]) == '\'') {
            ++i;
            while (i < n) {
                if (sql[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                if (sql[i] == '\'') {
                    if (i + 1 < n && sql[i + 1] == '\'') {
                        i += 2;
                        continue;
                    }
                    ++i;
                    break;
                }
                ++i;
            }
            out.push_back('?');
            continue;
        }

        // PostgreSQL positional parameter ($1, $2, ...) or dollar-quoted string ($$...$$ / $tag$...$tag$) -> ?
        if (c == '$' && is_word_boundary_before(out)) {
            // 1) Positional parameter: $[0-9]+ not followed by ident char
            if (i + 1 < n && std::isdigit(static_cast<unsigned char>(sql[i + 1])) != 0) {
                size_t j = i + 2;
                while (j < n && std::isdigit(static_cast<unsigned char>(sql[j])) != 0) {
                    ++j;
                }
                if (j == n || !is_ident_char(static_cast<unsigned char>(sql[j]))) {
                    i = j;
                    out.push_back('?');
                    continue;
                }
            }
            // 2) Dollar-quoted string: $$...$$ or $[A-Za-z_][A-Za-z0-9_]*$...$tag$
            size_t tag_end = std::string_view::npos;
            if (i + 1 < n && sql[i + 1] == '$') {
                tag_end = i + 2;
            } else if (i + 1 < n &&
                       (std::isalpha(static_cast<unsigned char>(sql[i + 1])) != 0 ||
                        sql[i + 1] == '_')) {
                size_t j = i + 2;
                while (j < n &&
                       (std::isalnum(static_cast<unsigned char>(sql[j])) != 0 || sql[j] == '_')) {
                    ++j;
                }
                if (j < n && sql[j] == '$') {
                    tag_end = j + 1;
                }
            }
            if (tag_end != std::string_view::npos) {
                const std::string_view tag = sql.substr(i, tag_end - i);
                const size_t close = sql.find(tag, tag_end);
                i = (close != std::string_view::npos) ? (close + tag.size()) : n;
                out.push_back('?');
                continue;
            }
        }

        // Named parameter placeholder (:name) -> ? (skip Postgres :: cast).
        if (c == ':' && (i == 0 || sql[i - 1] != ':') && i + 1 < n &&
            (std::isalpha(static_cast<unsigned char>(sql[i + 1])) != 0 || sql[i + 1] == '_')) {
            i += 2;
            while (i < n && is_ident_char(static_cast<unsigned char>(sql[i]))) {
                ++i;
            }
            out.push_back('?');
            continue;
        }

        // Numeric literal (optional unary '-', hex, integer, decimal, scientific)
        // when not part of an identifier -> ?
        auto is_unary_minus_context = [&]() noexcept -> bool {
            size_t k = out.size();
            while (k > 0 && out[k - 1] == ' ') {
                --k;
            }
            if (k == 0) {
                return true;
            }
            const char p = out[k - 1];
            return p == '=' || p == '(' || p == ',' || p == '<' || p == '>' || p == '!' ||
                   p == '+' || p == '-' || p == '*' || p == '/';
        };

        const bool unary_neg_num = (c == '-' && i + 1 < n &&
                                    std::isdigit(static_cast<unsigned char>(sql[i + 1])) != 0 &&
                                    is_unary_minus_context());

        if (unary_neg_num || (std::isdigit(c) != 0 && is_word_boundary_before(out))) {
            if (unary_neg_num) {
                ++i;
            }
            const unsigned char d = static_cast<unsigned char>(sql[i]);
            if (d == '0' && i + 1 < n && (sql[i + 1] == 'x' || sql[i + 1] == 'X')) {
                i += 2;
                while (i < n && std::isxdigit(static_cast<unsigned char>(sql[i])) != 0) {
                    ++i;
                }
            } else {
                while (i < n && std::isdigit(static_cast<unsigned char>(sql[i])) != 0) {
                    ++i;
                }
                if (i < n && sql[i] == '.' && i + 1 < n &&
                    std::isdigit(static_cast<unsigned char>(sql[i + 1])) != 0) {
                    ++i;
                    while (i < n && std::isdigit(static_cast<unsigned char>(sql[i])) != 0) {
                        ++i;
                    }
                }
                if (i < n && (sql[i] == 'e' || sql[i] == 'E')) {
                    size_t exp_pos = i + 1;
                    if (exp_pos < n && (sql[exp_pos] == '+' || sql[exp_pos] == '-')) {
                        ++exp_pos;
                    }
                    if (exp_pos < n && std::isdigit(static_cast<unsigned char>(sql[exp_pos])) != 0) {
                        i = exp_pos;
                        while (i < n && std::isdigit(static_cast<unsigned char>(sql[i])) != 0) {
                            ++i;
                        }
                    }
                }
            }
            out.push_back('?');
            continue;
        }

        // Remove redundant space before closing paren or comma.
        if ((c == ')' || c == ',') && !out.empty() && out.back() == ' ') {
            out.pop_back();
        }

        out.push_back(static_cast<char>(c));
        ++i;
    }

    while (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }

    collapse_in_lists(out);
    return out;
}

QueryAnalysis analyze_queries(const std::vector<QueryRecord>& queries,
                              uint64_t n_plus_one_threshold) {
    QueryAnalysis res;
    res.total_queries = queries.size();
    if (queries.empty()) {
        return res;
    }

    // Group by (fingerprint, origin_file, origin_line) for N+1 / call-site grouping,
    // and track total fingerprint frequency across the whole request for duplicate counts.
    std::unordered_map<std::string, size_t> group_index;
    std::unordered_map<std::string, uint64_t> fp_counts;
    group_index.reserve(queries.size());
    fp_counts.reserve(queries.size());

    struct SpanEvent {
        uint64_t ts = 0;
        int32_t delta = 0;
    };
    std::vector<SpanEvent> sweep;
    sweep.reserve(queries.size() * 2);

    for (const QueryRecord& q : queries) {
        res.total_query_ns += q.duration_ns;
        const bool is_async = (q.flags & static_cast<uint8_t>(QueryFlags::Async)) != 0;
        if (is_async) {
            ++res.async_queries;
        }
        if (q.duration_ns > 0) {
            const uint64_t end_ns = q.start_ns + q.duration_ns;
            sweep.push_back(SpanEvent{q.start_ns, +1});
            sweep.push_back(SpanEvent{end_ns, -1});
        }

        const std::string fp = fingerprint_sql(q.sql);
        ++fp_counts[fp];

        std::string key;
        key.reserve(fp.size() + q.origin_file.size() + 16);
        key.append(fp);
        key.push_back('\x1f');
        key.append(q.origin_file);
        key.push_back(':');
        key.append(std::to_string(q.origin_line));

        const QueryDriver drv = query_driver(q.flags);
        auto it = group_index.find(key);
        if (it == group_index.end()) {
            const size_t idx = res.groups.size();
            group_index.emplace(std::move(key), idx);

            QueryGroupSummary g;
            g.fingerprint = fp;
            g.sample_sql = q.sql;
            g.origin_file = q.origin_file;
            g.origin_func = q.origin_func;
            g.origin_line = q.origin_line;
            g.count = 1;
            g.async_count = is_async ? 1 : 0;
            g.total_ns = q.duration_ns;
            g.max_ns = q.duration_ns;
            g.error_count = ((q.flags & static_cast<uint8_t>(QueryFlags::Error)) != 0) ? 1 : 0;
            g.has_pdo = (drv == QueryDriver::Pdo);
            g.has_mysqli = (drv == QueryDriver::MySQLi);
            g.has_pgsql = (drv == QueryDriver::PgSQL);
            res.groups.push_back(std::move(g));
        } else {
            QueryGroupSummary& g = res.groups[it->second];
            ++g.count;
            if (is_async) {
                ++g.async_count;
            }
            g.total_ns += q.duration_ns;
            if (q.duration_ns > g.max_ns) {
                g.max_ns = q.duration_ns;
            }
            if ((q.flags & static_cast<uint8_t>(QueryFlags::Error)) != 0) {
                ++g.error_count;
            }
            if (drv == QueryDriver::PgSQL) {
                g.has_pgsql = true;
            } else if (drv == QueryDriver::MySQLi) {
                g.has_mysqli = true;
            } else {
                g.has_pdo = true;
            }
        }
    }

    if (!sweep.empty()) {
        // Order ends (-1) before starts (+1) at identical timestamps so back-to-back sequential
        // queries report max_concurrency = 1 rather than 2.
        std::sort(sweep.begin(), sweep.end(), [](const SpanEvent& a, const SpanEvent& b) {
            if (a.ts != b.ts) {
                return a.ts < b.ts;
            }
            return a.delta < b.delta;
        });
        int32_t active = 0;
        uint64_t seg_start = 0;
        for (const SpanEvent& ev : sweep) {
            if (active == 0 && ev.delta > 0) {
                seg_start = ev.ts;
            }
            active += ev.delta;
            if (active > static_cast<int32_t>(res.max_concurrency)) {
                res.max_concurrency = static_cast<uint32_t>(active);
            }
            if (active == 0 && ev.delta < 0 && ev.ts >= seg_start) {
                res.query_wall_ns += (ev.ts - seg_start);
            }
        }
    } else if (!queries.empty()) {
        res.max_concurrency = 1;
    }

    for (const auto& [fp, cnt] : fp_counts) {
        (void)fp;
        if (cnt > 1) {
            res.duplicate_queries += (cnt - 1);
        }
    }

    for (QueryGroupSummary& g : res.groups) {
        const uint64_t total_fp_cnt = fp_counts[g.fingerprint];
        g.is_duplicate = (total_fp_cnt >= 2);
        g.is_n_plus_one = (g.count >= n_plus_one_threshold) && is_select_like(g.fingerprint);
        if (g.is_n_plus_one) {
            ++res.n_plus_one_groups;
        }
    }

    std::sort(res.groups.begin(),
              res.groups.end(),
              [](const QueryGroupSummary& a, const QueryGroupSummary& b) {
                  if (a.is_n_plus_one != b.is_n_plus_one) {
                      return a.is_n_plus_one > b.is_n_plus_one;
                  }
                  if (a.total_ns != b.total_ns) {
                      return a.total_ns > b.total_ns;
                  }
                  return a.count > b.count;
              });

    return res;
}

}  // namespace inspector
