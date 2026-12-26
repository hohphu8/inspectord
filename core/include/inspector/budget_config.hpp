#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "inspector/assert_engine.hpp"

namespace inspector {

struct RouteBudget {
    std::string route_pattern;   // Original key from YAML (e.g. "GET /api/posts" or "/api/users/*")
    std::string method_filter;   // Uppercase HTTP method (empty or "*" = any method)
    std::string uri_pattern;     // Glob pattern matched against URI path (query stripped)
    bool has_warmup = false;
    uint32_t warmup = 0;
    bool has_min_samples = false;
    uint32_t min_samples = 1;
    std::vector<AssertionRule> assertions;
    std::vector<AssertionRule> compare_assertions;
};

struct BudgetConfig {
    uint32_t version = 1;
    uint32_t default_warmup = 0;
    uint32_t default_min_samples = 1;
    bool allow_inconclusive = false;
    bool allow_endpoint_mismatch = false;
    std::vector<AssertionRule> default_assertions;
    std::vector<AssertionRule> default_compare_assertions;
    std::vector<RouteBudget> routes;
};

// Splits a route key like "GET /api/posts", "* /api/*", or "/api/posts" into
// uppercase method_filter (empty if any) and uri_pattern.
bool parse_route_pattern(std::string_view raw,
                         std::string& method_out,
                         std::string& uri_out,
                         std::string& error_out);

// Matches a trace (method, uri) against a parsed route pattern (query/fragment stripped).
[[nodiscard]] bool route_matches_trace(std::string_view method_filter,
                                       std::string_view uri_pattern,
                                       std::string_view trace_method,
                                       std::string_view trace_uri) noexcept;

// Strict zero-dependency YAML subset parser for .inspector.yml route performance budgets.
// Reports line-numbered errors for invalid syntax, unknown keys, tabs, or invalid rules.
bool parse_budget_yaml(std::string_view yaml_text,
                       BudgetConfig& out,
                       std::string& error_out);

bool load_budget_file(std::string_view path,
                      BudgetConfig& out,
                      std::string& error_out);

}  // namespace inspector
