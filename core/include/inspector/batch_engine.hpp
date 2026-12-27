#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/assert_engine.hpp"
#include "inspector/budget_config.hpp"
#include "inspector/diagnosis.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

struct LoadedTrace {
    std::string path;
    TraceData trace;
    AnalysisResult analysis;
    DiagnosisResult diagnosis;
};

struct BatchEvalOptions {
    uint32_t warmup = 0;
    uint32_t min_samples = 1;
    std::string route_filter;  // Optional route pattern (e.g. "GET /api/posts" or "/api/*")
    bool allow_endpoint_mismatch = false;
    std::string selection_filter;  // Extra CLI filter intersected with the YAML route.
};

struct RouteBudgetOutcome {
    std::string route;
    std::string base_endpoint;
    std::string target_endpoint;
    uint32_t base_total = 0;
    uint32_t base_used = 0;
    uint32_t target_total = 0;
    uint32_t target_used = 0;
    uint32_t warmup = 0;
    AssertionReport report;
};

struct BudgetReport {
    bool is_compare = false;
    std::string config_path;
    std::string base_label;
    std::string target_label;
    uint32_t passed = 0;
    uint32_t failed = 0;
    uint32_t inconclusive = 0;
    bool endpoint_mismatch = false;
    std::vector<RouteBudgetOutcome> routes;

    [[nodiscard]] AssertionStatus overall_status() const noexcept {
        if (failed > 0) {
            return AssertionStatus::Fail;
        }
        if (inconclusive > 0) {
            return AssertionStatus::Inconclusive;
        }
        return AssertionStatus::Pass;
    }

    [[nodiscard]] int exit_code(bool allow_inconclusive = false) const noexcept {
        if (failed > 0) {
            return 1;
        }
        if (endpoint_mismatch) {
            return 2;
        }
        if (inconclusive > 0) {
            return allow_inconclusive ? 0 : 2;
        }
        return 0;
    }
};

// Loads a single .itrace file or all *.itrace files in a directory (sorted deterministically
// by header.wall_start_ns then filename). Fails if path does not exist, directory is empty,
// or any .itrace file fails to decode.
bool load_trace_batch(std::string_view path,
                      std::vector<LoadedTrace>& out,
                      bool& is_directory_out,
                      std::string& error_out);

[[nodiscard]] AssertionReport evaluate_batch_single(const std::vector<LoadedTrace>& traces,
                                                    const std::vector<AssertionRule>& rules,
                                                    const BatchEvalOptions& opts,
                                                    std::string_view target_label);

[[nodiscard]] AssertionReport evaluate_batch_compare(const std::vector<LoadedTrace>& base_traces,
                                                     const std::vector<LoadedTrace>& target_traces,
                                                     const std::vector<AssertionRule>& rules,
                                                     const BatchEvalOptions& opts,
                                                     std::string_view base_label,
                                                     std::string_view target_label);

[[nodiscard]] BudgetReport evaluate_budget_single(
    const BudgetConfig& config,
    const std::vector<LoadedTrace>& traces,
    const std::vector<AssertionRule>& extra_rules,
    bool override_warmup,
    uint32_t warmup_override,
    std::string_view route_filter,
    std::string_view config_path,
    std::string_view target_label);

[[nodiscard]] BudgetReport evaluate_budget_compare(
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
    bool allow_endpoint_mismatch = false);

[[nodiscard]] std::string format_budget_report_text(const BudgetReport& report);
[[nodiscard]] std::string format_budget_report_markdown(const BudgetReport& report);
[[nodiscard]] std::string budget_report_to_json(const BudgetReport& report, bool pretty = true);

}  // namespace inspector
