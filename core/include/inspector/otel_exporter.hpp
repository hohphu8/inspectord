#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

struct OtelExportOptions {
    // Fallback service.name when trace.trace_context.service_name is empty.
    // When override_service_name is true and service_name is non-empty, it always wins.
    std::string service_name;
    bool override_service_name = false;

    // Export PHP function call spans as SPAN_KIND_INTERNAL children.
    // Set false for compact I/O-only export (request root + SQL + HTTP + Redis + error events).
    bool include_php_spans = true;

    // Minimum wall duration (in ns) for a PHP function span to be exported (0 = export all).
    // Exception-unwound spans are always eligible regardless of min_php_span_ns.
    uint64_t min_php_span_ns = 100'000;  // 0.1 ms default

    // Maximum number of PHP function spans exported per trace (0 = unlimited).
    // When exceeded, top wall-time spans are retained and children are cleanly re-parented
    // to their nearest exported ancestor (or the root request span).
    uint32_t max_php_spans = 500;

    // Privacy default: emit a fingerprint, omitting ambiguous dialect-specific text.
    // Set true to emit raw captured SQL instead.
    bool include_raw_sql = false;

    // Privacy default: omit exception.message, exception.stacktrace, and root status error
    // details so PII, tokens, or Laravel QueryException SQL bindings never leak to collectors.
    // Set true to emit raw error messages and stack traces.
    bool include_raw_errors = false;

    // Optional extra resource attributes (e.g. deployment.environment=staging).
    std::vector<std::pair<std::string, std::string>> resource_attributes;
};

struct OtelExportStats {
    uint64_t trace_count = 0;
    uint64_t total_spans = 0;
    uint64_t php_spans = 0;
    uint64_t php_spans_pruned = 0;
    uint64_t sql_spans = 0;
    uint64_t http_spans = 0;
    uint64_t redis_spans = 0;
    uint64_t error_events = 0;
};

struct OtelTraceInput {
    const TraceData* trace = nullptr;
    const AnalysisResult* analysis = nullptr;
};

// Incrementally encode ResourceSpans without retaining earlier analyses.
class OtelJsonBatch {
  public:
    void append(const TraceData& trace, const AnalysisResult& analysis,
                const OtelExportOptions& options = {});
    [[nodiscard]] std::string finish(OtelExportStats* stats = nullptr) &&;

  private:
    std::string out_ = R"({"resourceSpans":[)";
    OtelExportStats stats_{};
};

// Export a single analyzed trace into a single OTLP ResourceSpans JSON object
// (without the outer {"resourceSpans":[...]} wrapper), suitable for incremental batching.
[[nodiscard]] std::string export_resource_span_json(const TraceData& trace,
                                                    const AnalysisResult& analysis,
                                                    const OtelExportOptions& options = {},
                                                    OtelExportStats* stats = nullptr);

// Export a single analyzed trace into an OpenTelemetry OTLP/HTTP JSON
// ExportTraceServiceRequest payload: {"resourceSpans":[...]}.
[[nodiscard]] std::string export_trace_to_otlp_json(const TraceData& trace,
                                                    const AnalysisResult& analysis,
                                                    const OtelExportOptions& options = {},
                                                    OtelExportStats* stats = nullptr);

// Export a batch of analyzed traces (e.g., all services of a distributed trace or a daemon
// flush batch) into a single OTLP/HTTP JSON ExportTraceServiceRequest payload.
[[nodiscard]] std::string export_traces_to_otlp_json(std::span<const OtelTraceInput> traces,
                                                     const OtelExportOptions& options = {},
                                                     OtelExportStats* stats = nullptr);

}  // namespace inspector
