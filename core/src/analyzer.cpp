#include "inspector/analyzer.hpp"

#include <algorithm>
#include <unordered_map>

namespace inspector {

namespace {

struct FiberAnalysisState {
    uint64_t active_clock_ns = 0;
    int64_t active_mem_delta = 0;
    uint64_t active_alloc_bytes = 0;
    uint64_t active_alloc_count = 0;
    std::vector<uint32_t> open_nodes;
    std::unordered_map<uint32_t, uint32_t> active_symbol_depth;
};

uint64_t sat_add_u64(uint64_t a, uint64_t b) noexcept {
    if (b > std::numeric_limits<uint64_t>::max() - a) {
        return std::numeric_limits<uint64_t>::max();
    }
    return a + b;
}

uint64_t sub_u64_clamped(uint64_t a, uint64_t b) noexcept {
    return (a >= b) ? (a - b) : 0;
}

// Compute freed_bytes = alloc_bytes - net_memory_bytes with overflow-safe clamping >= 0.
uint64_t derive_freed_bytes(uint64_t alloc_bytes, int64_t net_memory_bytes) noexcept {
    if (net_memory_bytes >= 0) {
        const uint64_t pos_net = static_cast<uint64_t>(net_memory_bytes);
        return (alloc_bytes >= pos_net) ? (alloc_bytes - pos_net) : 0;
    }
    // net_memory_bytes < 0 -> freed = alloc_bytes + |net_memory_bytes|
    const uint64_t abs_net =
        (net_memory_bytes == std::numeric_limits<int64_t>::min())
            ? (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL)
            : static_cast<uint64_t>(-net_memory_bytes);
    return sat_add_u64(alloc_bytes, abs_net);
}

int64_t sat_add_i64(int64_t a, int64_t b) noexcept {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a + b;
}

int64_t sat_sub_i64(int64_t a, int64_t b) noexcept {
    if (b < 0 && a > std::numeric_limits<int64_t>::max() + b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b > 0 && a < std::numeric_limits<int64_t>::min() + b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a - b;
}

}  // namespace

AnalysisResult analyze_trace(const TraceData& trace) {
    AnalysisResult result;

    const bool header_truncated =
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::Truncated)) != 0 ||
        trace.header.dropped_events > 0;
    const bool header_incomplete =
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::Incomplete)) != 0;
    const bool queries_truncated =
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::QueriesTruncated)) != 0;
    const bool http_truncated =
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::HttpTruncated)) != 0;
    const bool errors_truncated =
        (trace.header.version == 0 || trace.header.version >= kTraceFormatVersionV5) &&
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::ErrorsTruncated)) != 0;
    const bool redis_truncated =
        (trace.header.version == 0 || trace.header.version >= kTraceFormatVersionV6) &&
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::RedisTruncated)) != 0;
    const bool has_memory =
        !trace.memory_samples.empty() && trace.memory_samples.size() == trace.events.size();
    const bool has_alloc =
        !trace.alloc_samples.empty() && trace.alloc_samples.size() == trace.events.size();
    result.queries_truncated = queries_truncated;
    result.http_truncated = http_truncated;
    result.errors_truncated = errors_truncated;
    result.redis_truncated = redis_truncated;
    result.has_memory = has_memory;
    result.has_alloc = has_alloc;
    result.incomplete =
        header_truncated || header_incomplete || queries_truncated || http_truncated ||
        errors_truncated || redis_truncated;

    std::vector<FiberAnalysisState> fibers(1);
    uint32_t active_fiber = 0;
    uint64_t last_switch_ts = 0;
    uint64_t last_ts = 0;
    uint64_t last_observed_ts = 0;
    uint64_t request_end_ts = trace.header.duration_ns;
    int64_t last_switch_mem = has_memory ? trace.memory_samples[0] : 0;
    int64_t last_observed_mem = last_switch_mem;
    uint64_t last_switch_alloc_bytes = has_alloc ? trace.alloc_samples[0].alloc_bytes : 0;
    uint64_t last_switch_alloc_count = has_alloc ? trace.alloc_samples[0].alloc_count : 0;
    uint64_t last_observed_alloc_bytes = last_switch_alloc_bytes;
    uint64_t last_observed_alloc_count = last_switch_alloc_count;

    auto current_fiber_active_ns = [&](uint32_t fiber_id, uint64_t ts) -> uint64_t {
        if (fiber_id == active_fiber && ts >= last_switch_ts) {
            return fibers[fiber_id].active_clock_ns + (ts - last_switch_ts);
        }
        return fibers[fiber_id].active_clock_ns;
    };

    auto current_fiber_active_mem = [&](uint32_t fiber_id, int64_t mem_now) -> int64_t {
        if (fiber_id == active_fiber) {
            return sat_add_i64(fibers[fiber_id].active_mem_delta,
                               sat_sub_i64(mem_now, last_switch_mem));
        }
        return fibers[fiber_id].active_mem_delta;
    };

    auto current_fiber_active_alloc_bytes = [&](uint32_t fiber_id, uint64_t ab_now) -> uint64_t {
        if (fiber_id == active_fiber) {
            return sat_add_u64(fibers[fiber_id].active_alloc_bytes,
                               sub_u64_clamped(ab_now, last_switch_alloc_bytes));
        }
        return fibers[fiber_id].active_alloc_bytes;
    };

    auto current_fiber_active_alloc_count = [&](uint32_t fiber_id, uint64_t ac_now) -> uint64_t {
        if (fiber_id == active_fiber) {
            return sat_add_u64(fibers[fiber_id].active_alloc_count,
                               sub_u64_clamped(ac_now, last_switch_alloc_count));
        }
        return fibers[fiber_id].active_alloc_count;
    };

    result.nodes.reserve(trace.events.size() / 2);

    for (size_t i = 0; i < trace.events.size(); ++i) {
        const Event& ev = trace.events[i];
        const int64_t mem_now = has_memory ? trace.memory_samples[i] : 0;
        const uint64_t ab_now = has_alloc ? trace.alloc_samples[i].alloc_bytes : 0;
        const uint64_t ac_now = has_alloc ? trace.alloc_samples[i].alloc_count : 0;
        const uint64_t ts = std::max(ev.timestamp_ns, last_ts);
        last_ts = ts;
        if (ts > request_end_ts) {
            request_end_ts = ts;
        }
        if (ev.type != EventType::RequestEnd) {
            last_observed_ts = ts;
            if (has_memory) {
                last_observed_mem = mem_now;
            }
            if (has_alloc) {
                last_observed_alloc_bytes = ab_now;
                last_observed_alloc_count = ac_now;
            }
        }

        switch (ev.type) {
            case EventType::FiberSwitch: {
                if (ts >= last_switch_ts) {
                    fibers[active_fiber].active_clock_ns += (ts - last_switch_ts);
                }
                if (has_memory) {
                    fibers[active_fiber].active_mem_delta = sat_add_i64(
                        fibers[active_fiber].active_mem_delta,
                        sat_sub_i64(mem_now, last_switch_mem));
                    last_switch_mem = mem_now;
                }
                if (has_alloc) {
                    fibers[active_fiber].active_alloc_bytes = sat_add_u64(
                        fibers[active_fiber].active_alloc_bytes,
                        sub_u64_clamped(ab_now, last_switch_alloc_bytes));
                    fibers[active_fiber].active_alloc_count = sat_add_u64(
                        fibers[active_fiber].active_alloc_count,
                        sub_u64_clamped(ac_now, last_switch_alloc_count));
                    last_switch_alloc_bytes = ab_now;
                    last_switch_alloc_count = ac_now;
                }
                active_fiber = ev.symbol_id;
                if (active_fiber >= fibers.size()) {
                    fibers.resize(static_cast<size_t>(active_fiber) + 1);
                }
                last_switch_ts = ts;
                ++result.fiber_switches;
                break;
            }

            case EventType::FuncBegin: {
                auto& fstate = fibers[active_fiber];
                const uint32_t node_id = static_cast<uint32_t>(result.nodes.size());
                const uint32_t parent_id =
                    fstate.open_nodes.empty() ? kNoParent : fstate.open_nodes.back();

                uint32_t& sym_depth = fstate.active_symbol_depth[ev.symbol_id];
                const bool is_recursive = (sym_depth > 0);
                ++sym_depth;

                CallNode node{};
                node.node_id = node_id;
                node.parent_id = parent_id;
                node.symbol_id = ev.symbol_id;
                node.fiber_id = active_fiber;
                node.depth = ev.depth;
                node.flags = ev.flags;
                node.recursive = is_recursive;
                node.start_ns = ts;
                node.start_active_ns = current_fiber_active_ns(active_fiber, ts);
                if (has_memory) {
                    node.start_active_mem = current_fiber_active_mem(active_fiber, mem_now);
                }
                if (has_alloc) {
                    node.start_active_alloc_bytes =
                        current_fiber_active_alloc_bytes(active_fiber, ab_now);
                    node.start_active_alloc_count =
                        current_fiber_active_alloc_count(active_fiber, ac_now);
                }

                result.nodes.push_back(std::move(node));
                if (parent_id == kNoParent) {
                    result.root_nodes.push_back(node_id);
                } else {
                    result.nodes[parent_id].children.push_back(node_id);
                }

                fstate.open_nodes.push_back(node_id);
                ++result.total_calls;
                break;
            }

            case EventType::FuncEnd: {
                auto& fstate = fibers[active_fiber];
                if (fstate.open_nodes.empty()) {
                    ++result.mismatched_ends;
                    result.balanced = false;
                    result.incomplete = true;
                    break;
                }

                const uint32_t node_id = fstate.open_nodes.back();
                CallNode& node = result.nodes[node_id];
                if (node.symbol_id != ev.symbol_id) {
                    ++result.mismatched_ends;
                    result.balanced = false;
                    result.incomplete = true;
                    break;
                }

                fstate.open_nodes.pop_back();
                auto it = fstate.active_symbol_depth.find(node.symbol_id);
                if (it != fstate.active_symbol_depth.end() && it->second > 0) {
                    --it->second;
                }

                const uint64_t end_active = current_fiber_active_ns(active_fiber, ts);
                node.end_ns = std::max(ts, node.start_ns);
                node.wall_ns = node.end_ns - node.start_ns;
                node.active_ns =
                    (end_active >= node.start_active_ns) ? (end_active - node.start_active_ns) : 0;
                if (node.active_ns > node.wall_ns) {
                    node.active_ns = node.wall_ns;
                }
                node.suspended_ns = node.wall_ns - node.active_ns;
                if (has_memory) {
                    const int64_t end_active_mem = current_fiber_active_mem(active_fiber, mem_now);
                    node.net_memory_bytes = sat_sub_i64(end_active_mem, node.start_active_mem);
                }
                if (has_alloc) {
                    const uint64_t end_ab = current_fiber_active_alloc_bytes(active_fiber, ab_now);
                    const uint64_t end_ac = current_fiber_active_alloc_count(active_fiber, ac_now);
                    node.alloc_bytes = sub_u64_clamped(end_ab, node.start_active_alloc_bytes);
                    node.alloc_count = sub_u64_clamped(end_ac, node.start_active_alloc_count);
                    if (has_memory) {
                        node.freed_bytes = derive_freed_bytes(node.alloc_bytes, node.net_memory_bytes);
                    }
                }
                node.flags = static_cast<uint8_t>(node.flags | ev.flags);
                break;
            }

            case EventType::RequestBegin:
            case EventType::RequestEnd:
            case EventType::Exception:
            case EventType::Query:
            case EventType::HttpRequest:
                break;
        }
    }

    result.last_observed_ns = last_observed_ts;
    result.unobserved_tail_ns =
        (request_end_ts > last_observed_ts) ? (request_end_ts - last_observed_ts) : 0;
    const bool has_req_endpoints =
        !trace.events.empty() &&
        trace.events.front().type == EventType::RequestBegin &&
        trace.events.back().type == EventType::RequestEnd;
    result.has_total_net_memory = has_memory && has_req_endpoints;
    if (result.has_total_net_memory) {
        result.total_net_memory_bytes =
            sat_sub_i64(trace.memory_samples.back(), trace.memory_samples.front());
    }
    result.has_total_alloc = has_alloc && has_req_endpoints;
    if (result.has_total_alloc) {
        result.total_alloc_bytes = sub_u64_clamped(
            trace.alloc_samples.back().alloc_bytes, trace.alloc_samples.front().alloc_bytes);
        result.total_alloc_count = sub_u64_clamped(
            trace.alloc_samples.back().alloc_count, trace.alloc_samples.front().alloc_count);
        if (result.has_total_net_memory) {
            result.total_freed_bytes =
                derive_freed_bytes(result.total_alloc_bytes, result.total_net_memory_bytes);
        }
    }

    // Close unclosed frames at the last observed event timestamp/memory rather than
    // request_end_ts so unobserved time/allocations after truncation never inflate self metrics.
    if (last_observed_ts >= last_switch_ts) {
        fibers[active_fiber].active_clock_ns += (last_observed_ts - last_switch_ts);
        last_switch_ts = last_observed_ts;
    }
    if (has_memory) {
        fibers[active_fiber].active_mem_delta = sat_add_i64(
            fibers[active_fiber].active_mem_delta,
            sat_sub_i64(last_observed_mem, last_switch_mem));
        last_switch_mem = last_observed_mem;
    }
    if (has_alloc) {
        fibers[active_fiber].active_alloc_bytes = sat_add_u64(
            fibers[active_fiber].active_alloc_bytes,
            sub_u64_clamped(last_observed_alloc_bytes, last_switch_alloc_bytes));
        fibers[active_fiber].active_alloc_count = sat_add_u64(
            fibers[active_fiber].active_alloc_count,
            sub_u64_clamped(last_observed_alloc_count, last_switch_alloc_count));
        last_switch_alloc_bytes = last_observed_alloc_bytes;
        last_switch_alloc_count = last_observed_alloc_count;
    }

    for (size_t fid = 0; fid < fibers.size(); ++fid) {
        auto& fstate = fibers[fid];
        while (!fstate.open_nodes.empty()) {
            const uint32_t node_id = fstate.open_nodes.back();
            fstate.open_nodes.pop_back();

            CallNode& node = result.nodes[node_id];
            const uint64_t close_ts = std::max(last_observed_ts, node.start_ns);
            node.unclosed = true;
            node.end_ns = close_ts;
            node.wall_ns = close_ts - node.start_ns;
            node.active_ns = (fstate.active_clock_ns >= node.start_active_ns)
                                 ? (fstate.active_clock_ns - node.start_active_ns)
                                 : 0;
            if (node.active_ns > node.wall_ns) {
                node.active_ns = node.wall_ns;
            }
            node.suspended_ns = node.wall_ns - node.active_ns;
            node.unobserved_ns = (request_end_ts > close_ts) ? (request_end_ts - close_ts) : 0;
            if (has_memory) {
                node.net_memory_bytes = sat_sub_i64(fstate.active_mem_delta, node.start_active_mem);
            }
            if (has_alloc) {
                node.alloc_bytes =
                    sub_u64_clamped(fstate.active_alloc_bytes, node.start_active_alloc_bytes);
                node.alloc_count =
                    sub_u64_clamped(fstate.active_alloc_count, node.start_active_alloc_count);
                if (has_memory) {
                    node.freed_bytes = derive_freed_bytes(node.alloc_bytes, node.net_memory_bytes);
                }
            }

            ++result.unclosed_frames;
            result.balanced = false;
            result.incomplete = true;
        }
    }

    // Compute observed self time/memory/alloc (from observed active metrics) and aggregate per-symbol.
    std::unordered_map<uint32_t, FunctionSummary> by_symbol;
    by_symbol.reserve(trace.symbols.size());

    for (CallNode& node : result.nodes) {
        uint64_t children_active_ns = 0;
        int64_t children_net_mem = 0;
        uint64_t children_alloc_bytes = 0;
        uint64_t children_alloc_count = 0;
        uint64_t children_freed_bytes = 0;
        for (const uint32_t child_id : node.children) {
            children_active_ns += result.nodes[child_id].active_ns;
            if (has_memory) {
                children_net_mem = sat_add_i64(children_net_mem, result.nodes[child_id].net_memory_bytes);
            }
            if (has_alloc) {
                children_alloc_bytes =
                    sat_add_u64(children_alloc_bytes, result.nodes[child_id].alloc_bytes);
                children_alloc_count =
                    sat_add_u64(children_alloc_count, result.nodes[child_id].alloc_count);
                if (has_memory) {
                    children_freed_bytes =
                        sat_add_u64(children_freed_bytes, result.nodes[child_id].freed_bytes);
                }
            }
        }
        node.observed_self_ns =
            (node.active_ns >= children_active_ns) ? (node.active_ns - children_active_ns) : 0;
        if (has_memory) {
            node.self_memory_bytes = sat_sub_i64(node.net_memory_bytes, children_net_mem);
        }
        if (has_alloc) {
            node.self_alloc_bytes = sub_u64_clamped(node.alloc_bytes, children_alloc_bytes);
            node.self_alloc_count = sub_u64_clamped(node.alloc_count, children_alloc_count);
            if (has_memory) {
                node.self_freed_bytes = sub_u64_clamped(node.freed_bytes, children_freed_bytes);
            }
        }

        FunctionSummary& summary = by_symbol[node.symbol_id];
        summary.symbol_id = node.symbol_id;
        summary.has_memory = has_memory;
        summary.has_alloc = has_alloc;
        ++summary.call_count;
        if (node.recursive) {
            ++summary.recursive_calls;
        } else {
            // Only accumulate non-recursive entries to avoid double counting.
            summary.wall_ns += node.wall_ns;
            summary.active_ns += node.active_ns;
            summary.suspended_ns += node.suspended_ns;
            summary.unobserved_ns += node.unobserved_ns;
            if (has_memory) {
                summary.net_memory_bytes =
                    sat_add_i64(summary.net_memory_bytes, node.net_memory_bytes);
            }
            if (has_alloc) {
                summary.alloc_bytes = sat_add_u64(summary.alloc_bytes, node.alloc_bytes);
                summary.alloc_count = sat_add_u64(summary.alloc_count, node.alloc_count);
                if (has_memory) {
                    summary.freed_bytes = sat_add_u64(summary.freed_bytes, node.freed_bytes);
                }
            }
        }
        if ((node.flags & static_cast<uint8_t>(EventFlags::Unwound)) != 0) {
            ++summary.unwound_calls;
        }
        if (node.unclosed) {
            ++summary.unclosed_calls;
            summary.incomplete = true;
        }
        summary.observed_self_ns += node.observed_self_ns;
        if (node.wall_ns > summary.max_wall_ns) {
            summary.max_wall_ns = node.wall_ns;
        }
        if (has_memory) {
            summary.self_memory_bytes =
                sat_add_i64(summary.self_memory_bytes, node.self_memory_bytes);
            if (summary.call_count == 1) {
                summary.max_net_memory_bytes = node.net_memory_bytes;
                summary.min_net_memory_bytes = node.net_memory_bytes;
            } else {
                if (node.net_memory_bytes > summary.max_net_memory_bytes) {
                    summary.max_net_memory_bytes = node.net_memory_bytes;
                }
                if (node.net_memory_bytes < summary.min_net_memory_bytes) {
                    summary.min_net_memory_bytes = node.net_memory_bytes;
                }
            }
        }
        if (has_alloc) {
            summary.self_alloc_bytes = sat_add_u64(summary.self_alloc_bytes, node.self_alloc_bytes);
            summary.self_alloc_count = sat_add_u64(summary.self_alloc_count, node.self_alloc_count);
            if (has_memory) {
                summary.self_freed_bytes =
                    sat_add_u64(summary.self_freed_bytes, node.self_freed_bytes);
            }
            if (node.alloc_bytes > summary.max_alloc_bytes) {
                summary.max_alloc_bytes = node.alloc_bytes;
            }
        }
    }

    result.hotspots.reserve(by_symbol.size());
    for (const auto& [sym_id, summary] : by_symbol) {
        (void)sym_id;
        result.hotspots.push_back(summary);
    }

    std::sort(result.hotspots.begin(),
              result.hotspots.end(),
              [](const FunctionSummary& a, const FunctionSummary& b) {
                  if (a.observed_self_ns != b.observed_self_ns) {
                      return a.observed_self_ns > b.observed_self_ns;
                  }
                  if (a.active_ns != b.active_ns) {
                      return a.active_ns > b.active_ns;
                  }
                  return a.symbol_id < b.symbol_id;
              });

    result.query_analysis = analyze_queries(trace.queries);
    result.http_analysis = analyze_http(trace.http_requests);
    result.error_analysis = analyze_errors(trace.errors);
    result.redis_analysis = analyze_redis(trace.redis_commands);
    return result;
}

}  // namespace inspector
