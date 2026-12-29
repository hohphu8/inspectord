#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace inspector {

enum class QueryOp : uint8_t {
    Query = 0,
    Exec = 1,
    Execute = 2,
    Prepare = 3,
    RealQuery = 4,
    ExecuteQuery = 5,
    MultiQuery = 6,
    QueryParams = 7,
    AsyncQuery = 8,
    AsyncQueryParams = 9,
    AsyncPrepare = 10,
    AsyncExecute = 11,
};

enum class QueryFlags : uint8_t {
    None = 0,
    Error = 1U << 0,
    DriverMySQLi = 1U << 1,
    DriverPgSQL = 1U << 2,
    Async = 1U << 3,
};

inline constexpr uint8_t kQueryDriverMask =
    static_cast<uint8_t>(QueryFlags::DriverMySQLi) |
    static_cast<uint8_t>(QueryFlags::DriverPgSQL);

inline constexpr uint8_t kQueryPreserveMask =
    kQueryDriverMask | static_cast<uint8_t>(QueryFlags::Async);

enum class QueryDriver : uint8_t {
    Pdo = 0,
    MySQLi = 1,
    PgSQL = 2,
};

[[nodiscard]] inline const char* query_op_str(QueryOp op) noexcept {
    switch (op) {
        case QueryOp::Query:
            return "query";
        case QueryOp::Exec:
            return "exec";
        case QueryOp::Execute:
            return "execute";
        case QueryOp::Prepare:
            return "prepare";
        case QueryOp::RealQuery:
            return "real_query";
        case QueryOp::ExecuteQuery:
            return "execute_query";
        case QueryOp::MultiQuery:
            return "multi_query";
        case QueryOp::QueryParams:
            return "query_params";
        case QueryOp::AsyncQuery:
            return "async_query";
        case QueryOp::AsyncQueryParams:
            return "async_query_params";
        case QueryOp::AsyncPrepare:
            return "async_prepare";
        case QueryOp::AsyncExecute:
            return "async_execute";
    }
    return "query";
}

[[nodiscard]] inline QueryDriver query_driver(uint8_t flags) noexcept {
    if ((flags & static_cast<uint8_t>(QueryFlags::DriverPgSQL)) != 0) {
        return QueryDriver::PgSQL;
    }
    if ((flags & static_cast<uint8_t>(QueryFlags::DriverMySQLi)) != 0) {
        return QueryDriver::MySQLi;
    }
    return QueryDriver::Pdo;
}

[[nodiscard]] inline const char* query_driver_str(uint8_t flags) noexcept {
    switch (query_driver(flags)) {
        case QueryDriver::PgSQL:
            return "pgsql";
        case QueryDriver::MySQLi:
            return "mysqli";
        case QueryDriver::Pdo:
            return "pdo";
    }
    return "pdo";
}

[[nodiscard]] inline const char* query_group_driver_str(bool has_pdo,
                                                        bool has_mysqli,
                                                        bool has_pgsql = false) noexcept {
    const int drivers = (has_pdo ? 1 : 0) + (has_mysqli ? 1 : 0) + (has_pgsql ? 1 : 0);
    if (drivers > 1) {
        return "mixed";
    }
    if (has_pgsql) {
        return "pgsql";
    }
    if (has_mysqli) {
        return "mysqli";
    }
    return "pdo";
}

struct QueryRecord {
    uint64_t start_ns = 0;
    uint64_t duration_ns = 0;
    uint32_t origin_line = 0;
    QueryOp op = QueryOp::Query;
    uint8_t flags = 0;
    std::string sql;
    std::string origin_file;
    std::string origin_func;
};

struct QueryGroupSummary {
    std::string fingerprint;
    std::string sample_sql;
    std::string origin_file;
    std::string origin_func;
    uint32_t origin_line = 0;
    uint64_t count = 0;
    uint64_t async_count = 0;
    uint64_t total_ns = 0;
    uint64_t max_ns = 0;
    uint64_t error_count = 0;
    bool has_pdo = false;
    bool has_mysqli = false;
    bool has_pgsql = false;
    bool is_duplicate = false;
    bool is_n_plus_one = false;
};

struct QueryAnalysis {
    uint64_t total_queries = 0;
    uint64_t async_queries = 0;
    uint64_t total_query_ns = 0;
    uint64_t query_wall_ns = 0;
    uint32_t max_concurrency = 0;
    uint64_t duplicate_queries = 0;
    uint32_t n_plus_one_groups = 0;
    std::vector<QueryGroupSummary> groups;
};

// Normalizes literals, named placeholders, comments, whitespace, and IN (...) lists.
std::string fingerprint_sql(std::string_view sql);

// Groups queries by (fingerprint, origin) and detects duplicate queries and N+1 patterns.
QueryAnalysis analyze_queries(const std::vector<QueryRecord>& queries,
                              uint64_t n_plus_one_threshold = 3);

}  // namespace inspector
