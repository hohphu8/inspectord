/* This is a generated file, edit the .stub.php file instead. */

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_inspector_status, 0, 0, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

#define arginfo_inspector_events arginfo_inspector_status
#define arginfo_inspector_queries arginfo_inspector_status
#define arginfo_inspector_http_requests arginfo_inspector_status
#define arginfo_inspector_errors arginfo_inspector_status
#define arginfo_inspector_redis_commands arginfo_inspector_status

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_inspector_trigger, 0, 0, _IS_BOOL, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_inspector_traceparent, 0, 0, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_inspector_trace_context arginfo_inspector_status
#define arginfo_inspector_alloc_stats arginfo_inspector_status
#define arginfo_inspector_alloc_samples arginfo_inspector_status

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_inspector_begin, 0, 0, _IS_BOOL, 0)
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, method, IS_STRING, 0, "'WORKER'")
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, uri, IS_STRING, 0, "'/'")
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, traceparent, IS_STRING, 1, "null")
    ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, headers, IS_ARRAY, 1, "null")
ZEND_END_ARG_INFO()

#define arginfo_inspector_flush arginfo_inspector_trigger

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_inspector_reset, 0, 0, IS_VOID, 0)
ZEND_END_ARG_INFO()

ZEND_FUNCTION(inspector_status);
ZEND_FUNCTION(inspector_events);
ZEND_FUNCTION(inspector_queries);
ZEND_FUNCTION(inspector_http_requests);
ZEND_FUNCTION(inspector_errors);
ZEND_FUNCTION(inspector_redis_commands);
ZEND_FUNCTION(inspector_trigger);
ZEND_FUNCTION(inspector_traceparent);
ZEND_FUNCTION(inspector_trace_context);
ZEND_FUNCTION(inspector_alloc_stats);
ZEND_FUNCTION(inspector_alloc_samples);
ZEND_FUNCTION(inspector_begin);
ZEND_FUNCTION(inspector_flush);
ZEND_FUNCTION(inspector_reset);

static const zend_function_entry ext_functions[] = {
    ZEND_FE(inspector_status, arginfo_inspector_status)
    ZEND_FE(inspector_events, arginfo_inspector_events)
    ZEND_FE(inspector_queries, arginfo_inspector_queries)
    ZEND_FE(inspector_http_requests, arginfo_inspector_http_requests)
    ZEND_FE(inspector_errors, arginfo_inspector_errors)
    ZEND_FE(inspector_redis_commands, arginfo_inspector_redis_commands)
    ZEND_FE(inspector_trigger, arginfo_inspector_trigger)
    ZEND_FE(inspector_traceparent, arginfo_inspector_traceparent)
    ZEND_FE(inspector_trace_context, arginfo_inspector_trace_context)
    ZEND_FE(inspector_alloc_stats, arginfo_inspector_alloc_stats)
    ZEND_FE(inspector_alloc_samples, arginfo_inspector_alloc_samples)
    ZEND_FE(inspector_begin, arginfo_inspector_begin)
    ZEND_FE(inspector_flush, arginfo_inspector_flush)
    ZEND_FE(inspector_reset, arginfo_inspector_reset)
    ZEND_FE_END
};
