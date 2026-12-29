<?php

/** @generate-class-entries */

function inspector_status(): array {}

function inspector_events(): array {}

function inspector_queries(): array {}

function inspector_http_requests(): array {}

function inspector_errors(): array {}

function inspector_redis_commands(): array {}

function inspector_trigger(): bool {}

function inspector_traceparent(): string {}

function inspector_trace_context(): array {}

function inspector_alloc_stats(): array {}

function inspector_alloc_samples(): array {}

function inspector_begin(
    string $method = 'WORKER',
    string $uri = '/',
    ?string $traceparent = null,
    ?array $headers = null
): bool {}

function inspector_flush(): bool {}

function inspector_reset(): void {}
