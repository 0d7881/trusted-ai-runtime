/**
 * @file types.h
 * @brief Shared type definitions for the secure policy engine.
 *
 * Fixed-size structures with zero heap allocation, suitable for
 * TEE Trusted Application (TA) environments. All buffers are
 * caller-allocated; callee fills in the results.
 */

#ifndef TAGW_TYPES_H
#define TAGW_TYPES_H

#include <stdint.h>

/* --- Risk levels (mirrors Python RiskLevel enum) --- */
#define RISK_NORMAL    0
#define RISK_SENSITIVE 1
#define RISK_BLOCKED   2

/* --- Endpoint trust levels (mirrors Python EndpointTrustLevel) --- */
#define TRUST_LOCAL         0
#define TRUST_PRIVATE_CLOUD 1
#define TRUST_PUBLIC_CLOUD  2

/* --- Route decisions (mirrors Python RouteDecision) --- */
#define ROUTE_FORWARD        0
#define ROUTE_REDACT_FORWARD 1
#define ROUTE_REJECT         2

/* --- Buffer limits --- */
#define MAX_REASONS       16
#define MAX_REASON_LEN    128
#define MAX_PATTERNS      16
#define MAX_PATTERN_LEN   256
#define MAX_REDACTED_TEXT  16384
#define MAX_REDACTED_TYPES 8
#define MAX_TYPE_LEN       32

/**
 * Classification result — filled by classify_input().
 *
 * Caller allocates, callee fills. Zero-initialize before use.
 */
typedef struct {
    int32_t risk_level;
    int32_t reason_count;
    char    reasons[MAX_REASONS][MAX_REASON_LEN];
    int32_t pattern_count;
    char    patterns[MAX_PATTERNS][MAX_PATTERN_LEN];
} ClassifyResult;

/**
 * Redaction result — filled by redact_text().
 *
 * Caller allocates, callee fills. Zero-initialize before use.
 */
typedef struct {
    char    redacted_text[MAX_REDACTED_TEXT];
    int32_t redaction_count;
    int32_t type_count;
    char    redacted_types[MAX_REDACTED_TYPES][MAX_TYPE_LEN];
} RedactResult;

#endif /* TAGW_TYPES_H */
