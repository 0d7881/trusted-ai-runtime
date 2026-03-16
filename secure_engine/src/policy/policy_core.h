/**
 * @file policy_core.h
 * @brief Risk classification and route decision API.
 *
 * Provides input classification against blocked/sensitive regex rules
 * and trust-level-aware routing decisions.
 */

#ifndef TAGW_POLICY_CORE_H
#define TAGW_POLICY_CORE_H

#include "types.h"

/**
 * Initialize the policy engine.
 *
 * @param config_path  Path to rules.json, or NULL for built-in defaults.
 * @return 0 on success, -1 on error.
 */
int policy_init(const char *config_path);

/**
 * Classify an input string against blocked and sensitive rules.
 *
 * Priority: BLOCKED > SENSITIVE > NORMAL.
 * Caller must zero-initialize *result before calling.
 *
 * @param input   UTF-8 input text to classify.
 * @param result  Output: caller-allocated ClassifyResult.
 * @return 0 on success, -1 on error.
 */
int classify_input(const char *input, ClassifyResult *result);

/**
 * Decide the routing action based on risk and trust levels.
 *
 * Implements the trust-level matrix:
 *   BLOCKED  → REJECT (always)
 *   NORMAL   → FORWARD (always)
 *   SENSITIVE + LOCAL         → FORWARD
 *   SENSITIVE + PRIVATE_CLOUD → FORWARD (or REDACT if force_redact)
 *   SENSITIVE + PUBLIC_CLOUD  → REDACT_FORWARD
 *
 * @param risk_level    RISK_NORMAL / RISK_SENSITIVE / RISK_BLOCKED.
 * @param trust_level   TRUST_LOCAL / TRUST_PRIVATE_CLOUD / TRUST_PUBLIC_CLOUD.
 * @param force_redact  If non-zero, force redaction for PRIVATE_CLOUD.
 * @return ROUTE_FORWARD / ROUTE_REDACT_FORWARD / ROUTE_REJECT.
 */
int decide_route(int risk_level, int trust_level, int force_redact);

/**
 * Release resources held by the policy engine.
 */
void policy_cleanup(void);

#endif /* TAGW_POLICY_CORE_H */
