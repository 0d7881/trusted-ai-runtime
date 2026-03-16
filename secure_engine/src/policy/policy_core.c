/**
 * @file policy_core.c
 * @brief Risk classification and route decision engine.
 *
 * Classifies input text against BLOCKED and SENSITIVE regex rules loaded
 * from SecureConfig, and implements the trust-level routing matrix.
 */

#include "policy_core.h"
#include "secure_config.h"

#include <stdio.h>
#include <string.h>

/* Forward declaration for global config init (defined in secure_config.c) */
int secure_config_init_global(const char *path);
void secure_config_cleanup_global(void);

int policy_init(const char *config_path) {
    return secure_config_init_global(config_path);
}

int classify_input(const char *input, ClassifyResult *result) {
    if (!input || !result) return -1;

    const SecureConfig *cfg = secure_config_get();
    if (!cfg) return -1;

    memset(result, 0, sizeof(*result));

    /* Check BLOCKED rules first (highest priority) */
    for (int i = 0; i < cfg->blocked_count; i++) {
        if (!cfg->blocked_rules[i].valid) continue;

        if (regexec(&cfg->blocked_rules[i].compiled, input, 0, NULL, 0) == 0) {
            if (result->reason_count < MAX_REASONS) {
                strncpy(result->reasons[result->reason_count],
                        cfg->blocked_rules[i].description,
                        MAX_REASON_LEN - 1);
                result->reason_count++;
            }
            /* Store the pattern index as a string for debugging */
            if (result->pattern_count < MAX_PATTERNS) {
                snprintf(result->patterns[result->pattern_count],
                         MAX_PATTERN_LEN, "blocked_rule[%d]", i);
                result->pattern_count++;
            }
        }
    }

    if (result->reason_count > 0) {
        result->risk_level = RISK_BLOCKED;
        return 0;
    }

    /* Check SENSITIVE rules */
    for (int i = 0; i < cfg->sensitive_count; i++) {
        if (!cfg->sensitive_rules[i].valid) continue;

        if (regexec(&cfg->sensitive_rules[i].compiled, input, 0, NULL, 0) == 0) {
            if (result->reason_count < MAX_REASONS) {
                strncpy(result->reasons[result->reason_count],
                        cfg->sensitive_rules[i].description,
                        MAX_REASON_LEN - 1);
                result->reason_count++;
            }
            if (result->pattern_count < MAX_PATTERNS) {
                snprintf(result->patterns[result->pattern_count],
                         MAX_PATTERN_LEN, "sensitive_rule[%d]", i);
                result->pattern_count++;
            }
        }
    }

    if (result->reason_count > 0) {
        result->risk_level = RISK_SENSITIVE;
        return 0;
    }

    result->risk_level = RISK_NORMAL;
    return 0;
}

int decide_route(int risk_level, int trust_level, int force_redact) {
    if (risk_level == RISK_BLOCKED) {
        return ROUTE_REJECT;
    }

    if (risk_level == RISK_NORMAL) {
        return ROUTE_FORWARD;
    }

    /* SENSITIVE — depends on trust level */
    if (trust_level == TRUST_PUBLIC_CLOUD) {
        return ROUTE_REDACT_FORWARD;
    }

    if (trust_level == TRUST_PRIVATE_CLOUD && force_redact) {
        return ROUTE_REDACT_FORWARD;
    }

    /* LOCAL or PRIVATE_CLOUD without force → data stays in trusted zone */
    return ROUTE_FORWARD;
}

void policy_cleanup(void) {
    secure_config_cleanup_global();
}
