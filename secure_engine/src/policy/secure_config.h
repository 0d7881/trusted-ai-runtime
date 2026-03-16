/**
 * @file secure_config.h
 * @brief Rule loading from JSON configuration.
 *
 * Simulates TEE Secure Storage: loads classification and redaction rules
 * from a JSON file, compiles POSIX ERE patterns, and provides read-only
 * access to the compiled configuration.
 */

#ifndef TAGW_SECURE_CONFIG_H
#define TAGW_SECURE_CONFIG_H

#include <regex.h>
#include <stdint.h>

#define MAX_RULES     32
#define MAX_DESC_LEN  128
#define MAX_PLACEHOLDER_LEN 64

/** A single classification rule (compiled regex + description). */
typedef struct {
    regex_t compiled;
    char    description[MAX_DESC_LEN];
    int     case_insensitive;
    int     valid; /* 1 if compiled successfully */
} ClassifyRule;

/** A single redaction rule (compiled regex + placeholder + type name). */
typedef struct {
    regex_t compiled;
    char    placeholder[MAX_PLACEHOLDER_LEN];
    char    type_name[32];
    int     valid;
} RedactRule;

/** Complete engine configuration with compiled rules. */
typedef struct {
    ClassifyRule blocked_rules[MAX_RULES];
    int32_t      blocked_count;
    ClassifyRule sensitive_rules[MAX_RULES];
    int32_t      sensitive_count;
    RedactRule   redact_rules[MAX_RULES];
    int32_t      redact_count;
} SecureConfig;

/**
 * Load and compile rules from a JSON file.
 *
 * @param path  Path to rules.json. NULL uses built-in defaults.
 * @param cfg   Output: caller-allocated SecureConfig to fill.
 * @return 0 on success, -1 on error.
 */
int secure_config_load(const char *path, SecureConfig *cfg);

/**
 * Get the global configuration (set by policy_init/redact_init).
 *
 * @return Pointer to global config, or NULL if not initialized.
 */
const SecureConfig *secure_config_get(void);

/**
 * Free compiled regex resources in a SecureConfig.
 *
 * @param cfg  Config to clean up.
 */
void secure_config_cleanup(SecureConfig *cfg);

#endif /* TAGW_SECURE_CONFIG_H */
