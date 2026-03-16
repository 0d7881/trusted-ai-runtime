/**
 * @file redact.h
 * @brief Sensitive data redaction API.
 *
 * Replaces PII patterns with deterministic placeholders using the same
 * rules as the Python redactor. Longest-match-first ordering prevents
 * partial-replacement collisions.
 */

#ifndef TAGW_REDACT_H
#define TAGW_REDACT_H

#include "types.h"

/**
 * Initialize the redaction engine.
 *
 * @param config_path  Path to rules.json, or NULL for built-in defaults.
 * @return 0 on success, -1 on error.
 */
int redact_init(const char *config_path);

/**
 * Redact sensitive data from input text.
 *
 * Applies redaction rules in order (longest-match-first).
 * Caller must zero-initialize *result before calling.
 *
 * @param input   UTF-8 input text to redact.
 * @param result  Output: caller-allocated RedactResult.
 * @return 0 on success, -1 on error.
 */
int redact_text(const char *input, RedactResult *result);

/**
 * Release resources held by the redaction engine.
 */
void redact_cleanup(void);

#endif /* TAGW_REDACT_H */
