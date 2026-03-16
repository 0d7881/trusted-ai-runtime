/**
 * @file redact.c
 * @brief Sensitive data redaction with regex replacement.
 *
 * Applies redaction rules sequentially (longest-match-first, as ordered
 * in rules.json) using POSIX ERE regexec() for match finding and manual
 * buffer construction for replacement. No heap allocation in the hot path.
 */

#include "redact.h"
#include "secure_config.h"

#include <string.h>

/* Forward declaration for global config init (defined in secure_config.c) */
int secure_config_init_global(const char *path);
void secure_config_cleanup_global(void);

/**
 * Replace all occurrences of regex match in input with replacement string.
 *
 * @param re           Compiled regex (must support submatch via regexec).
 * @param input        Source text to search.
 * @param replacement  Replacement string for each match.
 * @param output       Output buffer (caller-allocated).
 * @param output_size  Size of output buffer.
 * @return Number of replacements made.
 */
static int regex_replace_all(const regex_t *re, const char *input,
                              const char *replacement, char *output,
                              size_t output_size) {
    int count = 0;
    const char *cursor = input;
    char *out = output;
    char *out_end = output + output_size - 1;
    regmatch_t match;
    size_t repl_len = strlen(replacement);

    while (*cursor && regexec(re, cursor, 1, &match, 0) == 0) {
        /* Sanity check: match must be valid */
        if (match.rm_so < 0 || match.rm_eo <= match.rm_so) break;

        /* Copy text before match */
        size_t prefix_len = (size_t)match.rm_so;
        if (out + prefix_len + repl_len > out_end) break;

        memcpy(out, cursor, prefix_len);
        out += prefix_len;

        /* Copy replacement */
        memcpy(out, replacement, repl_len);
        out += repl_len;

        cursor += match.rm_eo;
        count++;

        /* Safety: prevent infinite loop on zero-length match */
        if (match.rm_so == match.rm_eo) {
            if (*cursor && out < out_end) {
                *out++ = *cursor++;
            } else {
                break;
            }
        }
    }

    /* Copy remaining text */
    size_t remaining = strlen(cursor);
    if (out + remaining <= out_end) {
        memcpy(out, cursor, remaining);
        out += remaining;
    }
    *out = '\0';

    return count;
}

int redact_init(const char *config_path) {
    return secure_config_init_global(config_path);
}

int redact_text(const char *input, RedactResult *result) {
    if (!input || !result) return -1;

    const SecureConfig *cfg = secure_config_get();
    if (!cfg) return -1;

    memset(result, 0, sizeof(*result));

    /* Copy input to result buffer as working text */
    size_t input_len = strlen(input);
    if (input_len >= MAX_REDACTED_TEXT) {
        input_len = MAX_REDACTED_TEXT - 1;
    }
    memcpy(result->redacted_text, input, input_len);
    result->redacted_text[input_len] = '\0';

    /* Temporary buffer for regex replacement (alternating with result) */
    char temp[MAX_REDACTED_TEXT];

    for (int i = 0; i < cfg->redact_count; i++) {
        if (!cfg->redact_rules[i].valid) continue;

        int count = regex_replace_all(
            &cfg->redact_rules[i].compiled,
            result->redacted_text,
            cfg->redact_rules[i].placeholder,
            temp, sizeof(temp)
        );

        if (count > 0) {
            /* Copy temp back to result buffer */
            memcpy(result->redacted_text, temp, MAX_REDACTED_TEXT);
            result->redaction_count += count;

            /* Record the redacted type (deduplicated) */
            int already_recorded = 0;
            for (int j = 0; j < result->type_count; j++) {
                if (strcmp(result->redacted_types[j],
                           cfg->redact_rules[i].type_name) == 0) {
                    already_recorded = 1;
                    break;
                }
            }
            if (!already_recorded && result->type_count < MAX_REDACTED_TYPES) {
                strncpy(result->redacted_types[result->type_count],
                        cfg->redact_rules[i].type_name,
                        MAX_TYPE_LEN - 1);
                result->type_count++;
            }
        }
    }

    return 0;
}

void redact_cleanup(void) {
    secure_config_cleanup_global();
}
