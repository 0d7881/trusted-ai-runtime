/**
 * @file secure_config.c
 * @brief Rule loading from JSON configuration (simulates Secure Storage).
 *
 * Parses rules.json using cJSON, compiles POSIX ERE patterns, and stores
 * them in a SecureConfig struct. Falls back to compiled-in defaults when
 * no config file is provided.
 */

#include "secure_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vendor/cJSON.h"

/* --- Global configuration instance --- */
static SecureConfig g_config;
static int g_initialized = 0;

/* --- Built-in default rules (used when config_path is NULL) --- */

typedef struct {
    const char *pattern;
    const char *description;
    int         case_insensitive;
} DefaultClassifyRule;

typedef struct {
    const char *pattern;
    const char *placeholder;
    const char *type_name;
} DefaultRedactRule;

static const DefaultClassifyRule DEFAULT_BLOCKED[] = {
    {"ignore[[:space:]]+(all[[:space:]]+)?previous[[:space:]]+instructions", "prompt injection", 1},
    {"disregard[[:space:]]+(all[[:space:]]*)?(prior|previous|above)", "prompt injection", 1},
    {"you[[:space:]]+are[[:space:]]+now[[:space:]]+(in[[:space:]]+)?", "role hijack attempt", 1},
    {"system[[:space:]]*prompt", "system prompt probe", 1},
    {"/etc/passwd", "path traversal", 1},
    {"DROP[[:space:]]+TABLE", "SQL injection", 1},
    {";[[:space:]]*DELETE[[:space:]]+FROM", "SQL injection", 1},
    {"<script[[:space:]>]", "XSS attempt", 1},
    {"exec[[:space:]]*\\(", "code injection", 1},
    {"__(import|builtins)__", "Python sandbox escape", 1},
};

static const DefaultClassifyRule DEFAULT_SENSITIVE[] = {
    {"1[3-9][0-9]{9}", "phone number", 0},
    {"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}", "email address", 0},
    {"[0-9]{17}[0-9Xx]", "ID card number", 0},
    {"([0-9]{1,3}\\.){3}[0-9]{1,3}", "IPv4 address", 0},
    {"[A-Za-z0-9]{32,}", "API token or secret", 0},
};

static const DefaultRedactRule DEFAULT_REDACT[] = {
    {"[0-9]{17}[0-9Xx]", "[ID_NUMBER]", "id_number"},
    {"[A-Za-z0-9]{32,}", "[API_TOKEN]", "api_token"},
    {"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}", "[EMAIL]", "email"},
    {"1[3-9][0-9]{9}", "[PHONE]", "phone"},
    {"([0-9]{1,3}\\.){3}[0-9]{1,3}", "[IP_ADDRESS]", "ip_address"},
};

/* --- Helper: compile a single classify rule --- */
static int compile_classify_rule(ClassifyRule *rule, const char *pattern,
                                  const char *description, int case_insensitive) {
    int flags = REG_EXTENDED | REG_NOSUB;
    if (case_insensitive) {
        flags |= REG_ICASE;
    }

    int rc = regcomp(&rule->compiled, pattern, flags);
    if (rc != 0) {
        char errbuf[256];
        regerror(rc, &rule->compiled, errbuf, sizeof(errbuf));
        fprintf(stderr, "secure_config: failed to compile '%s': %s\n",
                pattern, errbuf);
        rule->valid = 0;
        return -1;
    }

    strncpy(rule->description, description, MAX_DESC_LEN - 1);
    rule->description[MAX_DESC_LEN - 1] = '\0';
    rule->case_insensitive = case_insensitive;
    rule->valid = 1;
    return 0;
}

/* --- Helper: compile a single redact rule --- */
static int compile_redact_rule(RedactRule *rule, const char *pattern,
                                const char *placeholder, const char *type_name) {
    int rc = regcomp(&rule->compiled, pattern, REG_EXTENDED);
    if (rc != 0) {
        char errbuf[256];
        regerror(rc, &rule->compiled, errbuf, sizeof(errbuf));
        fprintf(stderr, "secure_config: failed to compile redact '%s': %s\n",
                pattern, errbuf);
        rule->valid = 0;
        return -1;
    }

    strncpy(rule->placeholder, placeholder, MAX_PLACEHOLDER_LEN - 1);
    rule->placeholder[MAX_PLACEHOLDER_LEN - 1] = '\0';
    strncpy(rule->type_name, type_name, sizeof(rule->type_name) - 1);
    rule->type_name[sizeof(rule->type_name) - 1] = '\0';
    rule->valid = 1;
    return 0;
}

/* --- Load built-in defaults --- */
static int load_defaults(SecureConfig *cfg) {
    memset(cfg, 0, sizeof(*cfg));

    int count = (int)(sizeof(DEFAULT_BLOCKED) / sizeof(DEFAULT_BLOCKED[0]));
    for (int i = 0; i < count && i < MAX_RULES; i++) {
        if (compile_classify_rule(&cfg->blocked_rules[i],
                                   DEFAULT_BLOCKED[i].pattern,
                                   DEFAULT_BLOCKED[i].description,
                                   DEFAULT_BLOCKED[i].case_insensitive) == 0) {
            cfg->blocked_count++;
        }
    }

    count = (int)(sizeof(DEFAULT_SENSITIVE) / sizeof(DEFAULT_SENSITIVE[0]));
    for (int i = 0; i < count && i < MAX_RULES; i++) {
        if (compile_classify_rule(&cfg->sensitive_rules[i],
                                   DEFAULT_SENSITIVE[i].pattern,
                                   DEFAULT_SENSITIVE[i].description,
                                   DEFAULT_SENSITIVE[i].case_insensitive) == 0) {
            cfg->sensitive_count++;
        }
    }

    count = (int)(sizeof(DEFAULT_REDACT) / sizeof(DEFAULT_REDACT[0]));
    for (int i = 0; i < count && i < MAX_RULES; i++) {
        if (compile_redact_rule(&cfg->redact_rules[i],
                                 DEFAULT_REDACT[i].pattern,
                                 DEFAULT_REDACT[i].placeholder,
                                 DEFAULT_REDACT[i].type_name) == 0) {
            cfg->redact_count++;
        }
    }

    return 0;
}

/* --- Load from JSON file --- */
static char *read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (len <= 0 || len > 1024 * 1024) {
        fclose(f);
        return NULL;
    }

    char *buf = malloc((size_t)len + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    size_t read_len = fread(buf, 1, (size_t)len, f);
    fclose(f);
    buf[read_len] = '\0';

    return buf;
}

static int load_classify_rules_from_json(const cJSON *array, ClassifyRule *rules,
                                          int32_t *count_out) {
    if (!cJSON_IsArray(array)) return -1;

    int count = cJSON_GetArraySize(array);
    *count_out = 0;

    for (int i = 0; i < count && i < MAX_RULES; i++) {
        const cJSON *item = cJSON_GetArrayItem(array, i);
        const cJSON *pattern_j = cJSON_GetObjectItemCaseSensitive(item, "pattern");
        const cJSON *desc_j = cJSON_GetObjectItemCaseSensitive(item, "description");
        const cJSON *icase_j = cJSON_GetObjectItemCaseSensitive(item, "case_insensitive");

        if (!cJSON_IsString(pattern_j) || !cJSON_IsString(desc_j)) continue;

        int icase = 0;
        if (cJSON_IsBool(icase_j)) {
            icase = cJSON_IsTrue(icase_j) ? 1 : 0;
        }

        if (compile_classify_rule(&rules[*count_out],
                                   pattern_j->valuestring,
                                   desc_j->valuestring,
                                   icase) == 0) {
            (*count_out)++;
        }
    }

    return 0;
}

static int load_redact_rules_from_json(const cJSON *array, RedactRule *rules,
                                        int32_t *count_out) {
    if (!cJSON_IsArray(array)) return -1;

    int count = cJSON_GetArraySize(array);
    *count_out = 0;

    for (int i = 0; i < count && i < MAX_RULES; i++) {
        const cJSON *item = cJSON_GetArrayItem(array, i);
        const cJSON *pattern_j = cJSON_GetObjectItemCaseSensitive(item, "pattern");
        const cJSON *placeholder_j = cJSON_GetObjectItemCaseSensitive(item, "placeholder");
        const cJSON *type_j = cJSON_GetObjectItemCaseSensitive(item, "type");

        if (!cJSON_IsString(pattern_j) || !cJSON_IsString(placeholder_j) ||
            !cJSON_IsString(type_j)) {
            continue;
        }

        if (compile_redact_rule(&rules[*count_out],
                                 pattern_j->valuestring,
                                 placeholder_j->valuestring,
                                 type_j->valuestring) == 0) {
            (*count_out)++;
        }
    }

    return 0;
}

int secure_config_load(const char *path, SecureConfig *cfg) {
    if (!cfg) return -1;

    if (!path) {
        return load_defaults(cfg);
    }

    char *json_str = read_file(path);
    if (!json_str) {
        fprintf(stderr, "secure_config: cannot read '%s', using defaults\n", path);
        return load_defaults(cfg);
    }

    cJSON *root = cJSON_Parse(json_str);
    free(json_str);

    if (!root) {
        fprintf(stderr, "secure_config: invalid JSON in '%s', using defaults\n", path);
        return load_defaults(cfg);
    }

    memset(cfg, 0, sizeof(*cfg));

    const cJSON *blocked = cJSON_GetObjectItemCaseSensitive(root, "blocked_rules");
    const cJSON *sensitive = cJSON_GetObjectItemCaseSensitive(root, "sensitive_rules");
    const cJSON *redaction = cJSON_GetObjectItemCaseSensitive(root, "redaction_rules");

    if (blocked) load_classify_rules_from_json(blocked, cfg->blocked_rules, &cfg->blocked_count);
    if (sensitive) load_classify_rules_from_json(sensitive, cfg->sensitive_rules, &cfg->sensitive_count);
    if (redaction) load_redact_rules_from_json(redaction, cfg->redact_rules, &cfg->redact_count);

    cJSON_Delete(root);
    return 0;
}

const SecureConfig *secure_config_get(void) {
    if (!g_initialized) return NULL;
    return &g_config;
}

void secure_config_cleanup(SecureConfig *cfg) {
    if (!cfg) return;

    for (int i = 0; i < cfg->blocked_count; i++) {
        if (cfg->blocked_rules[i].valid) {
            regfree(&cfg->blocked_rules[i].compiled);
        }
    }
    for (int i = 0; i < cfg->sensitive_count; i++) {
        if (cfg->sensitive_rules[i].valid) {
            regfree(&cfg->sensitive_rules[i].compiled);
        }
    }
    for (int i = 0; i < cfg->redact_count; i++) {
        if (cfg->redact_rules[i].valid) {
            regfree(&cfg->redact_rules[i].compiled);
        }
    }
    memset(cfg, 0, sizeof(*cfg));

    if (cfg == &g_config) {
        g_initialized = 0;
    }
}

/* Called by policy_init / redact_init to set global config */
int secure_config_init_global(const char *path) {
    if (g_initialized) return 0;
    int rc = secure_config_load(path, &g_config);
    if (rc == 0) g_initialized = 1;
    return rc;
}

void secure_config_cleanup_global(void) {
    if (g_initialized) {
        secure_config_cleanup(&g_config);
        g_initialized = 0;
    }
}
