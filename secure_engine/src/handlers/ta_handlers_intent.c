/**
 * @file ta_handlers_intent.c
 * @brief Structured intent evaluation handler for mock_ta.
 */

#include "ta_handlers.h"
#include "ta_intent_material.h"

#include "crypto_openssl.h"
#include "hmac_sha256.h"
#include "request_limits.h"
#include "session_mgr.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "vendor/cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ACTION_SUMMARY_TRUNCATION_SUFFIX "..."
#define ACTION_SUMMARY_UTF8_BYTES (MAX_CONFIRMATION_SUMMARY - 1)

typedef enum {
    EGRESS_KIND_NONE = 0,
    EGRESS_KIND_LOCAL_MODEL,
    EGRESS_KIND_PRIVATE_CLOUD_MODEL,
    EGRESS_KIND_PUBLIC_CLOUD_MODEL,
    EGRESS_KIND_EXTERNAL_RECIPIENT,
    EGRESS_KIND_EXTERNAL_SYSTEM,
} EgressKind;

typedef struct {
    EgressKind kind;
    const char *channel_name;
    char *purpose;
    char *destination;
} NormalizedEgress;

typedef struct {
    char *action_type;
    char *subject;
    char **data_labels;
    size_t data_label_count;
    NormalizedEgress egress;
} NormalizedIntent;

typedef struct {
    int present;
    int observed_contact_email;
    int observed_phone_number;
    EgressKind egress_kind;
    const char *egress_channel_name;
} PromptObservation;

static void secure_free_string(char **value) {
    if (!value || !*value) return;
    crypto_secure_clear(*value, strlen(*value) + 1);
    free(*value);
    *value = NULL;
}

static void secure_free_string_array(char **values, size_t count) {
    if (!values) return;
    for (size_t index = 0; index < count; index++) {
        secure_free_string(&values[index]);
    }
    free(values);
}

static void bytes_to_hex_local(
    const uint8_t *src,
    size_t src_len,
    char *dst,
    size_t dst_len
) {
    static const char hex[] = "0123456789abcdef";

    if (!src || !dst || dst_len < src_len * 2 + 1) return;
    for (size_t index = 0; index < src_len; index++) {
        dst[index * 2] = hex[(src[index] >> 4) & 0x0F];
        dst[index * 2 + 1] = hex[src[index] & 0x0F];
    }
    dst[src_len * 2] = '\0';
}

static char *dup_string(const char *value) {
    size_t length;
    char *copy;

    if (!value) return NULL;
    length = strlen(value);
    copy = malloc(length + 1);
    if (!copy) return NULL;
    memcpy(copy, value, length + 1);
    return copy;
}

static int ascii_is_whitespace(uint32_t codepoint) {
    return codepoint == 0x20U ||
           (codepoint >= 0x09U && codepoint <= 0x0DU) ||
           (codepoint >= 0x1CU && codepoint <= 0x1FU);
}

static int unicode_is_whitespace(uint32_t codepoint) {
    if (ascii_is_whitespace(codepoint)) return 1;
    if (codepoint == 0x85U || codepoint == 0xA0U || codepoint == 0x1680U) return 1;
    if (codepoint >= 0x2000U && codepoint <= 0x200AU) return 1;
    if (codepoint == 0x2028U || codepoint == 0x2029U || codepoint == 0x202FU) return 1;
    if (codepoint == 0x205FU || codepoint == 0x3000U) return 1;
    return 0;
}

static size_t decode_utf8_codepoint(
    const uint8_t *input,
    size_t input_len,
    uint32_t *codepoint
) {
    uint8_t lead;

    if (!input || input_len == 0 || !codepoint) return 0;
    lead = input[0];
    if ((lead & 0x80U) == 0U) {
        *codepoint = lead;
        return 1;
    }
    if ((lead & 0xE0U) == 0xC0U) {
        if (
            input_len < 2 ||
            (input[1] & 0xC0U) != 0x80U
        ) {
            *codepoint = lead;
            return 1;
        }
        *codepoint = ((uint32_t)(lead & 0x1FU) << 6) | (uint32_t)(input[1] & 0x3FU);
        if (*codepoint < 0x80U) {
            *codepoint = lead;
            return 1;
        }
        return 2;
    }
    if ((lead & 0xF0U) == 0xE0U) {
        if (
            input_len < 3 ||
            (input[1] & 0xC0U) != 0x80U ||
            (input[2] & 0xC0U) != 0x80U
        ) {
            *codepoint = lead;
            return 1;
        }
        *codepoint = ((uint32_t)(lead & 0x0FU) << 12) |
                     ((uint32_t)(input[1] & 0x3FU) << 6) |
                     (uint32_t)(input[2] & 0x3FU);
        if (
            *codepoint < 0x800U ||
            (*codepoint >= 0xD800U && *codepoint <= 0xDFFFU)
        ) {
            *codepoint = lead;
            return 1;
        }
        return 3;
    }
    if ((lead & 0xF8U) == 0xF0U) {
        if (
            input_len < 4 ||
            (input[1] & 0xC0U) != 0x80U ||
            (input[2] & 0xC0U) != 0x80U ||
            (input[3] & 0xC0U) != 0x80U
        ) {
            *codepoint = lead;
            return 1;
        }
        *codepoint = ((uint32_t)(lead & 0x07U) << 18) |
                     ((uint32_t)(input[1] & 0x3FU) << 12) |
                     ((uint32_t)(input[2] & 0x3FU) << 6) |
                     (uint32_t)(input[3] & 0x3FU);
        if (*codepoint < 0x10000U || *codepoint > 0x10FFFFU) {
            *codepoint = lead;
            return 1;
        }
        return 4;
    }
    *codepoint = lead;
    return 1;
}

static char *normalize_text_dup(const char *value) {
    size_t input_len;
    char *normalized;
    const uint8_t *bytes;
    size_t index = 0;
    size_t out = 0;
    int pending_space = 0;

    if (!value) return NULL;
    input_len = strlen(value);
    normalized = malloc(input_len + 1);
    if (!normalized) return NULL;
    bytes = (const uint8_t *)value;

    while (index < input_len) {
        uint32_t codepoint = 0;
        size_t char_len = decode_utf8_codepoint(bytes + index, input_len - index, &codepoint);

        if (char_len == 0) {
            secure_free_string(&normalized);
            return NULL;
        }
        if (unicode_is_whitespace(codepoint)) {
            pending_space = out > 0;
            index += char_len;
            continue;
        }
        if (pending_space) {
            normalized[out++] = ' ';
            pending_space = 0;
        }
        memcpy(normalized + out, bytes + index, char_len);
        out += char_len;
        index += char_len;
    }
    normalized[out] = '\0';
    return normalized;
}

static int compare_string_ptrs(const void *lhs, const void *rhs) {
    const char *const *left = lhs;
    const char *const *right = rhs;
    return strcmp(*left, *right);
}

static size_t utf8_char_len(unsigned char lead) {
    if ((lead & 0x80U) == 0U) return 1;
    if ((lead & 0xE0U) == 0xC0U) return 2;
    if ((lead & 0xF0U) == 0xE0U) return 3;
    if ((lead & 0xF8U) == 0xF0U) return 4;
    return 1;
}

static const char *data_sensitivity_name(size_t data_label_count) {
    return data_label_count > 0 ? "declared" : "none";
}

static const char *intent_risk_name(EgressKind kind, size_t data_label_count) {
    if (kind == EGRESS_KIND_EXTERNAL_RECIPIENT || kind == EGRESS_KIND_EXTERNAL_SYSTEM) {
        return "sensitive";
    }
    if (kind != EGRESS_KIND_NONE && kind != EGRESS_KIND_LOCAL_MODEL && data_label_count > 0) {
        return "sensitive";
    }
    return "normal";
}

static const char *map_channel_name(const char *channel) {
    if (strcmp(channel, "local_model") == 0) return "local_model";
    if (strcmp(channel, "private_cloud_model") == 0) return "private_cloud_model";
    if (strcmp(channel, "public_cloud_model") == 0) return "public_cloud_model";
    if (strcmp(channel, "external_recipient") == 0) return "external_recipient";
    if (strcmp(channel, "external_system") == 0) return "external_system";
    return NULL;
}

static EgressKind map_channel_kind(const char *channel_name) {
    if (!channel_name) return EGRESS_KIND_NONE;
    if (strcmp(channel_name, "local_model") == 0) return EGRESS_KIND_LOCAL_MODEL;
    if (strcmp(channel_name, "private_cloud_model") == 0) return EGRESS_KIND_PRIVATE_CLOUD_MODEL;
    if (strcmp(channel_name, "public_cloud_model") == 0) return EGRESS_KIND_PUBLIC_CLOUD_MODEL;
    if (strcmp(channel_name, "external_recipient") == 0) return EGRESS_KIND_EXTERNAL_RECIPIENT;
    return EGRESS_KIND_EXTERNAL_SYSTEM;
}

static void free_normalized_intent(NormalizedIntent *intent) {
    if (!intent) return;
    secure_free_string(&intent->action_type);
    secure_free_string(&intent->subject);
    secure_free_string_array(intent->data_labels, intent->data_label_count);
    intent->data_labels = NULL;
    secure_free_string(&intent->egress.purpose);
    secure_free_string(&intent->egress.destination);
    memset(intent, 0, sizeof(*intent));
}

static int parse_data_labels(const cJSON *root, char ***out_labels, size_t *out_count) {
    const cJSON *data_labels = cJSON_GetObjectItemCaseSensitive(root, "data_labels");
    char **labels = NULL;
    size_t label_count = 0;
    size_t item_count = 0;
    const cJSON *item = NULL;

    if (!out_labels || !out_count) return -1;
    *out_labels = NULL;
    *out_count = 0;
    if (!data_labels || cJSON_IsNull(data_labels)) return 0;
    if (!cJSON_IsArray(data_labels)) return -1;

    item_count = (size_t)cJSON_GetArraySize(data_labels);
    if (item_count > MAX_ACTION_DATA_LABEL_COUNT) return -1;
    if (item_count == 0) return 0;
    labels = calloc(item_count, sizeof(*labels));
    if (!labels) return -1;

    cJSON_ArrayForEach(item, data_labels) {
        char *normalized;

        if (!cJSON_IsString(item) || !item->valuestring) {
            secure_free_string_array(labels, label_count);
            return -1;
        }
        normalized = normalize_text_dup(item->valuestring);
        if (!normalized) {
            secure_free_string_array(labels, label_count);
            return -1;
        }
        if (strlen(normalized) > MAX_ACTION_DATA_LABEL_UTF8_BYTES) {
            secure_free_string(&normalized);
            secure_free_string_array(labels, label_count);
            return -1;
        }
        if (normalized[0] == '\0') {
            secure_free_string(&normalized);
            continue;
        }
        labels[label_count++] = normalized;
    }

    if (label_count == 0) {
        free(labels);
        return 0;
    }

    qsort(labels, label_count, sizeof(*labels), compare_string_ptrs);
    size_t unique_count = 0;
    for (size_t index = 0; index < label_count; index++) {
        if (unique_count > 0 && strcmp(labels[unique_count - 1], labels[index]) == 0) {
            secure_free_string(&labels[index]);
            continue;
        }
        labels[unique_count++] = labels[index];
    }

    *out_labels = labels;
    *out_count = unique_count;
    return 0;
}

static int parse_egress(const cJSON *root, NormalizedEgress *egress) {
    const cJSON *egress_obj = cJSON_GetObjectItemCaseSensitive(root, "egress");
    const cJSON *channel_item;
    const cJSON *purpose_item;
    const cJSON *destination_item;
    char *purpose = NULL;
    char *destination = NULL;
    const char *channel_name;

    if (!egress) return -1;
    memset(egress, 0, sizeof(*egress));
    if (!egress_obj || cJSON_IsNull(egress_obj)) return 0;
    if (!cJSON_IsObject(egress_obj)) return -1;

    channel_item = cJSON_GetObjectItemCaseSensitive(egress_obj, "channel");
    purpose_item = cJSON_GetObjectItemCaseSensitive(egress_obj, "purpose");
    destination_item = cJSON_GetObjectItemCaseSensitive(egress_obj, "destination");
    if (!cJSON_IsString(channel_item) || !channel_item->valuestring) return -1;
    if (!cJSON_IsString(purpose_item) || !purpose_item->valuestring) return -1;

    channel_name = map_channel_name(channel_item->valuestring);
    if (!channel_name) return -1;

    purpose = normalize_text_dup(purpose_item->valuestring);
    if (!purpose) {
        secure_free_string(&purpose);
        return -1;
    }
    if (strlen(purpose) > MAX_EGRESS_PURPOSE_UTF8_BYTES) {
        secure_free_string(&purpose);
        return -1;
    }

    if (destination_item && !cJSON_IsNull(destination_item)) {
        if (!cJSON_IsString(destination_item) || !destination_item->valuestring) {
            secure_free_string(&purpose);
            return -1;
        }
        destination = normalize_text_dup(destination_item->valuestring);
        if (!destination) {
            secure_free_string(&purpose);
            return -1;
        }
        if (strlen(destination) > MAX_EGRESS_DESTINATION_UTF8_BYTES) {
            secure_free_string(&destination);
            secure_free_string(&purpose);
            return -1;
        }
        if (destination[0] == '\0') {
            secure_free_string(&destination);
        }
    }

    egress->kind = map_channel_kind(channel_name);
    egress->channel_name = channel_name;
    egress->purpose = purpose;
    egress->destination = destination;
    return 0;
}

static int parse_normalized_intent(const cJSON *root, NormalizedIntent *intent) {
    const cJSON *action_type_item;
    const cJSON *subject_item;

    if (!root || !intent) return -1;
    memset(intent, 0, sizeof(*intent));

    action_type_item = cJSON_GetObjectItemCaseSensitive(root, "action_type");
    subject_item = cJSON_GetObjectItemCaseSensitive(root, "subject");
    if (!cJSON_IsString(action_type_item) || !action_type_item->valuestring) return -1;
    if (!cJSON_IsString(subject_item) || !subject_item->valuestring) return -1;

    intent->action_type = normalize_text_dup(action_type_item->valuestring);
    intent->subject = normalize_text_dup(subject_item->valuestring);
    if (!intent->action_type || !intent->subject) {
        free_normalized_intent(intent);
        return -1;
    }
    if (intent->action_type[0] == '\0' || intent->subject[0] == '\0') {
        free_normalized_intent(intent);
        return -1;
    }
    if (
        strlen(intent->action_type) > MAX_ACTION_TYPE_UTF8_BYTES ||
        strlen(intent->subject) > MAX_ACTION_SUBJECT_UTF8_BYTES
    ) {
        free_normalized_intent(intent);
        return -1;
    }
    if (parse_data_labels(root, &intent->data_labels, &intent->data_label_count) != 0) {
        free_normalized_intent(intent);
        return -1;
    }
    if (parse_egress(root, &intent->egress) != 0) {
        free_normalized_intent(intent);
        return -1;
    }
    return 0;
}

static int labels_contain_any(
    const NormalizedIntent *intent,
    const char *const *aliases,
    size_t alias_count
) {
    if (!intent || !aliases) return 0;
    for (size_t label_index = 0; label_index < intent->data_label_count; label_index++) {
        for (size_t alias_index = 0; alias_index < alias_count; alias_index++) {
            if (strcmp(intent->data_labels[label_index], aliases[alias_index]) == 0) return 1;
        }
    }
    return 0;
}

static int parse_prompt_observation(const cJSON *root, PromptObservation *observation) {
    const cJSON *observation_obj;
    const cJSON *data_labels;
    const cJSON *egress_channel;
    const cJSON *item;

    if (!observation) return -1;
    memset(observation, 0, sizeof(*observation));
    if (!root) return -1;

    observation_obj = cJSON_GetObjectItemCaseSensitive(root, "prompt_observation");
    if (!observation_obj || cJSON_IsNull(observation_obj)) return 0;
    if (!cJSON_IsObject(observation_obj)) return -1;

    data_labels = cJSON_GetObjectItemCaseSensitive(observation_obj, "data_labels");
    if (data_labels && !cJSON_IsNull(data_labels)) {
        if (!cJSON_IsArray(data_labels)) return -1;
        cJSON_ArrayForEach(item, data_labels) {
            if (!cJSON_IsString(item) || !item->valuestring) return -1;
            if (strcmp(item->valuestring, "contact_email") == 0) {
                observation->observed_contact_email = 1;
                continue;
            }
            if (strcmp(item->valuestring, "phone_number") == 0) {
                observation->observed_phone_number = 1;
                continue;
            }
            return -1;
        }
    }

    egress_channel = cJSON_GetObjectItemCaseSensitive(observation_obj, "egress_channel");
    if (egress_channel && !cJSON_IsNull(egress_channel)) {
        if (!cJSON_IsString(egress_channel) || !egress_channel->valuestring) return -1;
        observation->egress_channel_name = map_channel_name(egress_channel->valuestring);
        if (!observation->egress_channel_name) return -1;
        observation->egress_kind = map_channel_kind(observation->egress_channel_name);
    }

    observation->present =
        observation->observed_contact_email ||
        observation->observed_phone_number ||
        observation->egress_kind != EGRESS_KIND_NONE;
    return 0;
}

static char *join_labels(const NormalizedIntent *intent) {
    size_t total = 0;
    char *joined;
    size_t offset = 0;

    if (!intent) return NULL;
    if (intent->data_label_count == 0) return dup_string("none");

    for (size_t index = 0; index < intent->data_label_count; index++) {
        total += strlen(intent->data_labels[index]);
        if (index > 0) total += 2;
    }
    joined = malloc(total + 1);
    if (!joined) return NULL;

    for (size_t index = 0; index < intent->data_label_count; index++) {
        size_t label_len = strlen(intent->data_labels[index]);

        if (index > 0) {
            memcpy(joined + offset, ", ", 2);
            offset += 2;
        }
        memcpy(joined + offset, intent->data_labels[index], label_len);
        offset += label_len;
    }
    joined[offset] = '\0';
    return joined;
}

static char *truncate_summary(const char *summary) {
    static const char suffix[] = ACTION_SUMMARY_TRUNCATION_SUFFIX;
    const size_t suffix_len = sizeof(suffix) - 1;
    const size_t budget = ACTION_SUMMARY_UTF8_BYTES - suffix_len;
    size_t input_len;
    size_t src_index = 0;
    size_t out_index = 0;
    char *truncated;

    if (!summary) return NULL;
    input_len = strlen(summary);
    if (input_len <= ACTION_SUMMARY_UTF8_BYTES) return dup_string(summary);

    truncated = malloc(ACTION_SUMMARY_UTF8_BYTES + 1);
    if (!truncated) return NULL;

    while (summary[src_index] != '\0') {
        size_t char_len = utf8_char_len((unsigned char)summary[src_index]);

        if (src_index + char_len > input_len || out_index + char_len > budget) break;
        memcpy(truncated + out_index, summary + src_index, char_len);
        out_index += char_len;
        src_index += char_len;
    }
    while (out_index > 0 && truncated[out_index - 1] == ' ') out_index--;
    memcpy(truncated + out_index, suffix, suffix_len);
    out_index += suffix_len;
    truncated[out_index] = '\0';
    return truncated;
}

static char *build_action_summary_string(const NormalizedIntent *intent) {
    char *labels = NULL;
    char *summary = NULL;
    char *truncated = NULL;
    int written;

    if (!intent) return NULL;
    labels = join_labels(intent);
    if (!labels) return NULL;

    if (intent->egress.kind == EGRESS_KIND_NONE) {
        written = snprintf(
            NULL,
            0,
            "%s: %s [data_labels: %s]",
            intent->action_type,
            intent->subject,
            labels
        );
    } else {
        written = snprintf(
            NULL,
            0,
            "%s: %s [data_labels: %s] -> %s (%s)",
            intent->action_type,
            intent->subject,
            labels,
            intent->egress.channel_name,
            intent->egress.purpose
        );
    }
    if (written < 0) {
        secure_free_string(&labels);
        return NULL;
    }

    summary = malloc((size_t)written + 1);
    if (!summary) {
        secure_free_string(&labels);
        return NULL;
    }
    if (intent->egress.kind == EGRESS_KIND_NONE) {
        snprintf(
            summary,
            (size_t)written + 1,
            "%s: %s [data_labels: %s]",
            intent->action_type,
            intent->subject,
            labels
        );
    } else {
        snprintf(
            summary,
            (size_t)written + 1,
            "%s: %s [data_labels: %s] -> %s (%s)",
            intent->action_type,
            intent->subject,
            labels,
            intent->egress.channel_name,
            intent->egress.purpose
        );
    }
    secure_free_string(&labels);
    truncated = truncate_summary(summary);
    secure_free_string(&summary);
    return truncated;
}

static cJSON *build_action_payload_json(const NormalizedIntent *intent) {
    cJSON *payload = cJSON_CreateObject();
    cJSON *labels = cJSON_CreateArray();

    if (!payload || !labels) goto error;
    cJSON_AddStringToObject(payload, "action_type", intent->action_type);
    for (size_t index = 0; index < intent->data_label_count; index++) {
        cJSON_AddItemToArray(labels, cJSON_CreateString(intent->data_labels[index]));
    }
    cJSON_AddItemToObject(payload, "data_labels", labels);

    if (intent->egress.kind != EGRESS_KIND_NONE) {
        cJSON *egress = cJSON_CreateObject();

        if (!egress) goto error;
        cJSON_AddStringToObject(egress, "channel", intent->egress.channel_name);
        if (intent->egress.destination) {
            cJSON_AddStringToObject(egress, "destination", intent->egress.destination);
        } else {
            cJSON_AddNullToObject(egress, "destination");
        }
        cJSON_AddStringToObject(egress, "purpose", intent->egress.purpose);
        cJSON_AddItemToObject(payload, "egress", egress);
    }

    cJSON_AddStringToObject(payload, "subject", intent->subject);
    return payload;

error:
    cJSON_Delete(payload);
    return NULL;
}

static int append_reason_code(cJSON *reason_codes, const char *reason) {
    if (!reason_codes || !reason) return -1;
    if (cJSON_AddItemToArray(reason_codes, cJSON_CreateString(reason)) == 0) return -1;
    return 0;
}

static int append_intent_reason_codes(cJSON *reason_codes, const NormalizedIntent *intent) {
    if (!reason_codes || !intent) return -1;
    if (
        intent->egress.kind != EGRESS_KIND_NONE &&
        intent->egress.kind != EGRESS_KIND_LOCAL_MODEL &&
        append_reason_code(reason_codes, "non_local_egress") != 0
    ) {
        return -1;
    }
    if (
        intent->egress.kind == EGRESS_KIND_EXTERNAL_RECIPIENT &&
        append_reason_code(reason_codes, "external_recipient") != 0
    ) {
        return -1;
    }
    if (
        intent->egress.kind == EGRESS_KIND_EXTERNAL_SYSTEM &&
        append_reason_code(reason_codes, "external_system") != 0
    ) {
        return -1;
    }
    if (
        intent->data_label_count > 0 &&
        append_reason_code(reason_codes, "declared_data_labels") != 0
    ) {
        return -1;
    }
    return 0;
}

static const char *consistency_verdict_name(int observed, int mismatch) {
    if (mismatch) return "mismatch";
    if (observed) return "match";
    return "indeterminate";
}

static int append_prompt_observation_reason_codes(
    cJSON *reason_codes,
    const NormalizedIntent *intent,
    const PromptObservation *observation,
    int *mismatch_out
) {
    static const char *contact_email_aliases[] = {
        "contact_email",
        "email",
        "email_address",
        "recipient_email",
    };
    static const char *phone_number_aliases[] = {
        "phone",
        "phone_number",
        "contact_phone",
        "contact_phone_number",
    };
    int mismatch = 0;

    if (!reason_codes || !intent || !observation || !mismatch_out) return -1;
    *mismatch_out = 0;
    if (!observation->present) return 0;

    if (observation->observed_contact_email) {
        if (append_reason_code(reason_codes, "observed_contact_email") != 0) return -1;
        if (
            !labels_contain_any(
                intent,
                contact_email_aliases,
                sizeof(contact_email_aliases) / sizeof(contact_email_aliases[0])
            )
        ) {
            if (append_reason_code(reason_codes, "missing_declared_contact_email") != 0) return -1;
            mismatch = 1;
        }
    }
    if (observation->observed_phone_number) {
        if (append_reason_code(reason_codes, "observed_phone_number") != 0) return -1;
        if (
            !labels_contain_any(
                intent,
                phone_number_aliases,
                sizeof(phone_number_aliases) / sizeof(phone_number_aliases[0])
            )
        ) {
            if (append_reason_code(reason_codes, "missing_declared_phone_number") != 0) return -1;
            mismatch = 1;
        }
    }
    if (observation->egress_kind != EGRESS_KIND_NONE) {
        const char *observed_reason =
            observation->egress_kind == EGRESS_KIND_PUBLIC_CLOUD_MODEL
                ? "observed_public_cloud_egress"
                : observation->egress_kind == EGRESS_KIND_EXTERNAL_RECIPIENT
                    ? "observed_external_recipient"
                    : "observed_external_system";
        if (append_reason_code(reason_codes, observed_reason) != 0) return -1;
        if (intent->egress.kind == EGRESS_KIND_NONE) {
            if (append_reason_code(reason_codes, "missing_egress_declaration") != 0) return -1;
            mismatch = 1;
        } else if (intent->egress.kind != observation->egress_kind) {
            if (append_reason_code(reason_codes, "egress_channel_mismatch") != 0) return -1;
            mismatch = 1;
        }
    }
    *mismatch_out = mismatch;
    return 0;
}

static cJSON *build_adjudication_json(
    const NormalizedIntent *intent,
    const PromptObservation *observation
) {
    cJSON *payload = cJSON_CreateObject();
    cJSON *reason_codes = cJSON_CreateArray();
    int mismatch = 0;

    if (!payload || !reason_codes) goto error;
    cJSON_AddStringToObject(payload, "action_type", intent->action_type);
    if (append_intent_reason_codes(reason_codes, intent) != 0) goto error;
    if (observation != NULL) {
        if (
            append_prompt_observation_reason_codes(
                reason_codes,
                intent,
                observation,
                &mismatch
            ) != 0
        ) {
            goto error;
        }
    }
    cJSON_AddStringToObject(
        payload,
        "consistency_verdict",
        consistency_verdict_name(observation != NULL && observation->present, mismatch)
    );
    cJSON_AddNumberToObject(payload, "data_label_count", (double)intent->data_label_count);
    cJSON_AddStringToObject(
        payload,
        "data_sensitivity",
        data_sensitivity_name(intent->data_label_count)
    );
    if (intent->egress.kind == EGRESS_KIND_NONE) {
        cJSON_AddNullToObject(payload, "egress_channel");
    } else {
        cJSON_AddStringToObject(payload, "egress_channel", intent->egress.channel_name);
    }
    cJSON_AddStringToObject(
        payload,
        "intent_risk",
        intent_risk_name(intent->egress.kind, intent->data_label_count)
    );
    cJSON_AddItemToObject(payload, "reason_codes", reason_codes);
    cJSON_AddStringToObject(payload, "subject", intent->subject);
    return payload;

error:
    cJSON_Delete(payload);
    return NULL;
}

static int json_digest_hex(cJSON *payload, char out_hex[TOKEN_HEX_LEN + 1]) {
    char *serialized = NULL;
    uint8_t digest[SHA256_DIGEST_SIZE];

    if (!payload || !out_hex) return -1;
    serialized = cJSON_PrintUnformatted(payload);
    if (!serialized) return -1;
    sha256((const uint8_t *)serialized, strlen(serialized), digest);
    bytes_to_hex_local(digest, sizeof(digest), out_hex, TOKEN_HEX_LEN + 1);
    secure_free_string(&serialized);
    return 0;
}

int ta_build_trusted_intent_material_response(const cJSON *root, cJSON **response_out) {
    NormalizedIntent intent = {0};
    PromptObservation observation = {0};
    cJSON *action_payload = NULL;
    cJSON *adjudication = NULL;
    cJSON *response = NULL;
    char action_digest_hex[TOKEN_HEX_LEN + 1];
    char egress_digest_hex[TOKEN_HEX_LEN + 1];
    char adjudication_digest_hex[TOKEN_HEX_LEN + 1];
    char *summary = NULL;

    if (!response_out) return -1;
    *response_out = NULL;

    if (parse_normalized_intent(root, &intent) != 0) goto error;
    if (parse_prompt_observation(root, &observation) != 0) goto error;

    summary = build_action_summary_string(&intent);
    if (!summary) goto error;
    action_payload = build_action_payload_json(&intent);
    adjudication = build_adjudication_json(&intent, &observation);
    response = cJSON_CreateObject();
    if (!action_payload || !adjudication || !response) goto error;
    if (json_digest_hex(action_payload, action_digest_hex) != 0) goto error;
    if (json_digest_hex(adjudication, adjudication_digest_hex) != 0) goto error;

    cJSON_AddStringToObject(response, "action_summary", summary);
    cJSON_AddStringToObject(response, "action_intent_digest", action_digest_hex);
    if (intent.egress.kind != EGRESS_KIND_NONE) {
        cJSON *egress_payload = cJSON_GetObjectItemCaseSensitive(action_payload, "egress");

        if (!egress_payload) goto error;
        if (json_digest_hex(egress_payload, egress_digest_hex) != 0) goto error;
        cJSON_AddStringToObject(response, "egress_intent_digest", egress_digest_hex);
    } else {
        cJSON_AddNullToObject(response, "egress_intent_digest");
    }
    cJSON_AddItemToObject(response, "intent_adjudication", adjudication);
    adjudication = NULL;
    cJSON_AddStringToObject(response, "intent_adjudication_digest", adjudication_digest_hex);

    *response_out = response;
    cJSON_Delete(action_payload);
    cJSON_Delete(adjudication);
    secure_free_string(&summary);
    free_normalized_intent(&intent);
    return 0;

error:
    cJSON_Delete(action_payload);
    cJSON_Delete(adjudication);
    cJSON_Delete(response);
    secure_free_string(&summary);
    free_normalized_intent(&intent);
    return -1;
}

int handle_evaluate_intent(int fd, const uint8_t *payload, uint32_t len) {
    cJSON *root = cJSON_ParseWithLength((const char *)payload, len);
    cJSON *response = NULL;
    int rc;

    if (!root) return ta_send_error(fd, CMD_EVALUATE_INTENT);
    if (ta_build_trusted_intent_material_response(root, &response) != 0) {
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_EVALUATE_INTENT);
    }
    rc = ta_send_json_response(fd, CMD_EVALUATE_INTENT, response);
    cJSON_Delete(response);
    cJSON_Delete(root);
    return rc;
}
