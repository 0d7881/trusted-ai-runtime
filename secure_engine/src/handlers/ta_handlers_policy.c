/**
 * @file ta_handlers_policy.c
 * @brief Policy-related command handlers for mock_ta.
 */

#include "ta_handlers.h"

#include "hmac_sha256.h"
#include "policy_core.h"
#include "redact.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"
#include "types.h"

#include <string.h>

int handle_classify(int fd, const uint8_t *payload, uint32_t len) {
    char input[TA_MAX_PAYLOAD];
    ClassifyResult result = {0};
    uint8_t response[TA_MAX_PAYLOAD];
    size_t pos = 0;
    uint32_t text_len;
    int route;

    if (len < 2) return ta_send_error(fd, CMD_CLASSIFY);

    text_len = len - 1;
    if (text_len >= sizeof(input)) text_len = sizeof(input) - 1;
    memcpy(input, payload + 1, text_len);
    input[text_len] = '\0';

    if (classify_input(input, &result) != 0) return ta_send_error(fd, CMD_CLASSIFY);

    route = decide_route(result.risk_level, (int)payload[0], 0);
    response[pos++] = STATUS_OK;
    response[pos++] = (uint8_t)result.risk_level;
    response[pos++] = (uint8_t)route;
    response[pos++] = (uint8_t)result.reason_count;

    for (int i = 0; i < result.reason_count && pos + 2 < sizeof(response); i++) {
        size_t reason_len = strlen(result.reasons[i]);

        if (reason_len > 255) reason_len = 255;
        response[pos++] = (uint8_t)((reason_len >> 8) & 0xFF);
        response[pos++] = (uint8_t)(reason_len & 0xFF);
        memcpy(response + pos, result.reasons[i], reason_len);
        pos += reason_len;
    }

    return ta_send_response(fd, CMD_CLASSIFY, response, (uint32_t)pos);
}

int handle_redact(int fd, const uint8_t *payload, uint32_t len) {
    char input[TA_MAX_PAYLOAD];
    RedactResult result = {0};
    uint8_t response[TA_MAX_PAYLOAD];
    size_t pos = 0;

    if (len >= sizeof(input)) len = sizeof(input) - 1;
    memcpy(input, payload, len);
    input[len] = '\0';

    if (redact_text(input, &result) != 0) return ta_send_error(fd, CMD_REDACT);

    response[pos++] = STATUS_OK;
    response[pos++] = (uint8_t)((result.redaction_count >> 8) & 0xFF);
    response[pos++] = (uint8_t)(result.redaction_count & 0xFF);
    response[pos++] = (uint8_t)result.type_count;

    for (int i = 0; i < result.type_count && pos + 1 < sizeof(response); i++) {
        size_t type_len = strlen(result.redacted_types[i]);

        if (type_len > 255) type_len = 255;
        response[pos++] = (uint8_t)type_len;
        memcpy(response + pos, result.redacted_types[i], type_len);
        pos += type_len;
    }

    if (pos + strlen(result.redacted_text) < sizeof(response)) {
        size_t text_len = strlen(result.redacted_text);

        memcpy(response + pos, result.redacted_text, text_len);
        pos += text_len;
    }

    return ta_send_response(fd, CMD_REDACT, response, (uint32_t)pos);
}

int handle_audit_sign(int fd, const uint8_t *payload, uint32_t len) {
    uint8_t hmac[HMAC_LEN];
    uint8_t response[1 + HMAC_LEN];

    if (!g_audit_key_loaded) return ta_send_error(fd, CMD_AUDIT_SIGN);

    hmac_sha256(g_audit_key, sizeof(g_audit_key), payload, len, hmac);
    response[0] = STATUS_OK;
    memcpy(response + 1, hmac, HMAC_LEN);
    return ta_send_response(fd, CMD_AUDIT_SIGN, response, sizeof(response));
}
