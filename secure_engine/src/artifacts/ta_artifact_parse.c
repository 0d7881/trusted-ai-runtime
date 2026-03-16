/**
 * @file ta_artifact_parse.c
 * @brief Internal request parsing for artifact lifecycle handlers.
 */

#include "ta_artifact_parse.h"

#include "ta_runtime.h"

#include <string.h>

int ta_parse_provision_artifact_request(
    const uint8_t *payload,
    uint32_t len,
    ArtifactProvisionRequest *out
) {
    uint8_t name_len;

    if (!payload || !out || len < 1) return -1;
    memset(out, 0, sizeof(*out));
    name_len = payload[0];
    if (name_len == 0 || name_len >= MAX_COMPONENT_NAME) return -1;
    if (len < (uint32_t)(1 + name_len)) return -1;
    memcpy(out->name, payload + 1, name_len);
    out->name[name_len] = '\0';
    out->artifact_data = payload + 1 + name_len;
    out->artifact_len = len - 1 - name_len;
    return 0;
}

int ta_parse_revoke_artifact_request(
    const uint8_t *payload,
    uint32_t len,
    ArtifactRevokeRequest *out
) {
    if (!payload || !out || len < 4) return -1;
    out->component_id = ta_read_u32_le(payload);
    return 0;
}
