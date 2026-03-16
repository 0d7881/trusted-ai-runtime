/**
 * @file ta_artifact_parse.h
 * @brief Internal request parsing for artifact lifecycle handlers.
 */

#ifndef TAGW_TA_ARTIFACT_PARSE_H
#define TAGW_TA_ARTIFACT_PARSE_H

#include "component_registry.h"

#include <stdint.h>

typedef struct {
    char name[MAX_COMPONENT_NAME];
    const uint8_t *artifact_data;
    uint32_t artifact_len;
} ArtifactProvisionRequest;

typedef struct {
    uint32_t component_id;
} ArtifactRevokeRequest;

int ta_parse_provision_artifact_request(
    const uint8_t *payload,
    uint32_t len,
    ArtifactProvisionRequest *out
);
int ta_parse_revoke_artifact_request(
    const uint8_t *payload,
    uint32_t len,
    ArtifactRevokeRequest *out
);

#endif /* TAGW_TA_ARTIFACT_PARSE_H */
