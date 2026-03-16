/**
 * @file ta_artifact_txn.h
 * @brief Internal Secure World artifact lifecycle orchestration.
 */

#ifndef TAGW_TA_ARTIFACT_TXN_H
#define TAGW_TA_ARTIFACT_TXN_H

#include "ta_artifact_parse.h"

#include <stdint.h>

typedef struct {
    uint32_t component_id;
    uint8_t measurement[SHA256_DIGEST_SIZE];
} ArtifactProvisionResult;

int ta_run_provision_artifact_txn(
    const ArtifactProvisionRequest *request,
    ArtifactProvisionResult *result
);
int ta_run_revoke_artifact_txn(const ArtifactRevokeRequest *request);

#endif /* TAGW_TA_ARTIFACT_TXN_H */
