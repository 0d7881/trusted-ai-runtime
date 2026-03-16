/**
 * @file ta_handlers_artifact.c
 * @brief Artifact provision/revoke handlers for mock_ta.
 *
 * CMD_PROVISION_ARTIFACT: [name_len:u8][name][artifact_data: rest]
 *   -> [status:u8][component_id:u32 LE][measurement:32 bytes]
 *
 * CMD_REVOKE_ARTIFACT: [component_id:u32 LE]
 *   -> [status:u8]
 */

#include "ta_handlers.h"

#include "ta_artifact_parse.h"
#include "ta_artifact_txn.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <string.h>

int handle_provision_artifact(int fd, const uint8_t *payload, uint32_t len) {
    ArtifactProvisionRequest request;
    ArtifactProvisionResult result;
    uint8_t response[1 + 4 + SHA256_DIGEST_SIZE];

    if (ta_parse_provision_artifact_request(payload, len, &request) != 0) {
        return ta_send_error(fd, CMD_PROVISION_ARTIFACT);
    }
    if (ta_run_provision_artifact_txn(&request, &result) != 0) {
        return ta_send_error(fd, CMD_PROVISION_ARTIFACT);
    }

    response[0] = STATUS_OK;
    ta_write_u32_le(response + 1, result.component_id);
    memcpy(response + 5, result.measurement, SHA256_DIGEST_SIZE);
    return ta_send_response(fd, CMD_PROVISION_ARTIFACT, response, sizeof(response));
}

int handle_revoke_artifact(int fd, const uint8_t *payload, uint32_t len) {
    ArtifactRevokeRequest request;
    uint8_t response = STATUS_OK;

    if (ta_parse_revoke_artifact_request(payload, len, &request) != 0) {
        return ta_send_error(fd, CMD_REVOKE_ARTIFACT);
    }
    if (ta_run_revoke_artifact_txn(&request) != 0) return ta_send_error(fd, CMD_REVOKE_ARTIFACT);
    return ta_send_response(fd, CMD_REVOKE_ARTIFACT, &response, 1);
}
