/**
 * @file ta_server.c
 * @brief Client dispatch loop for mock_ta.
 */

#include "ta_server.h"

#include "ta_handlers.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <unistd.h>

void ta_handle_client(int client_fd) {
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[TA_MAX_PAYLOAD];

    while (g_running) {
        uint8_t cmd;
        uint32_t payload_len;
        int rc;

        if (ta_read_exact(client_fd, header, TA_HEADER_LEN) < 0) break;
        if (ta_parse_header(header, &cmd, &payload_len) < 0) break;
        if (payload_len > TA_MAX_PAYLOAD) break;
        if (payload_len > 0 && ta_read_exact(client_fd, payload, payload_len) < 0) break;

        switch (cmd) {
            case CMD_CLASSIFY:
                rc = handle_classify(client_fd, payload, payload_len);
                break;
            case CMD_REDACT:
                rc = handle_redact(client_fd, payload, payload_len);
                break;
            case CMD_AUDIT_SIGN:
                rc = handle_audit_sign(client_fd, payload, payload_len);
                break;
            case CMD_ATTEST:
                rc = handle_attest(client_fd, payload, payload_len);
                break;
            case CMD_EVALUATE_INTENT:
                rc = handle_evaluate_intent(client_fd, payload, payload_len);
                break;
            case CMD_DERIVE_CONFIRMATION_MATERIAL:
                rc = handle_derive_confirmation_material(client_fd, payload, payload_len);
                break;
            case CMD_OPEN_SESSION:
                rc = handle_open_session(client_fd, payload, payload_len);
                break;
            case CMD_DISCARD_SESSION:
                rc = handle_discard_session(client_fd, payload, payload_len);
                break;
            case CMD_ISSUE_CONFIRM:
                rc = handle_issue_confirm(client_fd, payload, payload_len);
                break;
            case CMD_VERIFY_CONFIRM:
                rc = handle_verify_confirm(client_fd, payload, payload_len);
                break;
            case CMD_INFER_STATUS:
                rc = handle_infer_status(client_fd);
                break;
            case CMD_INFER_RISK:
                rc = handle_infer_risk(client_fd, payload, payload_len);
                break;
            case CMD_REGISTER_SHARED_MEM:
                rc = handle_register_shmem(client_fd, payload, payload_len);
                break;
            case CMD_RELEASE_SHARED_MEM:
                rc = handle_release_shmem(client_fd, payload, payload_len);
                break;
            case CMD_MEASUREMENT_LOG:
                rc = handle_measurement_log(client_fd);
                break;
            case CMD_LOAD_COMPONENT:
                rc = handle_load_component(client_fd, payload, payload_len);
                break;
            case CMD_UNLOAD_COMPONENT:
                rc = handle_unload_component(client_fd, payload, payload_len);
                break;
            case CMD_COMPONENT_STATUS:
                rc = handle_component_status(client_fd, payload, payload_len);
                break;
            case CMD_SEAL_DATA:
                rc = handle_seal_data(client_fd, payload, payload_len);
                break;
            case CMD_UNSEAL_DATA:
                rc = handle_unseal_data(client_fd, payload, payload_len);
                break;
            case CMD_PROVISION_ARTIFACT:
                rc = handle_provision_artifact(client_fd, payload, payload_len);
                break;
            case CMD_REVOKE_ARTIFACT:
                rc = handle_revoke_artifact(client_fd, payload, payload_len);
                break;
            default:
                rc = ta_send_error(client_fd, cmd);
                break;
        }

        if (rc < 0) break;
    }

    close(client_fd);
}
