/**
 * @file ta_handlers_confirmation_token.c
 * @brief Confirmation token lifecycle handlers for mock_ta.
 */

#include "ta_handlers.h"

#include "ta_confirmation_material.h"
#include "runtime_state.h"
#include "session_mgr.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

int handle_discard_session(int fd, const uint8_t *payload, uint32_t len) {
    char session_id[SESSION_ID_HEX_LEN + 1];
    char capability[TOKEN_HEX_LEN + 1];
    cJSON *root = cJSON_ParseWithLength((const char *)payload, len);
    cJSON *response;
    int rc;

    if (!root) return ta_send_error(fd, CMD_DISCARD_SESSION);
    rc = ta_json_get_string(root, "session_id", session_id, sizeof(session_id));
    if (rc == 0) rc = ta_json_get_string(root, "capability", capability, sizeof(capability));
    if (rc == 0) rc = session_discard(session_id, capability);
    if (rc != 0) {
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_DISCARD_SESSION);
    }

    response = cJSON_CreateObject();
    if (!response) {
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_DISCARD_SESSION);
    }
    rc = ta_send_json_response(fd, CMD_DISCARD_SESSION, response);
    cJSON_Delete(response);
    cJSON_Delete(root);
    return rc;
}

int handle_issue_confirm(int fd, const uint8_t *payload, uint32_t len) {
    char session_id[SESSION_ID_HEX_LEN + 1];
    char capability[TOKEN_HEX_LEN + 1];
    char action_digest[MAX_CONFIRMATION_DIGEST];
    char action_summary[MAX_CONFIRMATION_SUMMARY];
    char display_hash[MAX_CONFIRMATION_DIGEST];
    char runtime_binding_hash[TOKEN_HEX_LEN + 1];
    char action_intent_digest[TOKEN_HEX_LEN + 1] = {0};
    char egress_intent_digest[TOKEN_HEX_LEN + 1] = {0};
    char token[TOKEN_HEX_LEN + 1];
    SecureSession session = {0};
    cJSON *root = cJSON_ParseWithLength((const char *)payload, len);
    cJSON *response;
    int rc;
    int has_action_intent_digest;
    int has_egress_intent_digest;

    if (!root) return ta_send_error(fd, CMD_ISSUE_CONFIRM);

    rc = ta_json_get_string(root, "session_id", session_id, sizeof(session_id));
    if (rc == 0) rc = ta_json_get_string(root, "capability", capability, sizeof(capability));
    if (rc == 0) rc = ta_json_get_string(root, "action_digest", action_digest, sizeof(action_digest));
    if (rc == 0) rc = ta_json_get_string(root, "action_summary", action_summary, sizeof(action_summary));
    if (rc == 0) rc = ta_json_get_string(root, "display_hash", display_hash, sizeof(display_hash));
    if (rc == 0) {
        rc = ta_json_get_string(
            root,
            "runtime_binding_hash",
            runtime_binding_hash,
            sizeof(runtime_binding_hash)
        );
    }
    if (rc == 0) {
        has_action_intent_digest = ta_json_get_optional_string(
            root,
            "action_intent_digest",
            action_intent_digest,
            sizeof(action_intent_digest)
        );
        has_egress_intent_digest = ta_json_get_optional_string(
            root,
            "egress_intent_digest",
            egress_intent_digest,
            sizeof(egress_intent_digest)
        );
        if (has_action_intent_digest < 0 || has_egress_intent_digest < 0) rc = -1;
    }
    if (rc != 0) {
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }
    if (g_runtime_storage_state != STORAGE_READY || runtime_binding_hash_matches(runtime_binding_hash) != 0) {
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }

    if (session_issue_confirmation(
            session_id,
            capability,
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            has_action_intent_digest > 0 ? action_intent_digest : NULL,
            has_egress_intent_digest > 0 ? egress_intent_digest : NULL,
            g_runtime_measurement,
            token,
            sizeof(token)
        ) != 0) {
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }

    response = cJSON_CreateObject();
    cJSON_AddStringToObject(response, "token", token);
    if (session_get(session_id, capability, &session) != 0) {
        cJSON_Delete(response);
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }
    if (add_bound_decision_binding_to_response(response, &session) != 0) {
        cJSON_Delete(response);
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }
    if (
        add_bound_intent_adjudication_to_response(
            response,
            session_id,
            capability,
            &session
        ) != 0
    ) {
        cJSON_Delete(response);
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }
    if (
        session.execution_lineage_digest[0] != '\0' &&
        cJSON_AddStringToObject(
            response,
            "execution_lineage_digest",
            session.execution_lineage_digest) == NULL
    ) {
        cJSON_Delete(response);
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }
    if (add_bound_execution_binding_to_response(response, &session) != 0) {
        cJSON_Delete(response);
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_ISSUE_CONFIRM);
    }
    rc = ta_send_json_response(fd, CMD_ISSUE_CONFIRM, response);
    cJSON_Delete(response);
    cJSON_Delete(root);
    return rc;
}

int handle_verify_confirm(int fd, const uint8_t *payload, uint32_t len) {
    char session_id[SESSION_ID_HEX_LEN + 1];
    char capability[TOKEN_HEX_LEN + 1];
    char action_digest[MAX_CONFIRMATION_DIGEST];
    char action_summary[MAX_CONFIRMATION_SUMMARY];
    char display_hash[MAX_CONFIRMATION_DIGEST];
    char runtime_binding_hash[TOKEN_HEX_LEN + 1];
    char action_intent_digest[TOKEN_HEX_LEN + 1] = {0};
    char egress_intent_digest[TOKEN_HEX_LEN + 1] = {0};
    char token[TOKEN_HEX_LEN + 1];
    cJSON *root = cJSON_ParseWithLength((const char *)payload, len);
    cJSON *response;
    int rc;
    int valid;
    int has_action_intent_digest;
    int has_egress_intent_digest;

    if (!root) return ta_send_error(fd, CMD_VERIFY_CONFIRM);

    rc = ta_json_get_string(root, "session_id", session_id, sizeof(session_id));
    if (rc == 0) rc = ta_json_get_string(root, "capability", capability, sizeof(capability));
    if (rc == 0) rc = ta_json_get_string(root, "action_digest", action_digest, sizeof(action_digest));
    if (rc == 0) rc = ta_json_get_string(root, "action_summary", action_summary, sizeof(action_summary));
    if (rc == 0) rc = ta_json_get_string(root, "display_hash", display_hash, sizeof(display_hash));
    if (rc == 0) {
        rc = ta_json_get_string(
            root,
            "runtime_binding_hash",
            runtime_binding_hash,
            sizeof(runtime_binding_hash)
        );
    }
    if (rc == 0) {
        has_action_intent_digest = ta_json_get_optional_string(
            root,
            "action_intent_digest",
            action_intent_digest,
            sizeof(action_intent_digest)
        );
        has_egress_intent_digest = ta_json_get_optional_string(
            root,
            "egress_intent_digest",
            egress_intent_digest,
            sizeof(egress_intent_digest)
        );
        if (has_action_intent_digest < 0 || has_egress_intent_digest < 0) rc = -1;
    }
    if (rc == 0) rc = ta_json_get_string(root, "token", token, sizeof(token));
    if (rc != 0) {
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_VERIFY_CONFIRM);
    }

    valid = 0;
    if (g_runtime_storage_state == STORAGE_READY && runtime_binding_hash_matches(runtime_binding_hash) == 0) {
        valid = session_verify_confirmation(
            session_id,
            capability,
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            has_action_intent_digest > 0 ? action_intent_digest : NULL,
            has_egress_intent_digest > 0 ? egress_intent_digest : NULL,
            token,
            g_runtime_measurement
        ) == 0;
    }
    response = cJSON_CreateObject();
    cJSON_AddBoolToObject(response, "valid", valid);
    rc = ta_send_json_response(fd, CMD_VERIFY_CONFIRM, response);
    cJSON_Delete(response);
    cJSON_Delete(root);
    return rc;
}
