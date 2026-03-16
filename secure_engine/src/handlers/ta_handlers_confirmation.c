/**
 * @file ta_handlers_confirmation.c
 * @brief Attestation and session-opening handlers for mock_ta confirmation flows.
 */

#include "ta_handlers.h"

#include "ta_confirmation_material.h"
#include "crypto_openssl.h"
#include "execution_proof_store.h"
#include "runtime_state.h"
#include "securec_shim.h"
#include "session_mgr.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <string.h>
#include <time.h>

#define ATTEST_KEY_ID        "local-ed25519-v1"
#define ATTEST_EVIDENCE_TYPE "ed25519-local-quote"

static int build_quote_body(
    const uint8_t runtime_binding_hash[SHA256_DIGEST_SIZE],
    const char *storage_state,
    const char *storage_reason,
    uint32_t generation,
    uint32_t persisted_generation,
    uint32_t witness_generation,
    uint64_t issued_at,
    uint8_t *out,
    size_t out_size,
    size_t *out_len
) {
    const size_t key_id_len = sizeof(ATTEST_KEY_ID) - 1;
    const size_t evidence_type_len = sizeof(ATTEST_EVIDENCE_TYPE) - 1;
    const size_t storage_state_len = storage_state ? strlen(storage_state) : 0;
    const size_t storage_reason_len = storage_reason ? strlen(storage_reason) : 0;
    size_t pos = 0;

    if (!runtime_binding_hash || !storage_state || !storage_reason || !out || !out_len) return -1;
    if (storage_state_len == 0 || storage_reason_len == 0) return -1;
    if (storage_state_len > 255 || storage_reason_len > 255) return -1;
    if (
        out_size <
        MEASUREMENT_LEN + 4 + SHA256_DIGEST_SIZE +
        1 + storage_state_len +
        1 + storage_reason_len +
        4 + 4 + 8 + 1 + key_id_len + 1 + evidence_type_len
    ) {
        return -1;
    }
    if (memcpy_s(out + pos, out_size - pos, g_runtime_measurement, MEASUREMENT_LEN) != EOK) return -1;
    pos += MEASUREMENT_LEN;
    ta_write_u32_le(out + pos, generation);
    pos += 4;
    if (memcpy_s(out + pos, out_size - pos, runtime_binding_hash, SHA256_DIGEST_SIZE) != EOK) return -1;
    pos += SHA256_DIGEST_SIZE;
    out[pos++] = (uint8_t)storage_state_len;
    if (memcpy_s(out + pos, out_size - pos, storage_state, storage_state_len) != EOK) return -1;
    pos += storage_state_len;
    out[pos++] = (uint8_t)storage_reason_len;
    if (memcpy_s(out + pos, out_size - pos, storage_reason, storage_reason_len) != EOK) return -1;
    pos += storage_reason_len;
    ta_write_u32_le(out + pos, persisted_generation);
    pos += 4;
    ta_write_u32_le(out + pos, witness_generation);
    pos += 4;
    for (size_t index = 0; index < 8; index++) {
        out[pos + index] = (uint8_t)((issued_at >> (index * 8)) & 0xFF);
    }
    pos += 8;
    out[pos++] = (uint8_t)key_id_len;
    if (memcpy_s(out + pos, out_size - pos, ATTEST_KEY_ID, key_id_len) != EOK) return -1;
    pos += key_id_len;
    out[pos++] = (uint8_t)evidence_type_len;
    if (memcpy_s(out + pos, out_size - pos, ATTEST_EVIDENCE_TYPE, evidence_type_len) != EOK) return -1;
    pos += evidence_type_len;
    *out_len = pos;
    return 0;
}

int handle_attest(int fd, const uint8_t *payload, uint32_t len) {
    uint8_t quote_body[256];
    uint8_t signed_payload[NONCE_LEN + sizeof(quote_body)];
    uint8_t signature[CRYPTO_ED25519_SIG_LEN];
    uint8_t runtime_binding_hash[SHA256_DIGEST_SIZE];
    char measurement_hex[TOKEN_HEX_LEN + 1];
    char runtime_binding_hash_hex[TOKEN_HEX_LEN + 1];
    char signature_hex[CRYPTO_ED25519_SIG_LEN * 2 + 1];
    const char *storage_state;
    const char *storage_reason;
    cJSON *response;
    size_t quote_body_len = 0;
    uint64_t issued_at;
    int rc;

    if (len != NONCE_LEN || !g_attest_key_loaded) return ta_send_error(fd, CMD_ATTEST);

    if (ta_compute_runtime_binding_hash(runtime_binding_hash) != 0) return ta_send_error(fd, CMD_ATTEST);
    storage_state = runtime_storage_state_name(g_runtime_storage_state);
    storage_reason = runtime_storage_reason_name(g_runtime_storage_reason);
    if (!storage_state || !storage_reason) return ta_send_error(fd, CMD_ATTEST);
    issued_at = (uint64_t)time(NULL);
    if (build_quote_body(
            runtime_binding_hash,
            storage_state,
            storage_reason,
            g_secure_inference_generation,
            g_runtime_persisted_generation,
            g_runtime_witness_generation,
            issued_at,
            quote_body,
            sizeof(quote_body),
            &quote_body_len) != 0) {
        return ta_send_error(fd, CMD_ATTEST);
    }
    if (memcpy_s(signed_payload, sizeof(signed_payload), payload, NONCE_LEN) != EOK) {
        return ta_send_error(fd, CMD_ATTEST);
    }
    if (memcpy_s(
            signed_payload + NONCE_LEN,
            sizeof(signed_payload) - NONCE_LEN,
            quote_body,
            quote_body_len) != EOK) {
        return ta_send_error(fd, CMD_ATTEST);
    }
    if (crypto_ed25519_sign_pem(
            g_attest_private_key_path,
            signed_payload,
            NONCE_LEN + quote_body_len,
            signature) != 0) {
        return ta_send_error(fd, CMD_ATTEST);
    }

    ta_bytes_to_hex(g_runtime_measurement, MEASUREMENT_LEN, measurement_hex, sizeof(measurement_hex));
    ta_bytes_to_hex(
        runtime_binding_hash,
        SHA256_DIGEST_SIZE,
        runtime_binding_hash_hex,
        sizeof(runtime_binding_hash_hex)
    );
    ta_bytes_to_hex(signature, CRYPTO_ED25519_SIG_LEN, signature_hex, sizeof(signature_hex));
    response = cJSON_CreateObject();
    cJSON_AddStringToObject(response, "measurement", measurement_hex);
    cJSON_AddNumberToObject(response, "secure_inference_generation", (double)g_secure_inference_generation);
    cJSON_AddStringToObject(response, "runtime_binding_hash", runtime_binding_hash_hex);
    cJSON_AddStringToObject(response, "storage_state", storage_state);
    cJSON_AddStringToObject(response, "storage_reason", storage_reason);
    cJSON_AddNumberToObject(response, "persisted_generation", (double)g_runtime_persisted_generation);
    cJSON_AddNumberToObject(response, "witness_generation", (double)g_runtime_witness_generation);
    cJSON_AddNumberToObject(response, "issued_at", (double)issued_at);
    cJSON_AddStringToObject(response, "key_id", ATTEST_KEY_ID);
    cJSON_AddStringToObject(response, "evidence_type", ATTEST_EVIDENCE_TYPE);
    cJSON_AddStringToObject(response, "signature", signature_hex);
    rc = ta_send_json_response(fd, CMD_ATTEST, response);
    cJSON_Delete(response);
    crypto_secure_clear(signed_payload, NONCE_LEN + quote_body_len);
    crypto_secure_clear(signature, sizeof(signature));
    return rc;
}

typedef struct {
    cJSON *root;
    char request_id[64];
    char target[MAX_SESSION_TARGET];
    char rights[MAX_SESSION_RIGHTS];
    char action_digest[MAX_CONFIRMATION_DIGEST];
    char action_summary[MAX_CONFIRMATION_SUMMARY];
    char display_hash[MAX_CONFIRMATION_DIGEST];
    char runtime_binding_hash[TOKEN_HEX_LEN + 1];
    char decision_binding_json[MAX_DECISION_BINDING_JSON];
    char decision_binding_digest[TOKEN_HEX_LEN + 1];
    char action_intent_digest[TOKEN_HEX_LEN + 1];
    char egress_intent_digest[TOKEN_HEX_LEN + 1];
    char execution_binding_json[MAX_EXECUTION_BINDING_JSON];
    char execution_binding_digest[TOKEN_HEX_LEN + 1];
    char execution_input_hash[TOKEN_HEX_LEN + 1];
    char execution_proof[TOKEN_HEX_LEN + 1];
    char resolved_execution_binding_digest[TOKEN_HEX_LEN + 1];
    int has_action_digest;
    int has_action_summary;
    int has_display_hash;
    int has_runtime_binding_hash;
    int has_decision_binding;
    int has_decision_binding_digest;
    int has_action_intent_digest;
    int has_egress_intent_digest;
    int has_execution_binding_digest;
    int has_execution_input_hash;
    int has_execution_proof;
    int action_material_requested;
    int structured_material_requested;
    int execution_binding_present;
    DerivedConfirmationMaterial derived_material;
    ExecutionProofReservation execution_proof_reservation;
    ExecutionProofContext execution_proof_context;
} OpenSessionRequest;

static void open_session_request_cleanup(OpenSessionRequest *request) {
    if (!request) return;
    release_execution_proof_reservation_if_needed(&request->execution_proof_reservation);
    derived_confirmation_material_reset(&request->derived_material);
    cJSON_Delete(request->root);
}

static int open_session_request_parse(
    const uint8_t *payload,
    uint32_t len,
    OpenSessionRequest *request
) {
    const cJSON *rights_array;
    const cJSON *action_intent;
    int rc;

    if (!request) return -1;
    request->root = cJSON_ParseWithLength((const char *)payload, len);
    if (!request->root) return -1;
    rc = ta_json_get_string(request->root, "request_id", request->request_id, sizeof(request->request_id));
    if (rc == 0) rc = ta_json_get_string(request->root, "target", request->target, sizeof(request->target));
    rights_array = cJSON_GetObjectItemCaseSensitive(request->root, "rights");
    if (rc == 0) rc = ta_join_rights(rights_array, request->rights, sizeof(request->rights));
    if (rc != 0 || request->rights[0] == '\0') return -1;

    request->has_action_digest = ta_json_get_optional_string(
        request->root,
        "action_digest",
        request->action_digest,
        sizeof(request->action_digest)
    );
    request->has_action_summary = ta_json_get_optional_string(
        request->root,
        "action_summary",
        request->action_summary,
        sizeof(request->action_summary)
    );
    request->has_display_hash = ta_json_get_optional_string(
        request->root,
        "display_hash",
        request->display_hash,
        sizeof(request->display_hash)
    );
    request->has_runtime_binding_hash = ta_json_get_optional_string(
        request->root,
        "runtime_binding_hash",
        request->runtime_binding_hash,
        sizeof(request->runtime_binding_hash)
    );
    request->has_decision_binding =
        cJSON_GetObjectItemCaseSensitive(request->root, "decision_binding") != NULL;
    request->has_decision_binding_digest = ta_json_get_optional_string(
        request->root,
        "decision_binding_digest",
        request->decision_binding_digest,
        sizeof(request->decision_binding_digest)
    );
    request->has_action_intent_digest = ta_json_get_optional_string(
        request->root,
        "action_intent_digest",
        request->action_intent_digest,
        sizeof(request->action_intent_digest)
    );
    request->has_egress_intent_digest = ta_json_get_optional_string(
        request->root,
        "egress_intent_digest",
        request->egress_intent_digest,
        sizeof(request->egress_intent_digest)
    );
    request->has_execution_binding_digest = ta_json_get_optional_string(
        request->root,
        "execution_binding_digest",
        request->execution_binding_digest,
        sizeof(request->execution_binding_digest)
    );
    request->has_execution_input_hash = ta_json_get_optional_string(
        request->root,
        "execution_input_hash",
        request->execution_input_hash,
        sizeof(request->execution_input_hash)
    );
    request->has_execution_proof = ta_json_get_optional_string(
        request->root,
        "execution_proof",
        request->execution_proof,
        sizeof(request->execution_proof)
    );
    if (
        request->has_action_digest < 0 ||
        request->has_action_summary < 0 ||
        request->has_display_hash < 0 ||
        request->has_runtime_binding_hash < 0 ||
        request->has_decision_binding_digest < 0 ||
        request->has_action_intent_digest < 0 ||
        request->has_egress_intent_digest < 0 ||
        request->has_execution_binding_digest < 0 ||
        request->has_execution_input_hash < 0 ||
        request->has_execution_proof < 0
    ) {
        return -1;
    }

    action_intent = cJSON_GetObjectItemCaseSensitive(request->root, "action_intent");
    request->structured_material_requested = action_intent != NULL;
    if (request->structured_material_requested && !cJSON_IsObject(action_intent)) return -1;
    request->action_material_requested =
        request->has_action_digest > 0 ||
        request->has_action_summary > 0 ||
        request->has_display_hash > 0 ||
        request->has_runtime_binding_hash > 0 ||
        request->has_decision_binding ||
        request->has_decision_binding_digest > 0 ||
        request->has_action_intent_digest > 0 ||
        request->has_egress_intent_digest > 0 ||
        request->has_execution_binding_digest > 0 ||
        request->has_execution_input_hash > 0 ||
        request->has_execution_proof > 0;
    if (!request->structured_material_requested) return 0;
    if (
        request->has_action_digest > 0 ||
        request->has_action_summary > 0 ||
        request->has_display_hash > 0 ||
        request->has_action_intent_digest > 0 ||
        request->has_egress_intent_digest > 0
    ) {
        return -1;
    }
    return 0;
}

static int open_session_request_resolve_material(OpenSessionRequest *request) {
    if (!request) return -1;
    if (request->structured_material_requested) {
        if (
            derive_confirmation_material(
                request->root,
                request->target,
                1,
                &request->execution_proof_reservation,
                &request->execution_proof_context,
                &request->derived_material
            ) != 0
        ) {
            return -1;
        }
        request->execution_binding_present = request->derived_material.execution_binding_present;
        return 0;
    }
    if (!request->action_material_requested) {
        request->execution_binding_present = 0;
        return 0;
    }
    if (
        request->has_action_digest <= 0 ||
        request->has_action_summary <= 0 ||
        request->has_display_hash <= 0 ||
        request->has_runtime_binding_hash <= 0 ||
        !request->has_decision_binding ||
        request->has_decision_binding_digest <= 0 ||
        resolve_decision_binding(
            request->root,
            request->target,
            request->decision_binding_json,
            sizeof(request->decision_binding_json),
            request->decision_binding_digest,
            sizeof(request->decision_binding_digest)
        ) != 0
    ) {
        return -1;
    }
    request->execution_binding_present = resolve_session_execution_binding(
        request->runtime_binding_hash,
        request->has_execution_binding_digest,
        request->execution_binding_digest,
        request->has_execution_input_hash,
        request->execution_input_hash,
        request->has_execution_proof,
        request->execution_proof,
        1,
        &request->execution_proof_reservation,
        request->execution_binding_json,
        sizeof(request->execution_binding_json),
        request->resolved_execution_binding_digest,
        sizeof(request->resolved_execution_binding_digest),
        &request->execution_proof_context
    );
    if (request->execution_binding_present < 0) return -1;
    return validate_legacy_action_digest(
        request->action_digest,
        request->display_hash,
        request->runtime_binding_hash,
        request->decision_binding_digest,
        request->has_action_intent_digest > 0,
        request->action_intent_digest,
        request->has_egress_intent_digest > 0,
        request->egress_intent_digest,
        request->execution_binding_present > 0,
        request->execution_binding_json,
        request->resolved_execution_binding_digest
    );
}

static int open_session_request_refresh_runtime_binding(OpenSessionRequest *request) {
    if (!request) return -1;
    if (
        ta_runtime_binding_hash_hex(
            request->runtime_binding_hash,
            sizeof(request->runtime_binding_hash)
        ) != 0
    ) {
        return -1;
    }
    if (
        request->structured_material_requested &&
        rebuild_derived_confirmation_action_digest(
            &request->derived_material,
            request->runtime_binding_hash
        ) != 0
    ) {
        return -1;
    }
    return 0;
}

static int bind_open_session_material(
    const SecureSession *session,
    const OpenSessionRequest *request
) {
    char *intent_adjudication_json = NULL;

    if (!session || !request) return -1;
    if (request->structured_material_requested) {
        intent_adjudication_json = cJSON_PrintUnformatted(
            request->derived_material.intent_adjudication
        );
        if (!intent_adjudication_json) return -1;
        if (
            session_bind_confirmation_material(
                session->session_id,
                session->capability,
                request->derived_material.action_digest,
                request->derived_material.action_summary,
                request->derived_material.display_hash,
                request->runtime_binding_hash,
                request->derived_material.decision_binding_json,
                request->derived_material.decision_binding_digest,
                request->derived_material.action_intent_digest,
                request->derived_material.has_egress_intent_digest
                    ? request->derived_material.egress_intent_digest
                    : NULL,
                intent_adjudication_json,
                request->derived_material.intent_adjudication_digest,
                request->execution_binding_present > 0
                    ? request->derived_material.execution_binding_json
                    : NULL,
                request->execution_binding_present > 0
                    ? request->derived_material.execution_binding_digest
                    : NULL,
                request->derived_material.execution_lineage_digest[0] != '\0'
                    ? request->derived_material.execution_lineage_digest
                    : NULL
            ) != 0
        ) {
            secure_free_heap_string(&intent_adjudication_json);
            return -1;
        }
        secure_free_heap_string(&intent_adjudication_json);
        return 0;
    }
    if (!request->action_material_requested) return 0;
    return session_bind_confirmation_material(
        session->session_id,
        session->capability,
        request->action_digest,
        request->action_summary,
        request->display_hash,
        request->runtime_binding_hash,
        request->decision_binding_json,
        request->decision_binding_digest,
        request->has_action_intent_digest > 0 ? request->action_intent_digest : NULL,
        request->has_egress_intent_digest > 0 ? request->egress_intent_digest : NULL,
        NULL,
        NULL,
        request->execution_binding_present > 0 ? request->execution_binding_json : NULL,
        request->execution_binding_present > 0
            ? request->resolved_execution_binding_digest
            : NULL,
        NULL
    );
}

static int build_open_session_response(
    const SecureSession *session,
    const OpenSessionRequest *request,
    cJSON **response_out
) {
    char measurement_hex[TOKEN_HEX_LEN + 1];
    cJSON *response = NULL;

    if (!session || !request || !response_out) return -1;
    response = cJSON_CreateObject();
    if (!response) return -1;
    ta_bytes_to_hex(g_runtime_measurement, MEASUREMENT_LEN, measurement_hex, sizeof(measurement_hex));
    if (
        cJSON_AddStringToObject(response, "session_id", session->session_id) == NULL ||
        cJSON_AddStringToObject(response, "capability", session->capability) == NULL ||
        cJSON_AddStringToObject(response, "measurement", measurement_hex) == NULL ||
        cJSON_AddStringToObject(
            response,
            "runtime_binding_hash",
            request->runtime_binding_hash
        ) == NULL ||
        cJSON_AddNumberToObject(response, "expires_at", (double)session->expires_at) == NULL
    ) {
        cJSON_Delete(response);
        return -1;
    }
    if (
        request->structured_material_requested &&
        add_derived_confirmation_material_to_response(response, &request->derived_material) != 0
    ) {
        cJSON_Delete(response);
        return -1;
    }
    if (
        !request->structured_material_requested &&
        add_bound_decision_binding_to_response(response, session) != 0
    ) {
        cJSON_Delete(response);
        return -1;
    }
    if (add_bound_execution_binding_to_response(response, session) != 0) {
        cJSON_Delete(response);
        return -1;
    }
    *response_out = response;
    return 0;
}

int handle_open_session(int fd, const uint8_t *payload, uint32_t len) {
    OpenSessionRequest request = {0};
    SecureSession session = {0};
    cJSON *response = NULL;
    int rc = -1;
    int send_error = 1;
    int session_opened = 0;

    if (
        open_session_request_parse(payload, len, &request) != 0 ||
        open_session_request_resolve_material(&request) != 0 ||
        open_session_request_refresh_runtime_binding(&request) != 0 ||
        session_open(
            request.request_id,
            request.target,
            request.rights,
            g_runtime_measurement,
            &session
        ) != 0
    ) {
        goto cleanup;
    }
    session_opened = 1;
    if (
        bind_open_session_material(&session, &request) != 0 ||
        session_get(session.session_id, session.capability, &session) != 0 ||
        build_open_session_response(&session, &request, &response) != 0
    ) {
        goto cleanup;
    }
    send_error = 0;
    rc = ta_send_json_response(fd, CMD_OPEN_SESSION, response);
    if (rc != 0) goto cleanup;
    if (
        request.execution_proof_reservation.active &&
        execution_proof_store_commit(&request.execution_proof_reservation) != 0
    ) {
        rc = -1;
        goto cleanup;
    }
    request.execution_proof_reservation.active = 0;
    rc = 0;

cleanup:
    if (rc != 0 && session_opened) {
        session_discard(session.session_id, session.capability);
    }
    cJSON_Delete(response);
    open_session_request_cleanup(&request);
    if (rc != 0 && send_error) return ta_send_error(fd, CMD_OPEN_SESSION);
    return rc;
}

int handle_derive_confirmation_material(int fd, const uint8_t *payload, uint32_t len) {
    DerivedConfirmationMaterial material = {0};
    ExecutionProofReservation execution_proof_reservation = {0};
    ExecutionProofContext execution_proof_context = {0};
    char target[MAX_SESSION_TARGET];
    cJSON *root = cJSON_ParseWithLength((const char *)payload, len);
    cJSON *response = NULL;
    int rc;

    if (!root) return ta_send_error(fd, CMD_DERIVE_CONFIRMATION_MATERIAL);
    rc = ta_json_get_string(root, "target", target, sizeof(target));
    if (
        rc != 0 ||
        derive_confirmation_material(
            root,
            target,
            0,
            &execution_proof_reservation,
            &execution_proof_context,
            &material) != 0
    ) {
        derived_confirmation_material_reset(&material);
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_DERIVE_CONFIRMATION_MATERIAL);
    }

    response = cJSON_CreateObject();
    if (
        !response ||
        add_derived_confirmation_material_to_response(response, &material) != 0 ||
        add_execution_binding_json_to_response(
            response,
            material.execution_binding_json,
            material.execution_binding_digest
        ) != 0
    ) {
        cJSON_Delete(response);
        derived_confirmation_material_reset(&material);
        cJSON_Delete(root);
        return ta_send_error(fd, CMD_DERIVE_CONFIRMATION_MATERIAL);
    }
    rc = ta_send_json_response(fd, CMD_DERIVE_CONFIRMATION_MATERIAL, response);
    cJSON_Delete(response);
    derived_confirmation_material_reset(&material);
    cJSON_Delete(root);
    return rc;
}
