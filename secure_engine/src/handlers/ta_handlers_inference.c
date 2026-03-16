/**
 * @file ta_handlers_inference.c
 * @brief Secure inference and shared-memory handlers for mock_ta.
 */

#include "ta_handlers.h"

#include "ta_boundary_lifecycle.h"
#include "ta_inference_parse.h"
#include "ta_inference_txn.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"
#include "types.h"

#include <stdio.h>
#include <string.h>

int handle_infer_status(int fd) {
    uint8_t response[200] = {0};
    uint8_t binding_hash[SHA256_DIGEST_SIZE];
    uint8_t execution_binding_hash[SHA256_DIGEST_SIZE];
    size_t pos = 0;
    const char *storage_reason = runtime_storage_reason_name(g_runtime_storage_reason);
    uint32_t encoder_load_epoch = ta_component_load_epoch("risk_encoder");
    uint32_t head_load_epoch = ta_component_load_epoch("risk_head");
    size_t reason_len = strlen(storage_reason);
    uint8_t ready = (g_risk_encoder.loaded && g_risk_head.loaded && g_runtime_storage_state == STORAGE_READY) ? 1 : 0;

    if (reason_len > UINT8_MAX) return ta_send_error(fd, CMD_INFER_STATUS);
    if (ta_compute_runtime_binding_hash(binding_hash) != 0) return ta_send_error(fd, CMD_INFER_STATUS);
    if (ta_compute_execution_binding_runtime_hash(execution_binding_hash) != 0) {
        return ta_send_error(fd, CMD_INFER_STATUS);
    }

    response[pos++] = STATUS_OK;
    response[pos++] = ready;
    ta_write_u32_le(response + pos, g_risk_encoder.feature_dim);
    pos += 4;
    ta_write_u32_le(response + pos, g_risk_head.hidden_dim);
    pos += 4;
    ta_write_u32_le(response + pos, g_risk_head.output_dim);
    pos += 4;
    if (g_risk_encoder.loaded) memcpy(response + pos, g_risk_encoder.measurement, SHA256_DIGEST_SIZE);
    pos += SHA256_DIGEST_SIZE;
    if (g_risk_head.loaded) memcpy(response + pos, g_risk_head.measurement, SHA256_DIGEST_SIZE);
    pos += SHA256_DIGEST_SIZE;
    ta_write_u32_le(response + pos, g_secure_inference_generation);
    pos += 4;
    response[pos++] = (uint8_t)g_runtime_storage_state;
    ta_write_u32_le(response + pos, g_runtime_persisted_generation);
    pos += 4;
    ta_write_u32_le(response + pos, g_runtime_witness_generation);
    pos += 4;
    memcpy(response + pos, binding_hash, sizeof(binding_hash));
    pos += sizeof(binding_hash);
    memcpy(response + pos, execution_binding_hash, sizeof(execution_binding_hash));
    pos += sizeof(execution_binding_hash);
    ta_write_u32_le(response + pos, encoder_load_epoch);
    pos += 4;
    ta_write_u32_le(response + pos, head_load_epoch);
    pos += 4;
    response[pos++] = (uint8_t)reason_len;
    memcpy(response + pos, storage_reason, reason_len);
    pos += reason_len;
    return ta_send_response(fd, CMD_INFER_STATUS, response, (uint32_t)pos);
}

int handle_infer_risk(int fd, const uint8_t *payload, uint32_t len) {
    uint8_t response[
        1 + 1 + 4 + SHA256_DIGEST_SIZE + SHA256_DIGEST_SIZE + 4 + 4 +
        1 +
        SHA256_DIGEST_SIZE +
        4 + 4 +
        SHA256_DIGEST_SIZE + SHA256_DIGEST_SIZE + SHA256_DIGEST_SIZE
    ] = {0};
    InferenceRequest request;
    InferenceResult result;

    if (ta_parse_infer_request(payload, len, &request) != 0) return ta_send_error(fd, CMD_INFER_RISK);
    if (ta_run_infer_txn(&request, &result) != 0) return ta_send_error(fd, CMD_INFER_RISK);

    response[0] = STATUS_OK;
    response[1] = result.risk_level;
    ta_write_f32_le(response + 2, result.sensitive_score);
    memcpy(response + 6, g_risk_encoder.measurement, SHA256_DIGEST_SIZE);
    memcpy(response + 6 + SHA256_DIGEST_SIZE, g_risk_head.measurement, SHA256_DIGEST_SIZE);
    ta_write_u32_le(response + 6 + SHA256_DIGEST_SIZE * 2, result.generation);
    ta_write_u32_le(response + 10 + SHA256_DIGEST_SIZE * 2, result.buffer_epoch);
    response[14 + SHA256_DIGEST_SIZE * 2] = result.execution_input_origin;
    memcpy(
        response + 15 + SHA256_DIGEST_SIZE * 2,
        result.execution_runtime_binding_hash,
        SHA256_DIGEST_SIZE
    );
    ta_write_u32_le(
        response + 15 + SHA256_DIGEST_SIZE * 3,
        result.encoder_load_epoch
    );
    ta_write_u32_le(
        response + 19 + SHA256_DIGEST_SIZE * 3,
        result.head_load_epoch
    );
    memcpy(
        response + 23 + SHA256_DIGEST_SIZE * 3,
        result.execution_binding_digest,
        SHA256_DIGEST_SIZE
    );
    memcpy(
        response + 23 + SHA256_DIGEST_SIZE * 4,
        result.execution_input_hash,
        SHA256_DIGEST_SIZE
    );
    memcpy(
        response + 23 + SHA256_DIGEST_SIZE * 5,
        result.execution_proof,
        SHA256_DIGEST_SIZE
    );
    return ta_send_response(fd, CMD_INFER_RISK, response, (uint32_t)sizeof(response));
}

int handle_register_shmem(int fd, const uint8_t *payload, uint32_t len) {
    uint32_t buffer_id;
    uint32_t size;
    uint8_t flags;
    uint8_t response = STATUS_OK;

    if (len < 9) return ta_send_error(fd, CMD_REGISTER_SHARED_MEM);
    buffer_id = ta_read_u32_le(payload);
    size = ta_read_u32_le(payload + 4);
    flags = payload[8];
    if (len != 9 + size) return ta_send_error(fd, CMD_REGISTER_SHARED_MEM);

    if (shmem_register(&g_shmem_registry, buffer_id, payload + 9, size, flags) != 0) {
        return ta_send_error(fd, CMD_REGISTER_SHARED_MEM);
    }

    if (ta_append_buffer_lifecycle_event(MEVT_BUFFER_REGISTER, "buf", buffer_id) != 0) {
        shmem_release(&g_shmem_registry, buffer_id);
        return ta_send_error(fd, CMD_REGISTER_SHARED_MEM);
    }

    return ta_send_response(fd, CMD_REGISTER_SHARED_MEM, &response, 1);
}

int handle_release_shmem(int fd, const uint8_t *payload, uint32_t len) {
    uint32_t buffer_id;
    uint32_t buffer_epoch;
    uint8_t response = STATUS_OK;

    if (len < 4) return ta_send_error(fd, CMD_RELEASE_SHARED_MEM);
    buffer_id = ta_read_u32_le(payload);
    buffer_epoch = ta_current_buffer_epoch(buffer_id);
    if (shmem_release(&g_shmem_registry, buffer_id) != 0) {
        return ta_send_error(fd, CMD_RELEASE_SHARED_MEM);
    }

    if (ta_append_buffer_lifecycle_event_with_epoch(
            MEVT_BUFFER_RELEASE,
            "release_buf",
            buffer_id,
            buffer_epoch) != 0) {
        return ta_send_error(fd, CMD_RELEASE_SHARED_MEM);
    }

    return ta_send_response(fd, CMD_RELEASE_SHARED_MEM, &response, 1);
}
