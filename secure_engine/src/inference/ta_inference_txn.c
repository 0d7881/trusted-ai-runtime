/**
 * @file ta_inference_txn.c
 * @brief Internal Secure World inference orchestration.
 */

#include "ta_inference_txn.h"

#include "ta_boundary_lifecycle.h"
#include "execution_binding.h"
#include "execution_proof_store.h"
#include "session_mgr.h"
#include "ta_runtime.h"
#include "types.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    float *features;
    uint32_t feature_dim;
    uint32_t buffer_id;
    uint32_t buffer_epoch;
    uint32_t buffer_bind_event_index;
    uint32_t buffer_consume_event_index;
    uint32_t buffer_zeroize_event_index;
    const uint8_t *materialized_bytes;
    size_t materialized_len;
    int buffer_bound;
    int buffer_consumed;
    int buffer_zeroized;
} MaterializedInferenceInput;

typedef struct {
    MeasurementLog measurement_log;
    uint8_t runtime_measurement[SHA256_DIGEST_SIZE];
    uint32_t buffer_id;
    uint32_t epoch;
    ShmemState state;
} BufferLifecycleSnapshot;

static int runtime_ready_for_inference(void) {
    return g_risk_encoder.loaded && g_risk_head.loaded && g_runtime_storage_state == STORAGE_READY;
}

static int allocate_feature_vector(uint32_t feature_dim, MaterializedInferenceInput *input) {
    input->feature_dim = feature_dim;
    input->features = calloc(feature_dim, sizeof(float));
    return input->features ? 0 : -1;
}

static int materialize_raw_vector(
    const InferenceRequest *request,
    MaterializedInferenceInput *input
) {
    if (request->feature_dim != g_risk_head.input_dim) return -1;
    if (allocate_feature_vector(request->feature_dim, input) != 0) return -1;
    for (uint32_t i = 0; i < request->feature_dim; i++) {
        input->features[i] = ta_read_f32_le(request->feature_bytes + i * 4);
    }
    input->materialized_bytes = request->feature_bytes;
    input->materialized_len = (size_t)request->feature_dim * sizeof(float);
    return 0;
}

static int materialize_prompt_features(
    const InferenceRequest *request,
    MaterializedInferenceInput *input
) {
    char *prompt_copy;

    if (allocate_feature_vector(g_risk_encoder.feature_dim, input) != 0) return -1;
    prompt_copy = calloc(request->prompt_len + 1, 1);
    if (!prompt_copy) return -1;
    memcpy(prompt_copy, request->prompt_bytes, request->prompt_len);
    if (risk_encoder_encode_prompt(&g_risk_encoder, prompt_copy, input->features, input->feature_dim) != 0) {
        memset(prompt_copy, 0, request->prompt_len + 1);
        free(prompt_copy);
        return -1;
    }
    input->materialized_bytes = request->prompt_bytes;
    input->materialized_len = request->prompt_len;
    memset(prompt_copy, 0, request->prompt_len + 1);
    free(prompt_copy);
    return 0;
}

static int capture_buffer_lifecycle_snapshot(
    uint32_t buffer_id,
    BufferLifecycleSnapshot *snapshot
) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        SharedBuffer *buf = &g_shmem_registry.slots[i];

        if (buf->buffer_id != buffer_id || buf->state == SHMEM_FREE) continue;
        snapshot->measurement_log = g_measurement_log;
        memcpy(
            snapshot->runtime_measurement,
            g_runtime_measurement,
            sizeof(snapshot->runtime_measurement)
        );
        snapshot->buffer_id = buffer_id;
        snapshot->epoch = buf->epoch;
        snapshot->state = buf->state;
        return 0;
    }
    return -1;
}

static int restore_buffer_lifecycle_snapshot(
    const BufferLifecycleSnapshot *snapshot
) {
    g_measurement_log = snapshot->measurement_log;
    memcpy(
        g_runtime_measurement,
        snapshot->runtime_measurement,
        sizeof(snapshot->runtime_measurement)
    );
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        SharedBuffer *buf = &g_shmem_registry.slots[i];

        if (buf->buffer_id != snapshot->buffer_id || buf->state == SHMEM_FREE) continue;
        buf->epoch = snapshot->epoch;
        buf->state = snapshot->state;
        return 0;
    }
    return -1;
}

static int bind_and_consume_buffer(
    uint32_t buffer_id,
    MaterializedInferenceInput *input,
    SharedBuffer **consumed
) {
    BufferLifecycleSnapshot snapshot;

    if (capture_buffer_lifecycle_snapshot(buffer_id, &snapshot) != 0) return -1;
    if (shmem_bind(&g_shmem_registry, buffer_id) != 0) return -1;
    if (ta_append_buffer_lifecycle_event_and_index(
            MEVT_BUFFER_BIND,
            "bind_buf",
            buffer_id,
            &input->buffer_bind_event_index) != 0) {
        restore_buffer_lifecycle_snapshot(&snapshot);
        return -1;
    }

    *consumed = shmem_consume(&g_shmem_registry, buffer_id);
    if (!*consumed) {
        restore_buffer_lifecycle_snapshot(&snapshot);
        return -1;
    }
    if (ta_append_buffer_lifecycle_event_and_index(
            MEVT_BUFFER_CONSUME,
            "consume_buf",
            buffer_id,
            &input->buffer_consume_event_index) != 0) {
        restore_buffer_lifecycle_snapshot(&snapshot);
        *consumed = NULL;
        return -1;
    }

    input->buffer_bound = 1;
    input->buffer_consumed = 1;
    return 0;
}

static int materialize_buffer_features(
    const InferenceRequest *request,
    MaterializedInferenceInput *input
) {
    SharedBuffer *consumed = NULL;

    input->buffer_id = request->buffer_id;
    if (bind_and_consume_buffer(request->buffer_id, input, &consumed) != 0) return -1;
    input->feature_dim = consumed->size / sizeof(float);
    if (input->feature_dim != g_risk_head.input_dim) return -1;
    if (allocate_feature_vector(input->feature_dim, input) != 0) return -1;
    for (uint32_t i = 0; i < input->feature_dim; i++) {
        input->features[i] = ta_read_f32_le(consumed->data + i * 4);
    }
    input->materialized_bytes = consumed->data;
    input->materialized_len = consumed->size;
    return 0;
}

static int materialize_inference_input(
    const InferenceRequest *request,
    MaterializedInferenceInput *input
) {
    switch (request->mode) {
    case INFER_INPUT_BUFFER_REF:
        return materialize_buffer_features(request, input);
    case INFER_INPUT_PROMPT:
        return materialize_prompt_features(request, input);
    case INFER_INPUT_RAW_VECTOR:
        return materialize_raw_vector(request, input);
    }
    return -1;
}

static void cleanup_materialized_input(MaterializedInferenceInput *input) {
    if (input->buffer_bound || input->buffer_consumed) {
        if (shmem_zeroize(&g_shmem_registry, input->buffer_id) == 0) {
            if (ta_append_buffer_lifecycle_event_and_index(
                    MEVT_BUFFER_ZEROIZE,
                    "zeroize_buf",
                    input->buffer_id,
                    &input->buffer_zeroize_event_index) == 0) {
                input->buffer_zeroized = 1;
            }
            input->buffer_epoch = ta_current_buffer_epoch(input->buffer_id);
        }
    }

    if (input->features) {
        memset(input->features, 0, input->feature_dim * sizeof(float));
        free(input->features);
    }
}

static ExecutionBindingMode inference_execution_mode(InferenceInputMode mode) {
    switch (mode) {
        case INFER_INPUT_BUFFER_REF:
            return EXECUTION_BINDING_MODE_SHARED_BUFFER_INFERENCE;
        case INFER_INPUT_RAW_VECTOR:
            return EXECUTION_BINDING_MODE_RAW_VECTOR_INFERENCE;
        case INFER_INPUT_PROMPT:
            return EXECUTION_BINDING_MODE_PROMPT_INFERENCE;
    }
    return EXECUTION_BINDING_MODE_APPROVAL_ONLY;
}

static ExecutionInputOrigin inference_execution_input_origin(InferenceInputMode mode) {
    switch (mode) {
        case INFER_INPUT_BUFFER_REF:
            return EXECUTION_INPUT_ORIGIN_SHARED_BUFFER;
        case INFER_INPUT_RAW_VECTOR:
            return EXECUTION_INPUT_ORIGIN_RAW_VECTOR;
        case INFER_INPUT_PROMPT:
            return EXECUTION_INPUT_ORIGIN_PROMPT;
    }
    return EXECUTION_INPUT_ORIGIN_NONE;
}

static uint32_t inference_execution_components(InferenceInputMode mode) {
    if (mode == INFER_INPUT_PROMPT) {
        return EXECUTION_BINDING_COMPONENT_RISK_ENCODER |
               EXECUTION_BINDING_COMPONENT_RISK_HEAD;
    }
    return EXECUTION_BINDING_COMPONENT_RISK_HEAD;
}

int ta_run_infer_txn(const InferenceRequest *request, InferenceResult *result) {
    MaterializedInferenceInput input = {0};
    char execution_binding_json[MAX_EXECUTION_BINDING_JSON];
    char execution_binding_digest_hex[TOKEN_HEX_LEN + 1];
    char execution_input_hash_hex[TOKEN_HEX_LEN + 1];
    uint8_t execution_runtime_binding_hash[SHA256_DIGEST_SIZE];
    uint8_t execution_input_hash[SHA256_DIGEST_SIZE];
    ExecutionProofContext execution_proof_context = {0};

    if (!request || !result || !runtime_ready_for_inference()) return -1;
    memset(result, 0, sizeof(*result));
    result->risk_level = RISK_NORMAL;
    if (materialize_inference_input(request, &input) != 0) {
        cleanup_materialized_input(&input);
        return -1;
    }
    if (!input.materialized_bytes && input.materialized_len > 0) {
        cleanup_materialized_input(&input);
        return -1;
    }
    if (input.materialized_len == 0) {
        sha256((const uint8_t *)"", 0, execution_input_hash);
    } else {
        sha256(input.materialized_bytes, input.materialized_len, execution_input_hash);
    }
    if (risk_head_infer(
            &g_risk_head,
            input.features,
            input.feature_dim,
            request->threshold,
            &result->risk_level,
            &result->sensitive_score) != 0) {
        cleanup_materialized_input(&input);
        return -1;
    }

    cleanup_materialized_input(&input);
    result->generation = g_secure_inference_generation;
    result->execution_input_origin = (uint8_t)inference_execution_input_origin(request->mode);
    result->encoder_load_epoch = ta_component_load_epoch("risk_encoder");
    result->head_load_epoch = ta_component_load_epoch("risk_head");
    if (request->mode == INFER_INPUT_BUFFER_REF) {
        result->include_buffer_epoch = 1;
        result->buffer_epoch = input.buffer_epoch;
    }
    if (ta_compute_execution_binding_runtime_hash(execution_runtime_binding_hash) != 0) {
        return -1;
    }
    memcpy(
        result->execution_runtime_binding_hash,
        execution_runtime_binding_hash,
        sizeof(result->execution_runtime_binding_hash)
    );
    if (ta_build_live_execution_binding(
            inference_execution_mode(request->mode),
            (ExecutionInputOrigin)result->execution_input_origin,
            inference_execution_components(request->mode),
            result->buffer_epoch,
            execution_binding_json,
            sizeof(execution_binding_json),
            execution_binding_digest_hex,
            sizeof(execution_binding_digest_hex),
            NULL,
            0) != 0) {
        return -1;
    }
    sha256(
        (const uint8_t *)execution_binding_json,
        strlen(execution_binding_json),
        result->execution_binding_digest
    );
    memcpy(result->execution_input_hash, execution_input_hash, sizeof(execution_input_hash));
    ta_bytes_to_hex(
        execution_input_hash,
        sizeof(execution_input_hash),
        execution_input_hash_hex,
        sizeof(execution_input_hash_hex)
    );
    if (request->include_execution_proof) {
        if (request->mode == INFER_INPUT_BUFFER_REF && input.buffer_zeroized) {
            execution_proof_context.has_buffer_lifecycle_events = 1;
            execution_proof_context.buffer_bind_event_index = input.buffer_bind_event_index;
            execution_proof_context.buffer_consume_event_index = input.buffer_consume_event_index;
            execution_proof_context.buffer_zeroize_event_index = input.buffer_zeroize_event_index;
        }
        if (execution_proof_store_issue(
                execution_binding_json,
                execution_binding_digest_hex,
                execution_input_hash_hex,
                execution_proof_context.has_buffer_lifecycle_events
                    ? &execution_proof_context
                    : NULL,
                result->execution_proof) != 0) {
            return -1;
        }
    }
    return 0;
}
