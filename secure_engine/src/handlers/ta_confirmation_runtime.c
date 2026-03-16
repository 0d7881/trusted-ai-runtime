/**
 * @file ta_confirmation_runtime.c
 * @brief Confirmation execution-binding and lineage helpers for mock_ta.
 */

#include "ta_confirmation_material.h"

#include "crypto_openssl.h"
#include "measurement_log.h"
#include "securec_shim.h"
#include "ta_intent_material.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    ExecutionBindingMode mode;
    ExecutionInputOrigin input_origin;
    uint32_t runtime_generation;
    uint32_t buffer_epoch;
    char runtime_binding_hash[TOKEN_HEX_LEN + 1];
} ExecutionBindingMetadata;

static int sha256_hex_from_string(
    const char *value,
    char out_hex[TOKEN_HEX_LEN + 1]
) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    if (!value || !out_hex) return -1;
    sha256((const uint8_t *)value, strlen(value), digest);
    ta_bytes_to_hex(digest, sizeof(digest), out_hex, TOKEN_HEX_LEN + 1);
    return 0;
}

int runtime_binding_hash_matches(const char *runtime_binding_hash) {
    char current_binding_hash[TOKEN_HEX_LEN + 1];
    size_t binding_hash_len;

    if (!runtime_binding_hash) return -1;
    binding_hash_len = strlen(runtime_binding_hash);
    if (binding_hash_len != TOKEN_HEX_LEN) return -1;
    if (ta_runtime_binding_hash_hex(current_binding_hash, sizeof(current_binding_hash)) != 0) return -1;
    if (!crypto_constant_time_eq(current_binding_hash, runtime_binding_hash, TOKEN_HEX_LEN)) return -1;
    return 0;
}

void release_execution_proof_reservation_if_needed(
    const ExecutionProofReservation *reservation
) {
    if (!reservation || !reservation->active) return;
    execution_proof_store_release(reservation);
}

static int execution_binding_mode_from_name(
    const char *name,
    ExecutionBindingMode *mode
) {
    if (!name || !mode) return -1;
    if (strcmp(name, "approval_only") == 0) {
        *mode = EXECUTION_BINDING_MODE_APPROVAL_ONLY;
        return 0;
    }
    if (strcmp(name, "prompt_inference") == 0) {
        *mode = EXECUTION_BINDING_MODE_PROMPT_INFERENCE;
        return 0;
    }
    if (strcmp(name, "shared_buffer_inference") == 0) {
        *mode = EXECUTION_BINDING_MODE_SHARED_BUFFER_INFERENCE;
        return 0;
    }
    if (strcmp(name, "raw_vector_inference") == 0) {
        *mode = EXECUTION_BINDING_MODE_RAW_VECTOR_INFERENCE;
        return 0;
    }
    return -1;
}

static int execution_input_origin_from_name(
    const char *name,
    ExecutionInputOrigin *input_origin
) {
    if (!name || !input_origin) return -1;
    if (strcmp(name, "none") == 0) {
        *input_origin = EXECUTION_INPUT_ORIGIN_NONE;
        return 0;
    }
    if (strcmp(name, "prompt") == 0) {
        *input_origin = EXECUTION_INPUT_ORIGIN_PROMPT;
        return 0;
    }
    if (strcmp(name, "shared_buffer") == 0) {
        *input_origin = EXECUTION_INPUT_ORIGIN_SHARED_BUFFER;
        return 0;
    }
    if (strcmp(name, "raw_vector") == 0) {
        *input_origin = EXECUTION_INPUT_ORIGIN_RAW_VECTOR;
        return 0;
    }
    return -1;
}

static int parse_execution_binding_metadata(
    const char *execution_binding_json,
    ExecutionBindingMetadata *metadata
) {
    const cJSON *mode;
    const cJSON *input_origin;
    const cJSON *runtime_generation;
    const cJSON *buffer_epoch;
    const cJSON *runtime_binding_hash;
    cJSON *binding = NULL;
    int rc = -1;

    if (!execution_binding_json || !metadata) return -1;
    binding = cJSON_Parse(execution_binding_json);
    if (!binding || !cJSON_IsObject(binding)) goto cleanup;

    mode = cJSON_GetObjectItemCaseSensitive(binding, "mode");
    input_origin = cJSON_GetObjectItemCaseSensitive(binding, "input_origin");
    runtime_generation = cJSON_GetObjectItemCaseSensitive(binding, "runtime_generation");
    buffer_epoch = cJSON_GetObjectItemCaseSensitive(binding, "buffer_epoch");
    runtime_binding_hash = cJSON_GetObjectItemCaseSensitive(binding, "runtime_binding_hash");
    if (
        !cJSON_IsString(mode) ||
        !mode->valuestring ||
        !cJSON_IsString(input_origin) ||
        !input_origin->valuestring ||
        !cJSON_IsNumber(runtime_generation) ||
        !cJSON_IsString(runtime_binding_hash) ||
        !runtime_binding_hash->valuestring
    ) {
        goto cleanup;
    }
    if (
        execution_binding_mode_from_name(mode->valuestring, &metadata->mode) != 0 ||
        execution_input_origin_from_name(input_origin->valuestring, &metadata->input_origin) != 0
    ) {
        goto cleanup;
    }
    metadata->runtime_generation = (uint32_t)runtime_generation->valuedouble;
    metadata->buffer_epoch = 0;
    if (
        strcpy_s(
            metadata->runtime_binding_hash,
            sizeof(metadata->runtime_binding_hash),
            runtime_binding_hash->valuestring
        ) != EOK
    ) {
        goto cleanup;
    }
    if (buffer_epoch && !cJSON_IsNull(buffer_epoch)) {
        if (!cJSON_IsNumber(buffer_epoch)) goto cleanup;
        metadata->buffer_epoch = (uint32_t)buffer_epoch->valuedouble;
    }
    rc = 0;

cleanup:
    cJSON_Delete(binding);
    return rc;
}

static const char *measurement_event_type_name(MeasurementEventType event_type) {
    switch (event_type) {
        case MEVT_BUFFER_BIND:
            return "buffer_bind";
        case MEVT_BUFFER_CONSUME:
            return "buffer_consume";
        case MEVT_BUFFER_ZEROIZE:
            return "buffer_zeroize";
        default:
            return NULL;
    }
}

static const char *execution_input_origin_name(ExecutionInputOrigin input_origin) {
    switch (input_origin) {
        case EXECUTION_INPUT_ORIGIN_NONE:
            return "none";
        case EXECUTION_INPUT_ORIGIN_PROMPT:
            return "prompt";
        case EXECUTION_INPUT_ORIGIN_SHARED_BUFFER:
            return "shared_buffer";
        case EXECUTION_INPUT_ORIGIN_RAW_VECTOR:
            return "raw_vector";
    }
    return NULL;
}

static int parse_buffer_id_from_label(
    const char *label,
    const char *prefix,
    uint32_t *buffer_id
) {
    const char *suffix;
    char *end = NULL;
    unsigned long parsed_buffer_id;
    size_t prefix_len;

    if (!label || !prefix || !buffer_id) return -1;
    prefix_len = strlen(prefix);
    if (strncmp(label, prefix, prefix_len) != 0) return -1;
    suffix = label + prefix_len;
    if (*suffix == '\0') return -1;
    parsed_buffer_id = strtoul(suffix, &end, 10);
    if (!end || *end != '\0' || parsed_buffer_id > UINT32_MAX) return -1;
    *buffer_id = (uint32_t)parsed_buffer_id;
    return 0;
}

static int add_execution_lineage_event_payload(
    cJSON *payload,
    const char *field_name,
    const MeasurementEvent *event
) {
    const char *event_type_name;
    const char *input_origin_name;
    char digest_hex[TOKEN_HEX_LEN + 1];
    cJSON *event_payload = NULL;

    if (!payload || !field_name || !event) return -1;
    event_type_name = measurement_event_type_name((MeasurementEventType)event->event_type);
    input_origin_name = execution_input_origin_name(
        (ExecutionInputOrigin)event->execution_input_origin
    );
    if (!event_type_name || !input_origin_name) return -1;
    ta_bytes_to_hex(event->digest, sizeof(event->digest), digest_hex, sizeof(digest_hex));
    event_payload = cJSON_CreateObject();
    if (!event_payload) return -1;
    if (
        cJSON_AddNumberToObject(event_payload, "buffer_epoch", (double)event->buffer_epoch) == NULL ||
        cJSON_AddNumberToObject(
            event_payload,
            "component_load_epoch",
            (double)event->component_load_epoch
        ) == NULL ||
        cJSON_AddStringToObject(event_payload, "digest", digest_hex) == NULL ||
        cJSON_AddStringToObject(event_payload, "event_type", event_type_name) == NULL ||
        cJSON_AddStringToObject(
            event_payload,
            "execution_input_origin",
            input_origin_name
        ) == NULL ||
        cJSON_AddStringToObject(event_payload, "label", event->label) == NULL ||
        cJSON_AddNumberToObject(
            event_payload,
            "runtime_generation",
            (double)event->runtime_generation
        ) == NULL
    ) {
        cJSON_Delete(event_payload);
        return -1;
    }
    cJSON_AddItemToObject(payload, field_name, event_payload);
    return 0;
}

static int build_execution_lineage_digest(
    const char *execution_binding_json,
    const ExecutionProofContext *execution_proof_context,
    char out_digest[TOKEN_HEX_LEN + 1]
) {
    ExecutionBindingMetadata metadata;
    const MeasurementEvent *bind_event;
    const MeasurementEvent *consume_event;
    const MeasurementEvent *zeroize_event;
    uint32_t bind_buffer_id;
    uint32_t consume_buffer_id;
    uint32_t zeroize_buffer_id;
    cJSON *payload = NULL;
    char *serialized = NULL;
    int rc = -1;

    if (!execution_binding_json || !execution_proof_context || !out_digest) return -1;
    if (!execution_proof_context->has_buffer_lifecycle_events) return -1;
    if (parse_execution_binding_metadata(execution_binding_json, &metadata) != 0) return -1;
    if (
        metadata.mode != EXECUTION_BINDING_MODE_SHARED_BUFFER_INFERENCE ||
        metadata.input_origin != EXECUTION_INPUT_ORIGIN_SHARED_BUFFER ||
        metadata.buffer_epoch == 0
    ) {
        return -1;
    }

    bind_event = measurement_log_event(
        &g_measurement_log,
        execution_proof_context->buffer_bind_event_index
    );
    consume_event = measurement_log_event(
        &g_measurement_log,
        execution_proof_context->buffer_consume_event_index
    );
    zeroize_event = measurement_log_event(
        &g_measurement_log,
        execution_proof_context->buffer_zeroize_event_index
    );
    if (!bind_event || !consume_event || !zeroize_event) return -1;
    if (
        bind_event->event_type != MEVT_BUFFER_BIND ||
        consume_event->event_type != MEVT_BUFFER_CONSUME ||
        zeroize_event->event_type != MEVT_BUFFER_ZEROIZE
    ) {
        return -1;
    }
    if (
        bind_event->execution_input_origin != EXECUTION_INPUT_ORIGIN_SHARED_BUFFER ||
        consume_event->execution_input_origin != EXECUTION_INPUT_ORIGIN_SHARED_BUFFER ||
        zeroize_event->execution_input_origin != EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    ) {
        return -1;
    }
    if (
        bind_event->runtime_generation != metadata.runtime_generation ||
        consume_event->runtime_generation != metadata.runtime_generation ||
        zeroize_event->runtime_generation != metadata.runtime_generation
    ) {
        return -1;
    }
    if (
        parse_buffer_id_from_label(bind_event->label, "bind_buf_", &bind_buffer_id) != 0 ||
        parse_buffer_id_from_label(
            consume_event->label,
            "consume_buf_",
            &consume_buffer_id
        ) != 0 ||
        parse_buffer_id_from_label(
            zeroize_event->label,
            "zeroize_buf_",
            &zeroize_buffer_id
        ) != 0
    ) {
        return -1;
    }
    if (
        bind_buffer_id != consume_buffer_id ||
        bind_buffer_id != zeroize_buffer_id ||
        bind_event->buffer_epoch == 0 ||
        bind_event->buffer_epoch != consume_event->buffer_epoch ||
        zeroize_event->buffer_epoch != metadata.buffer_epoch
    ) {
        return -1;
    }

    payload = cJSON_CreateObject();
    if (!payload) return -1;
    if (
        add_execution_lineage_event_payload(payload, "buffer_bind", bind_event) != 0 ||
        add_execution_lineage_event_payload(payload, "buffer_consume", consume_event) != 0 ||
        add_execution_lineage_event_payload(payload, "buffer_zeroize", zeroize_event) != 0
    ) {
        goto cleanup;
    }
    serialized = cJSON_PrintUnformatted(payload);
    if (!serialized) goto cleanup;
    if (sha256_hex_from_string(serialized, out_digest) != 0) goto cleanup;
    rc = 0;

cleanup:
    free(serialized);
    cJSON_Delete(payload);
    return rc;
}

static int execution_binding_runtime_hash_matches_live(
    const char *execution_binding_json
) {
    ExecutionBindingMetadata metadata;
    char current_runtime_binding_hash[TOKEN_HEX_LEN + 1];

    if (!execution_binding_json) return -1;
    if (parse_execution_binding_metadata(execution_binding_json, &metadata) != 0) return -1;
    if (
        ta_execution_binding_runtime_hash_hex(
            current_runtime_binding_hash,
            sizeof(current_runtime_binding_hash)
        ) != 0
    ) {
        return -1;
    }
    if (
        !crypto_constant_time_eq(
            metadata.runtime_binding_hash,
            current_runtime_binding_hash,
            TOKEN_HEX_LEN
        )
    ) {
        return -1;
    }
    return 0;
}

int resolve_session_execution_binding(
    const char *runtime_binding_hash,
    int has_execution_binding_digest,
    const char *execution_binding_digest,
    int has_execution_input_hash,
    const char *execution_input_hash,
    int has_execution_proof,
    const char *execution_proof,
    int consume_execution_proof,
    ExecutionProofReservation *execution_proof_reservation,
    char *execution_binding_json,
    size_t execution_binding_json_size,
    char *resolved_execution_binding_digest,
    size_t resolved_execution_binding_digest_size,
    ExecutionProofContext *execution_proof_context
) {
    if (
        has_execution_binding_digest <= 0 &&
        has_execution_input_hash <= 0 &&
        has_execution_proof <= 0
    ) {
        return 0;
    }
    if (!execution_proof_reservation) return -1;
    execution_proof_reservation->slot = -1;
    execution_proof_reservation->active = 0;
    if (execution_proof_context) memset(execution_proof_context, 0, sizeof(*execution_proof_context));
    if (!runtime_binding_hash || has_execution_binding_digest <= 0) return -1;
    if (runtime_binding_hash_matches(runtime_binding_hash) != 0) return -1;
    if (has_execution_input_hash > 0 || has_execution_proof > 0) {
        if (has_execution_input_hash <= 0 || has_execution_proof <= 0) return -1;
        if (consume_execution_proof) {
            if (execution_proof_store_reserve(
                    execution_proof,
                    execution_binding_digest,
                    execution_input_hash,
                    execution_proof_reservation,
                    execution_binding_json,
                    execution_binding_json_size,
                    resolved_execution_binding_digest,
                    resolved_execution_binding_digest_size,
                    execution_proof_context) != 0) {
                return -1;
            }
        } else if (execution_proof_store_validate(
                       execution_proof,
                       execution_binding_digest,
                       execution_input_hash,
                       execution_binding_json,
                       execution_binding_json_size,
                       resolved_execution_binding_digest,
                       resolved_execution_binding_digest_size,
                       execution_proof_context) != 0) {
            return -1;
        }
        if (strcmp(resolved_execution_binding_digest, execution_binding_digest) != 0) {
            if (consume_execution_proof) {
                execution_proof_store_release(execution_proof_reservation);
                execution_proof_reservation->slot = -1;
                execution_proof_reservation->active = 0;
            }
            return -1;
        }
        if (execution_binding_runtime_hash_matches_live(execution_binding_json) != 0) {
            if (consume_execution_proof) {
                execution_proof_store_release(execution_proof_reservation);
                execution_proof_reservation->slot = -1;
                execution_proof_reservation->active = 0;
            }
            return -1;
        }
        return 1;
    }
    if (ta_build_live_execution_binding(
            EXECUTION_BINDING_MODE_APPROVAL_ONLY,
            EXECUTION_INPUT_ORIGIN_NONE,
            EXECUTION_BINDING_COMPONENT_NONE,
            0,
            execution_binding_json,
            execution_binding_json_size,
            resolved_execution_binding_digest,
            resolved_execution_binding_digest_size,
            NULL,
            0) != 0) {
        return -1;
    }
    return strcmp(resolved_execution_binding_digest, execution_binding_digest) == 0 ? 1 : -1;
}

static int resolve_material_runtime_binding(
    const cJSON *root,
    const char *target,
    DerivedConfirmationMaterial *material,
    char runtime_binding_hash[TOKEN_HEX_LEN + 1]
) {
    int rc;

    rc = resolve_decision_binding(
        root,
        target,
        material->decision_binding_json,
        sizeof(material->decision_binding_json),
        material->decision_binding_digest,
        sizeof(material->decision_binding_digest)
    );
    if (rc == 0) {
        rc = ta_json_get_string(
            root,
            "runtime_binding_hash",
            runtime_binding_hash,
            TOKEN_HEX_LEN + 1
        );
    }
    if (rc != 0 || runtime_binding_hash_matches(runtime_binding_hash) != 0) return -1;
    return 0;
}

static int populate_trusted_intent_material(
    const cJSON *root,
    DerivedConfirmationMaterial *material,
    cJSON **intent_response_out
) {
    const cJSON *action_intent;
    const cJSON *action_summary;
    const cJSON *action_intent_digest;
    const cJSON *egress_intent_digest;
    const cJSON *intent_adjudication;
    const cJSON *intent_adjudication_digest;

    if (!root || !material || !intent_response_out) return -1;
    action_intent = cJSON_GetObjectItemCaseSensitive(root, "action_intent");
    if (!action_intent || !cJSON_IsObject(action_intent)) return -1;
    if (ta_build_trusted_intent_material_response(action_intent, intent_response_out) != 0) return -1;

    action_summary = cJSON_GetObjectItemCaseSensitive(*intent_response_out, "action_summary");
    action_intent_digest = cJSON_GetObjectItemCaseSensitive(
        *intent_response_out,
        "action_intent_digest"
    );
    egress_intent_digest = cJSON_GetObjectItemCaseSensitive(
        *intent_response_out,
        "egress_intent_digest"
    );
    intent_adjudication = cJSON_GetObjectItemCaseSensitive(*intent_response_out, "intent_adjudication");
    intent_adjudication_digest = cJSON_GetObjectItemCaseSensitive(
        *intent_response_out,
        "intent_adjudication_digest"
    );
    if (
        !cJSON_IsString(action_summary) ||
        !action_summary->valuestring ||
        !cJSON_IsString(action_intent_digest) ||
        !action_intent_digest->valuestring ||
        !intent_adjudication ||
        !cJSON_IsObject(intent_adjudication) ||
        !cJSON_IsString(intent_adjudication_digest) ||
        !intent_adjudication_digest->valuestring
    ) {
        return -1;
    }
    if (
        strcpy_s(
            material->action_summary,
            sizeof(material->action_summary),
            action_summary->valuestring
        ) != EOK ||
        strcpy_s(
            material->action_intent_digest,
            sizeof(material->action_intent_digest),
            action_intent_digest->valuestring
        ) != EOK ||
        strcpy_s(
            material->intent_adjudication_digest,
            sizeof(material->intent_adjudication_digest),
            intent_adjudication_digest->valuestring
        ) != EOK ||
        sha256_hex_from_string(material->action_summary, material->display_hash) != 0
    ) {
        return -1;
    }
    material->intent_adjudication = cJSON_Duplicate(intent_adjudication, 1);
    if (!material->intent_adjudication) return -1;
    if (!egress_intent_digest || cJSON_IsNull(egress_intent_digest)) return 0;
    if (!cJSON_IsString(egress_intent_digest) || !egress_intent_digest->valuestring) return -1;
    if (
        strcpy_s(
            material->egress_intent_digest,
            sizeof(material->egress_intent_digest),
            egress_intent_digest->valuestring
        ) != EOK
    ) {
        return -1;
    }
    material->has_egress_intent_digest = 1;
    return 0;
}

static int read_optional_execution_inputs(
    const cJSON *root,
    char execution_binding_digest[TOKEN_HEX_LEN + 1],
    char execution_input_hash[TOKEN_HEX_LEN + 1],
    char execution_proof[TOKEN_HEX_LEN + 1],
    int *has_execution_binding_digest,
    int *has_execution_input_hash,
    int *has_execution_proof
) {
    if (
        !root ||
        !execution_binding_digest ||
        !execution_input_hash ||
        !execution_proof ||
        !has_execution_binding_digest ||
        !has_execution_input_hash ||
        !has_execution_proof
    ) {
        return -1;
    }
    *has_execution_binding_digest = ta_json_get_optional_string(
        root,
        "execution_binding_digest",
        execution_binding_digest,
        TOKEN_HEX_LEN + 1
    );
    *has_execution_input_hash = ta_json_get_optional_string(
        root,
        "execution_input_hash",
        execution_input_hash,
        TOKEN_HEX_LEN + 1
    );
    *has_execution_proof = ta_json_get_optional_string(
        root,
        "execution_proof",
        execution_proof,
        TOKEN_HEX_LEN + 1
    );
    if (
        *has_execution_binding_digest < 0 ||
        *has_execution_input_hash < 0 ||
        *has_execution_proof < 0
    ) {
        return -1;
    }
    return 0;
}

static int attach_execution_material(
    DerivedConfirmationMaterial *material,
    const char *runtime_binding_hash,
    int has_execution_binding_digest,
    const char *execution_binding_digest,
    int has_execution_input_hash,
    const char *execution_input_hash,
    int has_execution_proof,
    const char *execution_proof,
    int consume_execution_proof,
    ExecutionProofReservation *execution_proof_reservation,
    ExecutionProofContext *execution_proof_context
) {
    char resolved_execution_binding_digest[TOKEN_HEX_LEN + 1] = {0};
    ExecutionBindingMetadata execution_binding_metadata;

    material->execution_binding_present = resolve_session_execution_binding(
        runtime_binding_hash,
        has_execution_binding_digest,
        execution_binding_digest,
        has_execution_input_hash,
        execution_input_hash,
        has_execution_proof,
        execution_proof,
        consume_execution_proof,
        execution_proof_reservation,
        material->execution_binding_json,
        sizeof(material->execution_binding_json),
        resolved_execution_binding_digest,
        sizeof(resolved_execution_binding_digest),
        execution_proof_context
    );
    if (material->execution_binding_present < 0) return -1;
    if (material->execution_binding_present == 0) return 0;
    if (
        strcpy_s(
            material->execution_binding_digest,
            sizeof(material->execution_binding_digest),
            resolved_execution_binding_digest
        ) != EOK
    ) {
        return -1;
    }
    if (
        parse_execution_binding_metadata(
            material->execution_binding_json,
            &execution_binding_metadata
        ) != 0
    ) {
        return -1;
    }
    if (
        execution_binding_metadata.mode == EXECUTION_BINDING_MODE_SHARED_BUFFER_INFERENCE &&
        build_execution_lineage_digest(
            material->execution_binding_json,
            execution_proof_context,
            material->execution_lineage_digest
        ) != 0
    ) {
        return -1;
    }
    return 0;
}

int derive_confirmation_material(
    const cJSON *root,
    const char *target,
    int consume_execution_proof,
    ExecutionProofReservation *execution_proof_reservation,
    ExecutionProofContext *execution_proof_context,
    DerivedConfirmationMaterial *material
) {
    char runtime_binding_hash[TOKEN_HEX_LEN + 1];
    char execution_binding_digest[TOKEN_HEX_LEN + 1] = {0};
    char execution_input_hash[TOKEN_HEX_LEN + 1] = {0};
    char execution_proof[TOKEN_HEX_LEN + 1] = {0};
    cJSON *intent_response = NULL;
    int has_execution_binding_digest;
    int has_execution_input_hash;
    int has_execution_proof;

    if (!root || !target || !execution_proof_reservation || !material) return -1;
    execution_proof_reservation->slot = -1;
    execution_proof_reservation->active = 0;
    memset(material, 0, sizeof(*material));

    if (
        resolve_material_runtime_binding(root, target, material, runtime_binding_hash) != 0 ||
        populate_trusted_intent_material(root, material, &intent_response) != 0 ||
        read_optional_execution_inputs(
            root,
            execution_binding_digest,
            execution_input_hash,
            execution_proof,
            &has_execution_binding_digest,
            &has_execution_input_hash,
            &has_execution_proof
        ) != 0 ||
        attach_execution_material(
            material,
            runtime_binding_hash,
            has_execution_binding_digest,
            execution_binding_digest,
            has_execution_input_hash,
            execution_input_hash,
            has_execution_proof,
            execution_proof,
            consume_execution_proof,
            execution_proof_reservation,
            execution_proof_context
        ) != 0 ||
        rebuild_derived_confirmation_action_digest(material, runtime_binding_hash) != 0
    ) {
        goto error;
    }
    cJSON_Delete(intent_response);
    return 0;

error:
    cJSON_Delete(intent_response);
    derived_confirmation_material_reset(material);
    if (consume_execution_proof && execution_proof_reservation->active) {
        execution_proof_store_release(execution_proof_reservation);
        execution_proof_reservation->slot = -1;
        execution_proof_reservation->active = 0;
    }
    return -1;
}
