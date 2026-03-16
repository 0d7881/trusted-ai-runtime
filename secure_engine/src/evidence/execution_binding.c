/**
 * @file execution_binding.c
 * @brief Live Secure World execution binding derivation.
 */

#include "execution_binding.h"

#include "runtime_state.h"
#include "securec_shim.h"
#include "ta_runtime.h"
#include "vendor/cJSON.h"

#include <stdlib.h>
#include <string.h>

#define EXECUTION_BINDING_HEX_LEN (SHA256_DIGEST_SIZE * 2)

static const char *execution_binding_mode_name(ExecutionBindingMode mode) {
    switch (mode) {
        case EXECUTION_BINDING_MODE_APPROVAL_ONLY:
            return "approval_only";
        case EXECUTION_BINDING_MODE_PROMPT_INFERENCE:
            return "prompt_inference";
        case EXECUTION_BINDING_MODE_SHARED_BUFFER_INFERENCE:
            return "shared_buffer_inference";
        case EXECUTION_BINDING_MODE_RAW_VECTOR_INFERENCE:
            return "raw_vector_inference";
    }
    return NULL;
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

static int digest_is_zero(const uint8_t digest[SHA256_DIGEST_SIZE]) {
    for (size_t index = 0; index < SHA256_DIGEST_SIZE; index++) {
        if (digest[index] != 0) return 0;
    }
    return 1;
}

static int add_u32_or_null(cJSON *object, const char *field, uint32_t value) {
    if (!object || !field) return -1;
    if (value == 0) {
        return cJSON_AddNullToObject(object, field) != NULL ? 0 : -1;
    }
    return cJSON_AddNumberToObject(object, field, (double)value) != NULL ? 0 : -1;
}

static int add_digest_or_null(
    cJSON *object,
    const char *field,
    const uint8_t digest[SHA256_DIGEST_SIZE]
) {
    char digest_hex[EXECUTION_BINDING_HEX_LEN + 1];

    if (!object || !field) return -1;
    if (!digest || digest_is_zero(digest)) {
        return cJSON_AddNullToObject(object, field) != NULL ? 0 : -1;
    }
    ta_bytes_to_hex(digest, SHA256_DIGEST_SIZE, digest_hex, sizeof(digest_hex));
    return cJSON_AddStringToObject(object, field, digest_hex) != NULL ? 0 : -1;
}

static int add_protected_components(
    cJSON *object,
    uint32_t protected_components
) {
    cJSON *components = NULL;

    if (!object) return -1;
    components = cJSON_AddArrayToObject(object, "protected_components");
    if (!components) return -1;
    if ((protected_components & EXECUTION_BINDING_COMPONENT_RISK_ENCODER) != 0 &&
        cJSON_AddItemToArray(components, cJSON_CreateString("risk_encoder")) == 0) {
        return -1;
    }
    if ((protected_components & EXECUTION_BINDING_COMPONENT_RISK_HEAD) != 0 &&
        cJSON_AddItemToArray(components, cJSON_CreateString("risk_head")) == 0) {
        return -1;
    }
    return 0;
}

int ta_build_live_execution_binding(
    ExecutionBindingMode mode,
    ExecutionInputOrigin input_origin,
    uint32_t protected_components,
    uint32_t buffer_epoch,
    char *json_out,
    size_t json_out_size,
    char *digest_out,
    size_t digest_out_size,
    char *runtime_binding_hash_out,
    size_t runtime_binding_hash_out_size
) {
    const char *mode_name = execution_binding_mode_name(mode);
    const char *input_origin_name = execution_input_origin_name(input_origin);
    char runtime_binding_hash[EXECUTION_BINDING_HEX_LEN + 1];
    cJSON *binding = NULL;
    char *binding_json = NULL;
    uint8_t digest[SHA256_DIGEST_SIZE];
    int rc = -1;

    if (
        !mode_name ||
        !input_origin_name ||
        !json_out ||
        json_out_size == 0 ||
        !digest_out ||
        digest_out_size < EXECUTION_BINDING_HEX_LEN + 1
    ) {
        return -1;
    }
    if (
        ta_execution_binding_runtime_hash_hex(
            runtime_binding_hash,
            sizeof(runtime_binding_hash)
        ) != 0
    ) {
        return -1;
    }
    if (
        runtime_binding_hash_out &&
        runtime_binding_hash_out_size > 0 &&
        strcpy_s(
            runtime_binding_hash_out,
            runtime_binding_hash_out_size,
            runtime_binding_hash
        ) != EOK
    ) {
        return -1;
    }

    binding = cJSON_CreateObject();
    if (!binding) return -1;
    if (add_u32_or_null(binding, "buffer_epoch", buffer_epoch) != 0) goto cleanup;
    if (add_u32_or_null(binding, "encoder_load_epoch", ta_component_load_epoch("risk_encoder")) != 0) {
        goto cleanup;
    }
    if (add_digest_or_null(binding, "encoder_measurement", g_risk_encoder.measurement) != 0) {
        goto cleanup;
    }
    if (add_u32_or_null(binding, "head_load_epoch", ta_component_load_epoch("risk_head")) != 0) {
        goto cleanup;
    }
    if (add_digest_or_null(binding, "head_measurement", g_risk_head.measurement) != 0) {
        goto cleanup;
    }
    if (cJSON_AddStringToObject(binding, "input_origin", input_origin_name) == NULL) {
        goto cleanup;
    }
    if (cJSON_AddStringToObject(binding, "mode", mode_name) == NULL) goto cleanup;
    if (add_protected_components(binding, protected_components) != 0) goto cleanup;
    if (cJSON_AddStringToObject(binding, "runtime_binding_hash", runtime_binding_hash) == NULL) {
        goto cleanup;
    }
    if (add_u32_or_null(binding, "runtime_generation", g_secure_inference_generation) != 0) {
        goto cleanup;
    }

    binding_json = cJSON_PrintUnformatted(binding);
    if (!binding_json) goto cleanup;
    if (strlen(binding_json) + 1 > json_out_size) goto cleanup;
    if (strcpy_s(json_out, json_out_size, binding_json) != EOK) goto cleanup;
    sha256((const uint8_t *)binding_json, strlen(binding_json), digest);
    ta_bytes_to_hex(digest, sizeof(digest), digest_out, digest_out_size);
    rc = 0;

cleanup:
    if (binding_json) free(binding_json);
    cJSON_Delete(binding);
    return rc;
}
