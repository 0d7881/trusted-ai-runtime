/**
 * @file ta_confirmation_material.c
 * @brief Confirmation material parsing and response helpers for mock_ta.
 */

#include "ta_confirmation_material.h"

#include "crypto_openssl.h"
#include "request_limits.h"
#include "securec_shim.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <stdlib.h>
#include <string.h>

void secure_free_heap_string(char **value) {
    if (!value || !*value) return;
    crypto_secure_clear(*value, strlen(*value) + 1);
    free(*value);
    *value = NULL;
}

static int build_action_digest_payload(
    const char *decision_binding_digest,
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *action_intent_digest,
    int has_egress_intent_digest,
    const char *egress_intent_digest,
    const char *intent_adjudication_digest,
    int execution_binding_present,
    const char *execution_binding_json,
    const char *execution_binding_digest,
    const char *execution_lineage_digest,
    cJSON **payload_out
);
static int sha256_hex_from_string(
    const char *value,
    char out_hex[TOKEN_HEX_LEN + 1]
);

int add_bound_decision_binding_to_response(cJSON *response, const SecureSession *session) {
    cJSON *binding = NULL;

    if (!response || !session) return -1;
    if (session->decision_binding_digest[0] == '\0') return 0;
    binding = cJSON_Parse(session->decision_binding_json);
    if (!binding || !cJSON_IsObject(binding)) {
        cJSON_Delete(binding);
        return -1;
    }
    cJSON_AddItemToObject(response, "decision_binding", binding);
    if (
        cJSON_AddStringToObject(
            response,
            "decision_binding_digest",
            session->decision_binding_digest
        ) == NULL
    ) {
        return -1;
    }
    return 0;
}

int add_decision_binding_json_to_response(
    cJSON *response,
    const char *decision_binding_json,
    const char *decision_binding_digest
) {
    cJSON *binding = NULL;

    if (!response) return -1;
    if (!decision_binding_json || !decision_binding_digest || decision_binding_digest[0] == '\0') {
        return 0;
    }
    binding = cJSON_Parse(decision_binding_json);
    if (!binding || !cJSON_IsObject(binding)) {
        cJSON_Delete(binding);
        return -1;
    }
    cJSON_AddItemToObject(response, "decision_binding", binding);
    if (cJSON_AddStringToObject(response, "decision_binding_digest", decision_binding_digest) == NULL) {
        return -1;
    }
    return 0;
}

int add_bound_execution_binding_to_response(cJSON *response, const SecureSession *session) {
    cJSON *binding = NULL;

    if (!response || !session) return -1;
    if (session->execution_binding_digest[0] == '\0') return 0;
    binding = cJSON_Parse(session->execution_binding_json);
    if (!binding || !cJSON_IsObject(binding)) {
        cJSON_Delete(binding);
        return -1;
    }
    cJSON_AddItemToObject(response, "execution_binding", binding);
    if (cJSON_AddStringToObject(response, "execution_binding_digest", session->execution_binding_digest) == NULL) {
        return -1;
    }
    return 0;
}

int add_bound_intent_adjudication_to_response(
    cJSON *response,
    const char *session_id,
    const char *capability,
    const SecureSession *session
) {
    cJSON *intent_adjudication = NULL;
    char *intent_adjudication_json = NULL;

    if (!response || !session_id || !capability || !session) return -1;
    if (session->intent_adjudication_digest[0] == '\0') return 0;
    if (
        session_copy_intent_adjudication_json(
            session_id,
            capability,
            &intent_adjudication_json
        ) != 0 ||
        !intent_adjudication_json
    ) {
        secure_free_heap_string(&intent_adjudication_json);
        return -1;
    }
    intent_adjudication = cJSON_Parse(intent_adjudication_json);
    secure_free_heap_string(&intent_adjudication_json);
    if (!intent_adjudication || !cJSON_IsObject(intent_adjudication)) {
        cJSON_Delete(intent_adjudication);
        return -1;
    }
    cJSON_AddItemToObject(response, "intent_adjudication", intent_adjudication);
    if (cJSON_AddStringToObject(
            response,
            "intent_adjudication_digest",
            session->intent_adjudication_digest) == NULL) {
        return -1;
    }
    return 0;
}

int add_execution_binding_json_to_response(
    cJSON *response,
    const char *execution_binding_json,
    const char *execution_binding_digest
) {
    cJSON *binding = NULL;

    if (!response) return -1;
    if (!execution_binding_json || !execution_binding_digest || execution_binding_digest[0] == '\0') {
        return 0;
    }
    binding = cJSON_Parse(execution_binding_json);
    if (!binding || !cJSON_IsObject(binding)) {
        cJSON_Delete(binding);
        return -1;
    }
    cJSON_AddItemToObject(response, "execution_binding", binding);
    if (cJSON_AddStringToObject(response, "execution_binding_digest", execution_binding_digest) == NULL) {
        return -1;
    }
    return 0;
}

void derived_confirmation_material_reset(DerivedConfirmationMaterial *material) {
    if (!material) return;
    cJSON_Delete(material->intent_adjudication);
    memset(material, 0, sizeof(*material));
}

int rebuild_derived_confirmation_action_digest(
    DerivedConfirmationMaterial *material,
    const char *runtime_binding_hash
) {
    cJSON *action_digest_payload = NULL;
    char *serialized = NULL;
    int rc = -1;

    if (!material || !runtime_binding_hash) return -1;
    if (
        build_action_digest_payload(
            material->decision_binding_digest,
            material->display_hash,
            runtime_binding_hash,
            material->action_intent_digest,
            material->has_egress_intent_digest,
            material->egress_intent_digest,
            material->intent_adjudication_digest,
            material->execution_binding_present > 0,
            material->execution_binding_json,
            material->execution_binding_digest,
            material->execution_lineage_digest[0] != '\0'
                ? material->execution_lineage_digest
                : NULL,
            &action_digest_payload
        ) != 0
    ) {
        return -1;
    }

    serialized = cJSON_PrintUnformatted(action_digest_payload);
    if (!serialized) goto cleanup;
    if (sha256_hex_from_string(serialized, material->action_digest) != 0) goto cleanup;
    rc = 0;

cleanup:
    free(serialized);
    cJSON_Delete(action_digest_payload);
    return rc;
}

int add_derived_confirmation_material_to_response(
    cJSON *response,
    const DerivedConfirmationMaterial *material
) {
    cJSON *intent_binding = NULL;
    cJSON *intent_adjudication = NULL;

    if (!response || !material) return -1;
    if (
        cJSON_AddStringToObject(response, "action_digest", material->action_digest) == NULL ||
        cJSON_AddStringToObject(response, "action_summary", material->action_summary) == NULL ||
        cJSON_AddStringToObject(response, "display_hash", material->display_hash) == NULL ||
        cJSON_AddStringToObject(response, "intent_adjudication_digest", material->intent_adjudication_digest) == NULL
    ) {
        return -1;
    }
    if (
        add_decision_binding_json_to_response(
            response,
            material->decision_binding_json,
            material->decision_binding_digest
        ) != 0
    ) {
        return -1;
    }
    if (
        material->execution_lineage_digest[0] != '\0' &&
        cJSON_AddStringToObject(
            response,
            "execution_lineage_digest",
            material->execution_lineage_digest
        ) == NULL
    ) {
        return -1;
    }
    intent_binding = cJSON_CreateObject();
    if (!intent_binding) return -1;
    if (
        cJSON_AddStringToObject(intent_binding, "source", "provided") == NULL ||
        cJSON_AddStringToObject(
            intent_binding,
            "action_intent_summary",
            material->action_summary
        ) == NULL ||
        cJSON_AddStringToObject(
            intent_binding,
            "action_intent_digest",
            material->action_intent_digest
        ) == NULL
    ) {
        cJSON_Delete(intent_binding);
        return -1;
    }
    if (material->has_egress_intent_digest) {
        if (
            cJSON_AddStringToObject(
                intent_binding,
                "egress_intent_digest",
                material->egress_intent_digest
            ) == NULL
        ) {
            cJSON_Delete(intent_binding);
            return -1;
        }
    } else {
        cJSON_AddNullToObject(intent_binding, "egress_intent_digest");
    }
    cJSON_AddItemToObject(response, "intent_binding", intent_binding);

    intent_adjudication = cJSON_Duplicate(material->intent_adjudication, 1);
    if (!intent_adjudication) return -1;
    cJSON_AddItemToObject(response, "intent_adjudication", intent_adjudication);
    return 0;
}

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

static const char *json_required_string_value(const cJSON *root, const char *field) {
    const cJSON *item;

    if (!root || !field) return NULL;
    item = cJSON_GetObjectItemCaseSensitive(root, field);
    if (!cJSON_IsString(item) || !item->valuestring) return NULL;
    return item->valuestring;
}

static int add_optional_execution_string(
    cJSON *payload,
    const cJSON *execution_binding,
    const char *source_field,
    const char *dest_field
) {
    const cJSON *value;

    if (!payload || !execution_binding || !source_field || !dest_field) return -1;
    value = cJSON_GetObjectItemCaseSensitive(execution_binding, source_field);
    if (!value || cJSON_IsNull(value)) return 0;
    if (!cJSON_IsString(value) || !value->valuestring) return -1;
    return cJSON_AddStringToObject(payload, dest_field, value->valuestring) == NULL ? -1 : 0;
}

static int add_optional_execution_number(
    cJSON *payload,
    const cJSON *execution_binding,
    const char *source_field,
    const char *dest_field
) {
    const cJSON *value;

    if (!payload || !execution_binding || !source_field || !dest_field) return -1;
    value = cJSON_GetObjectItemCaseSensitive(execution_binding, source_field);
    if (!value || cJSON_IsNull(value)) return 0;
    if (!cJSON_IsNumber(value)) return -1;
    return cJSON_AddNumberToObject(payload, dest_field, value->valuedouble) == NULL ? -1 : 0;
}

int resolve_decision_binding(
    const cJSON *root,
    const char *expected_target,
    char *decision_binding_json,
    size_t decision_binding_json_size,
    char *decision_binding_digest,
    size_t decision_binding_digest_size
) {
    const cJSON *decision_binding;
    char provided_digest[TOKEN_HEX_LEN + 1];
    const char *prompt_sha256;
    const char *model;
    const char *target;
    const char *route;
    const char *risk_source;
    const char *trust_level;
    cJSON *canonical = NULL;
    char *serialized = NULL;
    char computed_digest[TOKEN_HEX_LEN + 1];
    size_t serialized_len;
    int rc = -1;

    if (
        !root ||
        !expected_target ||
        !decision_binding_json ||
        decision_binding_json_size == 0 ||
        !decision_binding_digest ||
        decision_binding_digest_size < TOKEN_HEX_LEN + 1
    ) {
        return -1;
    }

    decision_binding = cJSON_GetObjectItemCaseSensitive(root, "decision_binding");
    if (!decision_binding || !cJSON_IsObject(decision_binding)) return -1;
    prompt_sha256 = json_required_string_value(decision_binding, "prompt_sha256");
    model = json_required_string_value(decision_binding, "model");
    target = json_required_string_value(decision_binding, "target");
    route = json_required_string_value(decision_binding, "route");
    risk_source = json_required_string_value(decision_binding, "risk_source");
    trust_level = json_required_string_value(decision_binding, "trust_level");
    if (ta_json_get_string(root, "decision_binding_digest", provided_digest, sizeof(provided_digest)) != 0) return -1;
    if (
        !prompt_sha256 ||
        !model ||
        !target ||
        !route ||
        !risk_source ||
        !trust_level
    ) {
        return -1;
    }
    if (strlen(model) > MAX_MODEL_UTF8_BYTES) return -1;
    if (strcmp(target, expected_target) != 0) return -1;

    canonical = cJSON_CreateObject();
    if (!canonical) return -1;
    if (
        cJSON_AddStringToObject(canonical, "model", model) == NULL ||
        cJSON_AddStringToObject(canonical, "prompt_sha256", prompt_sha256) == NULL ||
        cJSON_AddStringToObject(canonical, "risk_source", risk_source) == NULL ||
        cJSON_AddStringToObject(canonical, "route", route) == NULL ||
        cJSON_AddStringToObject(canonical, "target", target) == NULL ||
        cJSON_AddStringToObject(canonical, "trust_level", trust_level) == NULL
    ) {
        goto cleanup;
    }

    serialized = cJSON_PrintUnformatted(canonical);
    if (!serialized) goto cleanup;
    serialized_len = strlen(serialized);
    if (serialized_len > MAX_DECISION_BINDING_JSON - 1) goto cleanup;
    if (serialized_len + 1 > decision_binding_json_size) goto cleanup;
    if (sha256_hex_from_string(serialized, computed_digest) != 0) goto cleanup;
    if (strcmp(computed_digest, provided_digest) != 0) goto cleanup;
    if (
        strcpy_s(decision_binding_json, decision_binding_json_size, serialized) != EOK ||
        strcpy_s(
            decision_binding_digest,
            decision_binding_digest_size,
            computed_digest
        ) != EOK
    ) {
        goto cleanup;
    }
    rc = 0;

cleanup:
    secure_free_heap_string(&serialized);
    cJSON_Delete(canonical);
    return rc;
}

static int build_legacy_action_digest_payload(
    const char *decision_binding_digest,
    const char *display_hash,
    const char *runtime_binding_hash,
    int has_action_intent_digest,
    const char *action_intent_digest,
    int has_egress_intent_digest,
    const char *egress_intent_digest,
    int execution_binding_present,
    const char *execution_binding_json,
    const char *execution_binding_digest,
    cJSON **payload_out
) {
    cJSON *payload = NULL;
    cJSON *execution_binding = NULL;

    if (
        !decision_binding_digest ||
        !display_hash ||
        !runtime_binding_hash ||
        !payload_out
    ) {
        return -1;
    }

    payload = cJSON_CreateObject();
    if (!payload) return -1;
    if (
        has_action_intent_digest &&
        cJSON_AddStringToObject(payload, "action_intent_digest", action_intent_digest) == NULL
    ) {
        goto error;
    }
    if (
        cJSON_AddStringToObject(payload, "decision_binding_digest", decision_binding_digest) == NULL ||
        cJSON_AddStringToObject(payload, "display_hash", display_hash) == NULL
    ) {
        goto error;
    }
    if (
        has_egress_intent_digest &&
        cJSON_AddStringToObject(payload, "egress_intent_digest", egress_intent_digest) == NULL
    ) {
        goto error;
    }
    if (
        execution_binding_present &&
        cJSON_AddStringToObject(payload, "execution_binding_digest", execution_binding_digest) == NULL
    ) {
        goto error;
    }
    if (cJSON_AddStringToObject(payload, "runtime_binding_hash", runtime_binding_hash) == NULL) {
        goto error;
    }
    if (execution_binding_present) {
        execution_binding = cJSON_Parse(execution_binding_json);
        if (!execution_binding || !cJSON_IsObject(execution_binding)) goto error;
        if (
            add_optional_execution_number(
                payload,
                execution_binding,
                "buffer_epoch",
                "secure_inference_buffer_epoch"
            ) != 0 ||
            add_optional_execution_number(
                payload,
                execution_binding,
                "encoder_load_epoch",
                "secure_inference_encoder_load_epoch"
            ) != 0 ||
            add_optional_execution_string(
                payload,
                execution_binding,
                "encoder_measurement",
                "secure_inference_encoder_measurement"
            ) != 0 ||
            add_optional_execution_number(
                payload,
                execution_binding,
                "head_load_epoch",
                "secure_inference_head_load_epoch"
            ) != 0 ||
            add_optional_execution_string(
                payload,
                execution_binding,
                "head_measurement",
                "secure_inference_head_measurement"
            ) != 0
        ) {
            goto error;
        }
    }

    *payload_out = payload;
    cJSON_Delete(execution_binding);
    return 0;

error:
    cJSON_Delete(execution_binding);
    cJSON_Delete(payload);
    return -1;
}

int validate_legacy_action_digest(
    const char *action_digest,
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *decision_binding_digest,
    int has_action_intent_digest,
    const char *action_intent_digest,
    int has_egress_intent_digest,
    const char *egress_intent_digest,
    int execution_binding_present,
    const char *execution_binding_json,
    const char *execution_binding_digest
) {
    cJSON *payload = NULL;
    char *serialized = NULL;
    char expected_digest[TOKEN_HEX_LEN + 1];
    int rc = -1;

    if (!action_digest || strlen(action_digest) != TOKEN_HEX_LEN) return -1;
    if (
        build_legacy_action_digest_payload(
            decision_binding_digest,
            display_hash,
            runtime_binding_hash,
            has_action_intent_digest,
            action_intent_digest,
            has_egress_intent_digest,
            egress_intent_digest,
            execution_binding_present,
            execution_binding_json,
            execution_binding_digest,
            &payload
        ) != 0
    ) {
        return -1;
    }

    serialized = cJSON_PrintUnformatted(payload);
    if (!serialized) goto cleanup;
    if (sha256_hex_from_string(serialized, expected_digest) != 0) goto cleanup;
    if (!crypto_constant_time_eq(expected_digest, action_digest, TOKEN_HEX_LEN)) goto cleanup;
    rc = 0;

cleanup:
    free(serialized);
    cJSON_Delete(payload);
    return rc;
}

static int build_action_digest_payload(
    const char *decision_binding_digest,
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *action_intent_digest,
    int has_egress_intent_digest,
    const char *egress_intent_digest,
    const char *intent_adjudication_digest,
    int execution_binding_present,
    const char *execution_binding_json,
    const char *execution_binding_digest,
    const char *execution_lineage_digest,
    cJSON **payload_out
) {
    cJSON *payload = NULL;
    cJSON *execution_binding = NULL;

    if (
        !decision_binding_digest ||
        !display_hash ||
        !runtime_binding_hash ||
        !action_intent_digest ||
        !intent_adjudication_digest ||
        !payload_out
    ) {
        return -1;
    }

    payload = cJSON_CreateObject();
    if (!payload) return -1;
    if (
        cJSON_AddStringToObject(payload, "action_intent_digest", action_intent_digest) == NULL ||
        cJSON_AddStringToObject(payload, "display_hash", display_hash) == NULL
    ) {
        goto error;
    }
    if (
        has_egress_intent_digest &&
        cJSON_AddStringToObject(payload, "egress_intent_digest", egress_intent_digest) == NULL
    ) {
        goto error;
    }
    if (
        execution_binding_present &&
        cJSON_AddStringToObject(payload, "execution_binding_digest", execution_binding_digest) == NULL
    ) {
        goto error;
    }
    if (
        execution_lineage_digest &&
        cJSON_AddStringToObject(
            payload,
            "execution_lineage_digest",
            execution_lineage_digest
        ) == NULL
    ) {
        goto error;
    }
    if (
        cJSON_AddStringToObject(payload, "decision_binding_digest", decision_binding_digest) == NULL ||
        cJSON_AddStringToObject(payload, "intent_adjudication_digest", intent_adjudication_digest) == NULL ||
        cJSON_AddStringToObject(payload, "runtime_binding_hash", runtime_binding_hash) == NULL
    ) {
        goto error;
    }
    if (execution_binding_present) {
        execution_binding = cJSON_Parse(execution_binding_json);
        if (!execution_binding || !cJSON_IsObject(execution_binding)) goto error;
        if (
            add_optional_execution_number(
                payload,
                execution_binding,
                "buffer_epoch",
                "secure_inference_buffer_epoch"
            ) != 0 ||
            add_optional_execution_number(
                payload,
                execution_binding,
                "encoder_load_epoch",
                "secure_inference_encoder_load_epoch"
            ) != 0 ||
            add_optional_execution_string(
                payload,
                execution_binding,
                "encoder_measurement",
                "secure_inference_encoder_measurement"
            ) != 0 ||
            add_optional_execution_number(
                payload,
                execution_binding,
                "head_load_epoch",
                "secure_inference_head_load_epoch"
            ) != 0 ||
            add_optional_execution_string(
                payload,
                execution_binding,
                "head_measurement",
                "secure_inference_head_measurement"
            ) != 0
        ) {
            goto error;
        }
    }

    *payload_out = payload;
    cJSON_Delete(execution_binding);
    return 0;

error:
    cJSON_Delete(execution_binding);
    cJSON_Delete(payload);
    return -1;
}
