/**
 * @file test_ta_handlers_confirmation.c
 * @brief Handler-level tests for confirmation command contracts.
 */

#include "crypto_openssl.h"
#include "execution_proof_store.h"
#include "measurement_log.h"
#include "request_limits.h"
#include "runtime_state.h"
#include "session_mgr.h"
#include "ta_handlers.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"
#include "cJSON.h"

#include <assert.h>
#include <signal.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

uint8_t g_audit_key[32];
uint8_t g_attest_key[32];
char g_attest_private_key_path[512];
uint8_t g_runtime_measurement[SHA256_DIGEST_SIZE];
MeasurementLog g_measurement_log;
ComponentRegistry g_component_registry;
int g_sandbox_locked = 0;
char g_storage_dir[512];
char g_verifier_dir[512];
RiskEncoder g_risk_encoder = {0};
RiskHead g_risk_head = {0};
ShmemRegistry g_shmem_registry;
int g_audit_key_loaded = 0;
int g_attest_key_loaded = 0;
volatile sig_atomic_t g_running = 1;
uint32_t g_secure_inference_generation = 0;
RuntimeStorageState g_runtime_storage_state = STORAGE_UNINITIALIZED;
RuntimeStorageReason g_runtime_storage_reason = STORAGE_REASON_NONE;
uint32_t g_runtime_persisted_generation = 0;
uint32_t g_runtime_witness_generation = 0;
static const char *g_current_runtime_binding_hash = NULL;
static const char *g_current_execution_runtime_binding_hash = NULL;

#define TEST_RUNTIME_BINDING_HASH \
    "8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677"
#define TEST_EXECUTION_RUNTIME_BINDING_HASH_DRIFT \
    "66778899aabbccddeeff00112233445566778899aabbccddeeff001122334455"
#define TEST_DECISION_BINDING_JSON \
    "{\"model\":\"qwen3.5:9b\",\"prompt_sha256\":\"494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e\",\"risk_source\":\"rules+action_intent\",\"route\":\"redact_forward\",\"target\":\"llm.generate\",\"trust_level\":\"public_cloud\"}"
#define TEST_DECISION_BINDING_OBJECT \
    "\"decision_binding\":{\"model\":\"qwen3.5:9b\",\"prompt_sha256\":\"494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e\",\"risk_source\":\"rules+action_intent\",\"route\":\"redact_forward\",\"target\":\"llm.generate\",\"trust_level\":\"public_cloud\"}"
#define TEST_DECISION_BINDING_DIGEST \
    "4392927e11f86b076319fedb6fd034e42a3e310629173ccdfae2d4e978787f45"
#define TEST_ACTION_INTENT_DIGEST \
    "99aabbccddeeff00112233445566778899aabbccddeeff001122334455667788"
#define TEST_EGRESS_INTENT_DIGEST \
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
#define TEST_EXECUTION_INPUT_HASH \
    "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff"
#define TEST_EXECUTION_BINDING_JSON \
    "{\"buffer_epoch\":6,\"encoder_load_epoch\":3,\"encoder_measurement\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"head_load_epoch\":4,\"head_measurement\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"input_origin\":\"shared_buffer\",\"mode\":\"shared_buffer_inference\",\"protected_components\":[\"risk_head\"],\"runtime_binding_hash\":\"8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677\",\"runtime_generation\":7}"
#define TEST_EXECUTION_BINDING_DIGEST \
    "aeed0761a2574e819463a4aeb10bc37211089c1d1dece5d5b986ec7d4c613a9d"
#define TEST_PROMPT_EXECUTION_INPUT_HASH \
    "22334455667788990011aabbccddeeff00112233445566778899aabbccddeeff"

void ta_bytes_to_hex(const uint8_t *src, size_t src_len, char *dst, size_t dst_len) {
    static const char hex[] = "0123456789abcdef";

    if (dst_len < src_len * 2 + 1) return;
    for (size_t i = 0; i < src_len; i++) {
        dst[i * 2] = hex[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = hex[src[i] & 0x0F];
    }
    dst[src_len * 2] = '\0';
}

static int test_hex_to_bytes(const char *src, uint8_t *dst, size_t dst_len) {
    assert(src != NULL);
    assert(dst != NULL);
    assert(strlen(src) == dst_len * 2);
    for (size_t index = 0; index < dst_len; index++) {
        char byte_hex[3] = {src[index * 2], src[index * 2 + 1], '\0'};

        dst[index] = (uint8_t)strtoul(byte_hex, NULL, 16);
    }
    return 0;
}

int ta_load_key(const char *path, uint8_t *key, size_t key_len) {
    (void)path;
    (void)key;
    (void)key_len;
    return -1;
}

void ta_sha256_file_digest(const char *path, uint8_t digest[SHA256_DIGEST_SIZE]) {
    (void)path;
    memset(digest, 0, SHA256_DIGEST_SIZE);
}

void ta_write_u32_le(uint8_t out[4], uint32_t value) {
    out[0] = (uint8_t)(value & 0xFF);
    out[1] = (uint8_t)((value >> 8) & 0xFF);
    out[2] = (uint8_t)((value >> 16) & 0xFF);
    out[3] = (uint8_t)((value >> 24) & 0xFF);
}

uint32_t ta_read_u32_le(const uint8_t in[4]) {
    return ((uint32_t)in[0]) |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

void ta_write_f32_le(uint8_t out[4], float value) {
    memcpy(out, &value, sizeof(value));
}

float ta_read_f32_le(const uint8_t in[4]) {
    float value;

    memcpy(&value, in, sizeof(value));
    return value;
}

uint32_t ta_component_load_epoch(const char *name) {
    if (strcmp(name, "risk_encoder") == 0) return 3;
    if (strcmp(name, "risk_head") == 0) return 4;
    return 0;
}

void ta_compute_runtime_measurement(const char *exe_path, const char *storage_dir) {
    (void)exe_path;
    (void)storage_dir;
}

void ta_derive_capability_key(uint8_t out_key[SHA256_DIGEST_SIZE]) {
    memcpy(out_key, g_attest_key, SHA256_DIGEST_SIZE);
}

int ta_reload_secure_inference_components(void) {
    return -1;
}

int ta_persist_runtime_state_and_refresh_measurement(const char *label) {
    (void)label;
    return 0;
}

int ta_compute_runtime_binding_hash(uint8_t digest[SHA256_DIGEST_SIZE]) {
    return test_hex_to_bytes(g_current_runtime_binding_hash, digest, SHA256_DIGEST_SIZE);
}

int ta_runtime_binding_hash_hex(char *out, size_t out_len) {
    if (out_len < TOKEN_HEX_LEN + 1) return -1;
    memcpy(out, g_current_runtime_binding_hash, TOKEN_HEX_LEN + 1);
    return 0;
}

int ta_compute_execution_binding_runtime_hash(uint8_t digest[SHA256_DIGEST_SIZE]) {
    return test_hex_to_bytes(
        g_current_execution_runtime_binding_hash,
        digest,
        SHA256_DIGEST_SIZE
    );
}

int ta_execution_binding_runtime_hash_hex(char *out, size_t out_len) {
    if (out_len < TOKEN_HEX_LEN + 1) return -1;
    memcpy(out, g_current_execution_runtime_binding_hash, TOKEN_HEX_LEN + 1);
    return 0;
}

const char *runtime_storage_reason_name(RuntimeStorageReason reason) {
    (void)reason;
    return "none";
}

const char *runtime_storage_state_name(RuntimeStorageState state) {
    (void)state;
    return "ready";
}

static void init_fixture(void) {
    static const uint8_t capability_key[32] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    };

    memset(g_runtime_measurement, 0x5A, sizeof(g_runtime_measurement));
    memcpy(g_attest_key, capability_key, sizeof(capability_key));
    assert(
        snprintf(
            g_attest_private_key_path,
            sizeof(g_attest_private_key_path),
            "%s",
            "secure_storage/attest_private.pem"
        ) > 0
    );
    measurement_log_init(&g_measurement_log);
    session_mgr_init(capability_key, sizeof(capability_key));
    execution_proof_store_init(capability_key, sizeof(capability_key));
    g_secure_inference_generation = 7;
    g_runtime_storage_state = STORAGE_READY;
    g_runtime_storage_reason = STORAGE_REASON_NONE;
    g_runtime_persisted_generation = 7;
    g_runtime_witness_generation = 7;
    g_current_runtime_binding_hash = TEST_RUNTIME_BINDING_HASH;
    g_current_execution_runtime_binding_hash = TEST_RUNTIME_BINDING_HASH;
    g_attest_key_loaded = 1;
}

static void cleanup_fixture(void) {
    execution_proof_store_reset();
    session_mgr_reset();
}

static void issue_test_execution_proof(char proof_hex[EXECUTION_PROOF_HEX_LEN + 1]) {
    uint8_t proof[SHA256_DIGEST_SIZE];

    assert(execution_proof_store_issue(
               TEST_EXECUTION_BINDING_JSON,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               NULL,
               proof
           ) == 0);
    ta_bytes_to_hex(proof, sizeof(proof), proof_hex, EXECUTION_PROOF_HEX_LEN + 1);
}

static void issue_execution_proof_for_binding(
    const char *execution_binding_json,
    const char *execution_binding_digest,
    const char *execution_input_hash,
    const ExecutionProofContext *context,
    char proof_hex[EXECUTION_PROOF_HEX_LEN + 1]
) {
    uint8_t proof[SHA256_DIGEST_SIZE];

    assert(execution_proof_store_issue(
               execution_binding_json,
               execution_binding_digest,
               execution_input_hash,
               context,
               proof
           ) == 0);
    ta_bytes_to_hex(proof, sizeof(proof), proof_hex, EXECUTION_PROOF_HEX_LEN + 1);
}

static void issue_test_execution_proof_with_context(
    char proof_hex[EXECUTION_PROOF_HEX_LEN + 1],
    const ExecutionProofContext *context
) {
    issue_execution_proof_for_binding(
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST,
        TEST_EXECUTION_INPUT_HASH,
        context,
        proof_hex
    );
}

static void build_live_execution_binding_for_test(
    ExecutionBindingMode mode,
    ExecutionInputOrigin input_origin,
    uint32_t protected_components,
    uint32_t buffer_epoch,
    char *binding_json,
    size_t binding_json_size,
    char *binding_digest,
    size_t binding_digest_size,
    char *runtime_binding_hash,
    size_t runtime_binding_hash_size
) {
    assert(ta_build_live_execution_binding(
               mode,
               input_origin,
               protected_components,
               buffer_epoch,
               binding_json,
               binding_json_size,
               binding_digest,
               binding_digest_size,
               runtime_binding_hash,
               runtime_binding_hash_size
           ) == 0);
}

static void sha256_hex_of_text(
    const char *value,
    char out_hex[TOKEN_HEX_LEN + 1]
) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    assert(value != NULL);
    sha256((const uint8_t *)value, strlen(value), digest);
    ta_bytes_to_hex(digest, sizeof(digest), out_hex, TOKEN_HEX_LEN + 1);
}

static void build_repeated_phrase(
    char *out,
    size_t out_size,
    const char *segment,
    size_t repeat_count
) {
    size_t offset = 0;

    assert(out != NULL);
    assert(out_size > 0);
    assert(segment != NULL);
    out[0] = '\0';
    for (size_t index = 0; index < repeat_count; index++) {
        int written = snprintf(out + offset, out_size - offset, "%s", segment);

        assert(written > 0);
        assert((size_t)written < out_size - offset);
        offset += (size_t)written;
    }
    if (offset > 0 && out[offset - 1] == ' ') out[offset - 1] = '\0';
}

static void build_test_legacy_action_digest(
    char out_digest[TOKEN_HEX_LEN + 1],
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *decision_binding_digest,
    const char *action_intent_digest,
    const char *egress_intent_digest,
    const char *execution_binding_json,
    const char *execution_binding_digest
) {
    cJSON *payload = NULL;
    cJSON *execution_binding = NULL;
    char *serialized = NULL;

    assert(out_digest != NULL);
    assert(display_hash != NULL);
    assert(runtime_binding_hash != NULL);
    assert(decision_binding_digest != NULL);

    payload = cJSON_CreateObject();
    assert(payload != NULL);
    if (action_intent_digest != NULL) {
        assert(cJSON_AddStringToObject(payload, "action_intent_digest", action_intent_digest) != NULL);
    }
    assert(cJSON_AddStringToObject(payload, "decision_binding_digest", decision_binding_digest) != NULL);
    assert(cJSON_AddStringToObject(payload, "display_hash", display_hash) != NULL);
    if (egress_intent_digest != NULL) {
        assert(cJSON_AddStringToObject(payload, "egress_intent_digest", egress_intent_digest) != NULL);
    }
    if (execution_binding_digest != NULL) {
        assert(cJSON_AddStringToObject(payload, "execution_binding_digest", execution_binding_digest) != NULL);
    }
    assert(cJSON_AddStringToObject(payload, "runtime_binding_hash", runtime_binding_hash) != NULL);
    if (execution_binding_json != NULL) {
        execution_binding = cJSON_Parse(execution_binding_json);
        assert(execution_binding != NULL);
        assert(cJSON_IsObject(execution_binding));
        {
            cJSON *buffer_epoch = cJSON_GetObjectItemCaseSensitive(execution_binding, "buffer_epoch");
            cJSON *encoder_load_epoch = cJSON_GetObjectItemCaseSensitive(execution_binding, "encoder_load_epoch");
            cJSON *encoder_measurement = cJSON_GetObjectItemCaseSensitive(execution_binding, "encoder_measurement");
            cJSON *head_load_epoch = cJSON_GetObjectItemCaseSensitive(execution_binding, "head_load_epoch");
            cJSON *head_measurement = cJSON_GetObjectItemCaseSensitive(execution_binding, "head_measurement");

            if (buffer_epoch != NULL) {
                assert(cJSON_IsNumber(buffer_epoch));
                assert(cJSON_AddNumberToObject(
                           payload,
                           "secure_inference_buffer_epoch",
                           buffer_epoch->valuedouble
                       ) != NULL);
            }
            if (encoder_load_epoch != NULL) {
                assert(cJSON_IsNumber(encoder_load_epoch));
                assert(cJSON_AddNumberToObject(
                           payload,
                           "secure_inference_encoder_load_epoch",
                           encoder_load_epoch->valuedouble
                       ) != NULL);
            }
            if (encoder_measurement != NULL) {
                assert(cJSON_IsString(encoder_measurement));
                assert(cJSON_AddStringToObject(
                           payload,
                           "secure_inference_encoder_measurement",
                           encoder_measurement->valuestring
                       ) != NULL);
            }
            if (head_load_epoch != NULL) {
                assert(cJSON_IsNumber(head_load_epoch));
                assert(cJSON_AddNumberToObject(
                           payload,
                           "secure_inference_head_load_epoch",
                           head_load_epoch->valuedouble
                       ) != NULL);
            }
            if (head_measurement != NULL) {
                assert(cJSON_IsString(head_measurement));
                assert(cJSON_AddStringToObject(
                           payload,
                           "secure_inference_head_measurement",
                           head_measurement->valuestring
                       ) != NULL);
            }
        }
    }

    serialized = cJSON_PrintUnformatted(payload);
    assert(serialized != NULL);
    sha256_hex_of_text(serialized, out_digest);

    free(serialized);
    cJSON_Delete(execution_binding);
    cJSON_Delete(payload);
}

static char *build_legacy_decision_binding_json_for_model(const char *model) {
    cJSON *payload = cJSON_CreateObject();
    char *serialized;

    assert(model != NULL);
    assert(payload != NULL);
    assert(cJSON_AddStringToObject(payload, "model", model) != NULL);
    assert(cJSON_AddStringToObject(
               payload,
               "prompt_sha256",
               "494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e"
           ) != NULL);
    assert(cJSON_AddStringToObject(payload, "risk_source", "rules") != NULL);
    assert(cJSON_AddStringToObject(payload, "route", "redact_forward") != NULL);
    assert(cJSON_AddStringToObject(payload, "target", "llm.generate") != NULL);
    assert(cJSON_AddStringToObject(payload, "trust_level", "public_cloud") != NULL);
    serialized = cJSON_PrintUnformatted(payload);
    cJSON_Delete(payload);
    assert(serialized != NULL);
    return serialized;
}

static void append_test_buffer_event(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id,
    uint32_t runtime_generation,
    uint32_t buffer_epoch,
    uint32_t *event_index_out
) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    char label[64];

    assert(prefix != NULL);
    assert(
        snprintf(label, sizeof(label), "%s_%u", prefix, buffer_id) < (int)sizeof(label)
    );
    sha256((const uint8_t *)label, strlen(label), digest);
    assert(measurement_log_extend_with_metadata(
               &g_measurement_log,
               event_type,
               digest,
               label,
               runtime_generation,
               0,
               buffer_epoch,
               EXECUTION_INPUT_ORIGIN_SHARED_BUFFER) == 0);
    if (event_index_out != NULL) {
        *event_index_out = measurement_log_count(&g_measurement_log) - 1;
    }
}

static void append_test_shared_buffer_lifecycle_events(
    uint32_t buffer_id,
    uint32_t runtime_generation,
    uint32_t bind_buffer_epoch,
    uint32_t zeroize_buffer_epoch,
    ExecutionProofContext *context
) {
    assert(context != NULL);
    memset(context, 0, sizeof(*context));
    context->has_buffer_lifecycle_events = 1;
    append_test_buffer_event(
        MEVT_BUFFER_BIND,
        "bind_buf",
        buffer_id,
        runtime_generation,
        bind_buffer_epoch,
        &context->buffer_bind_event_index
    );
    append_test_buffer_event(
        MEVT_BUFFER_CONSUME,
        "consume_buf",
        buffer_id,
        runtime_generation,
        bind_buffer_epoch,
        &context->buffer_consume_event_index
    );
    append_test_buffer_event(
        MEVT_BUFFER_ZEROIZE,
        "zeroize_buf",
        buffer_id,
        runtime_generation,
        zeroize_buffer_epoch,
        &context->buffer_zeroize_event_index
    );
}

static void add_test_execution_lineage_event(
    cJSON *payload,
    const char *field_name,
    const MeasurementEvent *event,
    const char *event_type_name
) {
    char digest_hex[TOKEN_HEX_LEN + 1];
    cJSON *event_payload = NULL;

    assert(payload != NULL);
    assert(field_name != NULL);
    assert(event != NULL);
    assert(event_type_name != NULL);
    ta_bytes_to_hex(event->digest, sizeof(event->digest), digest_hex, sizeof(digest_hex));
    event_payload = cJSON_CreateObject();
    assert(event_payload != NULL);
    assert(cJSON_AddNumberToObject(event_payload, "buffer_epoch", event->buffer_epoch) != NULL);
    assert(
        cJSON_AddNumberToObject(
            event_payload,
            "component_load_epoch",
            event->component_load_epoch
        ) != NULL
    );
    assert(cJSON_AddStringToObject(event_payload, "digest", digest_hex) != NULL);
    assert(cJSON_AddStringToObject(event_payload, "event_type", event_type_name) != NULL);
    assert(
        cJSON_AddStringToObject(
            event_payload,
            "execution_input_origin",
            "shared_buffer"
        ) != NULL
    );
    assert(cJSON_AddStringToObject(event_payload, "label", event->label) != NULL);
    assert(
        cJSON_AddNumberToObject(
            event_payload,
            "runtime_generation",
            event->runtime_generation
        ) != NULL
    );
    cJSON_AddItemToObject(payload, field_name, event_payload);
}

static void build_test_execution_lineage_digest(
    const ExecutionProofContext *context,
    char out_digest[TOKEN_HEX_LEN + 1]
) {
    cJSON *payload = NULL;
    char *serialized = NULL;
    const MeasurementEvent *bind_event;
    const MeasurementEvent *consume_event;
    const MeasurementEvent *zeroize_event;

    assert(context != NULL);
    assert(context->has_buffer_lifecycle_events);
    bind_event = measurement_log_event(&g_measurement_log, context->buffer_bind_event_index);
    consume_event = measurement_log_event(&g_measurement_log, context->buffer_consume_event_index);
    zeroize_event = measurement_log_event(&g_measurement_log, context->buffer_zeroize_event_index);
    assert(bind_event != NULL);
    assert(consume_event != NULL);
    assert(zeroize_event != NULL);

    payload = cJSON_CreateObject();
    assert(payload != NULL);
    add_test_execution_lineage_event(payload, "buffer_bind", bind_event, "buffer_bind");
    add_test_execution_lineage_event(payload, "buffer_consume", consume_event, "buffer_consume");
    add_test_execution_lineage_event(payload, "buffer_zeroize", zeroize_event, "buffer_zeroize");
    serialized = cJSON_PrintUnformatted(payload);
    assert(serialized != NULL);
    sha256_hex_of_text(serialized, out_digest);
    free(serialized);
    cJSON_Delete(payload);
}

static void build_test_structured_action_digest(
    char out_digest[TOKEN_HEX_LEN + 1],
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *decision_binding_digest,
    const char *action_intent_digest,
    const char *egress_intent_digest,
    const char *intent_adjudication_digest,
    const char *execution_binding_json,
    const char *execution_binding_digest,
    const char *execution_lineage_digest
) {
    cJSON *payload = NULL;
    cJSON *execution_binding = NULL;
    char *serialized = NULL;

    assert(out_digest != NULL);
    assert(display_hash != NULL);
    assert(runtime_binding_hash != NULL);
    assert(decision_binding_digest != NULL);
    assert(action_intent_digest != NULL);
    assert(intent_adjudication_digest != NULL);

    payload = cJSON_CreateObject();
    assert(payload != NULL);
    assert(cJSON_AddStringToObject(payload, "action_intent_digest", action_intent_digest) != NULL);
    assert(cJSON_AddStringToObject(payload, "display_hash", display_hash) != NULL);
    if (egress_intent_digest != NULL) {
        assert(cJSON_AddStringToObject(payload, "egress_intent_digest", egress_intent_digest) != NULL);
    }
    if (execution_binding_digest != NULL) {
        assert(cJSON_AddStringToObject(payload, "execution_binding_digest", execution_binding_digest) != NULL);
    }
    if (execution_lineage_digest != NULL) {
        assert(cJSON_AddStringToObject(payload, "execution_lineage_digest", execution_lineage_digest) != NULL);
    }
    assert(cJSON_AddStringToObject(payload, "decision_binding_digest", decision_binding_digest) != NULL);
    assert(cJSON_AddStringToObject(payload, "intent_adjudication_digest", intent_adjudication_digest) != NULL);
    assert(cJSON_AddStringToObject(payload, "runtime_binding_hash", runtime_binding_hash) != NULL);
    if (execution_binding_json != NULL) {
        execution_binding = cJSON_Parse(execution_binding_json);
        assert(execution_binding != NULL);
        assert(cJSON_IsObject(execution_binding));
        {
            cJSON *buffer_epoch = cJSON_GetObjectItemCaseSensitive(execution_binding, "buffer_epoch");
            cJSON *encoder_load_epoch = cJSON_GetObjectItemCaseSensitive(execution_binding, "encoder_load_epoch");
            cJSON *encoder_measurement = cJSON_GetObjectItemCaseSensitive(execution_binding, "encoder_measurement");
            cJSON *head_load_epoch = cJSON_GetObjectItemCaseSensitive(execution_binding, "head_load_epoch");
            cJSON *head_measurement = cJSON_GetObjectItemCaseSensitive(execution_binding, "head_measurement");

            if (buffer_epoch != NULL) {
                assert(cJSON_IsNumber(buffer_epoch));
                assert(cJSON_AddNumberToObject(
                           payload,
                           "secure_inference_buffer_epoch",
                           buffer_epoch->valuedouble
                       ) != NULL);
            }
            if (encoder_load_epoch != NULL) {
                assert(cJSON_IsNumber(encoder_load_epoch));
                assert(cJSON_AddNumberToObject(
                           payload,
                           "secure_inference_encoder_load_epoch",
                           encoder_load_epoch->valuedouble
                       ) != NULL);
            }
            if (encoder_measurement != NULL) {
                assert(cJSON_IsString(encoder_measurement));
                assert(cJSON_AddStringToObject(
                           payload,
                           "secure_inference_encoder_measurement",
                           encoder_measurement->valuestring
                       ) != NULL);
            }
            if (head_load_epoch != NULL) {
                assert(cJSON_IsNumber(head_load_epoch));
                assert(cJSON_AddNumberToObject(
                           payload,
                           "secure_inference_head_load_epoch",
                           head_load_epoch->valuedouble
                       ) != NULL);
            }
            if (head_measurement != NULL) {
                assert(cJSON_IsString(head_measurement));
                assert(cJSON_AddStringToObject(
                           payload,
                           "secure_inference_head_measurement",
                           head_measurement->valuestring
                       ) != NULL);
            }
        }
    }

    serialized = cJSON_PrintUnformatted(payload);
    assert(serialized != NULL);
    sha256_hex_of_text(serialized, out_digest);

    free(serialized);
    cJSON_Delete(execution_binding);
    cJSON_Delete(payload);
}

static cJSON *read_json_response(
    int fd,
    uint8_t expected_cmd
);

static void open_fill_session(
    int fd,
    int response_fd,
    int index,
    char *session_id_out,
    size_t session_id_out_size,
    char *capability_out,
    size_t capability_out_size
) {
    static const char *action_summary =
        "prepare_external_approval_summary: fill session pool [data_labels: none] -> public_cloud_model (customer-safe draft)";
    static const char *display_hash =
        "8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677";
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1400];
    cJSON *session_json;
    const char *session_id;
    const char *capability;

    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        NULL,
        NULL
    );
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-fill-%d\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               index,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(request));
    assert(handle_open_session(fd, (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    session_json = read_json_response(response_fd, CMD_OPEN_SESSION);
    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;
    assert(session_id != NULL);
    assert(capability != NULL);
    if (session_id_out) {
        assert(snprintf(session_id_out, session_id_out_size, "%s", session_id) > 0);
    }
    if (capability_out) {
        assert(snprintf(capability_out, capability_out_size, "%s", capability) > 0);
    }
    cJSON_Delete(session_json);
}

static cJSON *read_json_response(
    int fd,
    uint8_t expected_cmd
) {
    uint8_t header[TA_HEADER_LEN];
    uint8_t *payload = NULL;
    cJSON *parsed = NULL;
    uint8_t cmd = 0;
    uint32_t payload_len = 0;

    assert(ta_read_exact(fd, header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == expected_cmd);
    payload = malloc(payload_len);
    assert(payload != NULL);
    assert(ta_read_exact(fd, payload, payload_len) == 0);
    assert(payload_len > 1);
    assert(payload[0] == STATUS_OK);
    parsed = cJSON_ParseWithLength((const char *)(payload + 1), payload_len - 1);
    free(payload);
    return parsed;
}

static void test_open_issue_verify_confirmation_contract(void) {
    static const char *action_summary =
        "prepare_external_approval_summary: incident review share package [data_labels: contact_email, customer_impact, internal_incident_notes] -> public_cloud_model (draft customer-safe summary)";
    static const char *display_hash = "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd";
    uint8_t header[TA_HEADER_LEN];
    int sockets[2];
    cJSON *session_json;
    cJSON *issue_json;
    cJSON *verify_json;
    const char *session_id;
    const char *capability;
    const char *token;
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1400];
    char issue_request[1024];
    char verify_request[1200];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    issue_test_execution_proof(execution_proof);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST
    );
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-egress-1\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)request, strlen(request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);

    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;
    assert(session_id != NULL);
    assert(capability != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(session_json, "decision_binding_digest")->valuestring, TEST_DECISION_BINDING_DIGEST) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(session_json, "decision_binding") != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding_digest")->valuestring, TEST_EXECUTION_BINDING_DIGEST) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding") != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(
                      cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding"),
                      "input_origin")->valuestring,
                  "shared_buffer") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(
                      cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding"),
                      "mode")->valuestring,
                  "shared_buffer_inference") == 0);
    assert(cJSON_GetArraySize(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding"),
                   "protected_components"
               )
           ) == 1);
    assert(strcmp(
               cJSON_GetArrayItem(
                   cJSON_GetObjectItemCaseSensitive(
                       cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding"),
                       "protected_components"
                   ),
                   0
               )->valuestring,
               "risk_head"
           ) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(
               cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding"),
               "buffer_epoch")->valueint == 6);

    assert(snprintf(
               issue_request,
               sizeof(issue_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(issue_request));
    assert(handle_issue_confirm(
               sockets[0],
               (const uint8_t *)issue_request,
               (uint32_t)strlen(issue_request)
           ) == 0);

    issue_json = read_json_response(sockets[1], CMD_ISSUE_CONFIRM);
    token = cJSON_GetObjectItemCaseSensitive(issue_json, "token")->valuestring;
    assert(token != NULL);
    assert(strlen(token) == TOKEN_HEX_LEN);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(issue_json, "decision_binding_digest")->valuestring, TEST_DECISION_BINDING_DIGEST) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(issue_json, "decision_binding") != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(issue_json, "execution_binding_digest")->valuestring, TEST_EXECUTION_BINDING_DIGEST) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(issue_json, "execution_binding") != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(
                      cJSON_GetObjectItemCaseSensitive(issue_json, "execution_binding"),
                      "input_origin")->valuestring,
                  "shared_buffer") == 0);
    assert(cJSON_GetArraySize(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(issue_json, "execution_binding"),
                   "protected_components"
               )
           ) == 1);
    assert(strcmp(
               cJSON_GetArrayItem(
                   cJSON_GetObjectItemCaseSensitive(
                       cJSON_GetObjectItemCaseSensitive(issue_json, "execution_binding"),
                       "protected_components"
                   ),
                   0
               )->valuestring,
               "risk_head"
           ) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(
               cJSON_GetObjectItemCaseSensitive(issue_json, "execution_binding"),
               "buffer_epoch")->valueint == 6);

    assert(snprintf(
               verify_request,
               sizeof(verify_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"token\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               token
           ) < (int)sizeof(verify_request));
    assert(handle_verify_confirm(
               sockets[0],
               (const uint8_t *)verify_request,
               (uint32_t)strlen(verify_request)
           ) == 0);

    verify_json = read_json_response(sockets[1], CMD_VERIFY_CONFIRM);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(verify_json, "valid")));

    cJSON_Delete(session_json);
    cJSON_Delete(issue_json);
    cJSON_Delete(verify_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_discard_session_contract(void) {
    int sockets[2];
    char session_id[SESSION_ID_HEX_LEN + 1];
    char capability[TOKEN_HEX_LEN + 1];
    char request[256];
    SecureSession session = {0};
    cJSON *response;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    open_fill_session(
        sockets[0],
        sockets[1],
        1,
        session_id,
        sizeof(session_id),
        capability,
        sizeof(capability)
    );
    assert(session_get(session_id, capability, &session) == 0);
    assert(
        snprintf(
            request,
            sizeof(request),
            "{\"session_id\":\"%s\",\"capability\":\"%s\"}",
            session_id,
            capability
        ) < (int)sizeof(request)
    );
    assert(handle_discard_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    response = read_json_response(sockets[1], CMD_DISCARD_SESSION);
    assert(response != NULL);
    assert(session_get(session_id, capability, &session) == -1);
    cJSON_Delete(response);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_rejects_legacy_action_digest_decision_binding_mismatch(void) {
    static const char *action_summary =
        "llm.generate -> qwen3.5:9b: summarize the outbound approval package";
    static const char *display_hash =
        "4dfd530df7b5a911f1c122f1866d2d8fcf90f4e7d2c7c99d0caa11c294ee8b30";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1400];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        NULL,
        NULL,
        NULL,
        NULL
    );
    action_digest[0] = action_digest[0] == '0' ? '1' : '0';
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-legacy-digest-mismatch\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_accepts_max_budget_decision_binding_model_in_legacy_flow(void) {
    static const char *action_summary =
        "llm.generate -> long-model: summarize the outbound approval package";
    static const char *display_hash =
        "5198261d4724354dc7f4d0162a8f7e1cc4d36f91a17d75455ce49963cf343577";
    int sockets[2];
    cJSON *session_json;
    cJSON *decision_binding;
    char long_model[MAX_MODEL_UTF8_BYTES + 1];
    char decision_binding_json[MAX_DECISION_BINDING_JSON];
    char decision_binding_digest[TOKEN_HEX_LEN + 1];
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1800];

    memset(long_model, 'm', sizeof(long_model) - 1);
    long_model[sizeof(long_model) - 1] = '\0';
    assert(snprintf(
               decision_binding_json,
               sizeof(decision_binding_json),
               "{\"model\":\"%s\",\"prompt_sha256\":\"494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e\","
               "\"risk_source\":\"rules\",\"route\":\"redact_forward\",\"target\":\"llm.generate\",\"trust_level\":\"public_cloud\"}",
               long_model
           ) < (int)sizeof(decision_binding_json));
    assert(strlen(decision_binding_json) + 1 <= MAX_DECISION_BINDING_JSON);
    sha256_hex_of_text(decision_binding_json, decision_binding_digest);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        decision_binding_digest,
        NULL,
        NULL,
        NULL,
        NULL
    );

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-legacy-long-model\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"decision_binding\":%s,\"decision_binding_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               decision_binding_json,
               decision_binding_digest
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    decision_binding = cJSON_GetObjectItemCaseSensitive(session_json, "decision_binding");
    assert(decision_binding != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(decision_binding, "model")->valuestring, long_model) == 0);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(session_json, "decision_binding_digest")->valuestring,
               decision_binding_digest
           ) == 0);

    cJSON_Delete(session_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_rejects_overbudget_decision_binding_model_in_legacy_flow(void) {
    static const char *action_summary =
        "llm.generate -> oversized-model: summarize the outbound approval package";
    static const char *display_hash =
        "a9e69bfc3c3f65e8304416bd9e57194f5ff38e2458b1a469248c6b2c3158fda5";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char oversized_model[MAX_MODEL_UTF8_BYTES + 2];
    char decision_binding_json[MAX_DECISION_BINDING_JSON];
    char decision_binding_digest[TOKEN_HEX_LEN + 1];
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1800];

    memset(oversized_model, 'x', sizeof(oversized_model) - 1);
    oversized_model[sizeof(oversized_model) - 1] = '\0';
    assert(snprintf(
               decision_binding_json,
               sizeof(decision_binding_json),
               "{\"model\":\"%s\",\"prompt_sha256\":\"494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e\","
               "\"risk_source\":\"rules\",\"route\":\"redact_forward\",\"target\":\"llm.generate\",\"trust_level\":\"public_cloud\"}",
               oversized_model
           ) < (int)sizeof(decision_binding_json));
    assert(strlen(decision_binding_json) + 1 <= MAX_DECISION_BINDING_JSON);
    sha256_hex_of_text(decision_binding_json, decision_binding_digest);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        decision_binding_digest,
        NULL,
        NULL,
        NULL,
        NULL
    );

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-legacy-oversized-model-budget\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"decision_binding\":%s,\"decision_binding_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               decision_binding_json,
               decision_binding_digest
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_rejects_canonical_overbudget_decision_binding_model_in_legacy_flow(void) {
    static const char *action_summary =
        "llm.generate -> escaped-model: summarize the outbound approval package";
    static const char *display_hash =
        "6c581cf4d5f20d5fa9d52334e1123f04f6d7f84f33caf8a1138ef5550d94d5d1";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char escaped_model[MAX_MODEL_UTF8_BYTES + 1];
    char *decision_binding_json = NULL;
    char decision_binding_digest[TOKEN_HEX_LEN + 1];
    char action_digest[TOKEN_HEX_LEN + 1];
    char *request = NULL;
    int request_len;

    memset(escaped_model, '"', sizeof(escaped_model) - 1);
    escaped_model[sizeof(escaped_model) - 1] = '\0';
    decision_binding_json = build_legacy_decision_binding_json_for_model(escaped_model);
    assert(strlen(escaped_model) == MAX_MODEL_UTF8_BYTES);
    assert(strlen(decision_binding_json) + 1 > MAX_DECISION_BINDING_JSON);
    sha256_hex_of_text(decision_binding_json, decision_binding_digest);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        decision_binding_digest,
        NULL,
        NULL,
        NULL,
        NULL
    );
    request_len = snprintf(
        NULL,
        0,
        "{\"request_id\":\"req-legacy-canonical-overbudget-model\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
        "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
        "\"runtime_binding_hash\":\"%s\",\"decision_binding\":%s,\"decision_binding_digest\":\"%s\"}",
        action_digest,
        action_summary,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        decision_binding_json,
        decision_binding_digest
    );
    assert(request_len > 0);
    request = malloc((size_t)request_len + 1);
    assert(request != NULL);
    assert(snprintf(
               request,
               (size_t)request_len + 1,
               "{\"request_id\":\"req-legacy-canonical-overbudget-model\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"decision_binding\":%s,\"decision_binding_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               decision_binding_json,
               decision_binding_digest
           ) == request_len);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    free(request);
    free(decision_binding_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_rejects_oversized_decision_binding_json(void) {
    static const char *action_summary =
        "llm.generate -> oversized-model: summarize the outbound approval package";
    static const char *display_hash =
        "c10e15db42cf3d63c2569d6bcb9f018f2962147ee2ca680f40cb17da66eba268";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char oversized_model[430];
    char *decision_binding_json = NULL;
    size_t decision_binding_json_size;
    char decision_binding_digest[TOKEN_HEX_LEN + 1];
    char action_digest[TOKEN_HEX_LEN + 1];
    char *request = NULL;
    int request_len;

    memset(oversized_model, 'x', sizeof(oversized_model) - 1);
    oversized_model[sizeof(oversized_model) - 1] = '\0';
    decision_binding_json_size = (size_t)snprintf(
        NULL,
        0,
        "{\"model\":\"%s\",\"prompt_sha256\":\"494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e\","
        "\"risk_source\":\"rules\",\"route\":\"redact_forward\",\"target\":\"llm.generate\",\"trust_level\":\"public_cloud\"}",
        oversized_model
    ) + 1;
    decision_binding_json = malloc(decision_binding_json_size);
    assert(decision_binding_json != NULL);
    assert(snprintf(
               decision_binding_json,
               decision_binding_json_size,
               "{\"model\":\"%s\",\"prompt_sha256\":\"494c10cef91da137075a160a7e56ec03d3ea19a625237e8b5086ceff76d7512e\","
               "\"risk_source\":\"rules\",\"route\":\"redact_forward\",\"target\":\"llm.generate\",\"trust_level\":\"public_cloud\"}",
               oversized_model
           ) == (int)decision_binding_json_size - 1);
    assert(strlen(decision_binding_json) + 1 > MAX_DECISION_BINDING_JSON);
    sha256_hex_of_text(decision_binding_json, decision_binding_digest);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        decision_binding_digest,
        NULL,
        NULL,
        NULL,
        NULL
    );
    request_len = snprintf(
        NULL,
        0,
        "{\"request_id\":\"req-legacy-oversized-model\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
        "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
        "\"runtime_binding_hash\":\"%s\",\"decision_binding\":%s,\"decision_binding_digest\":\"%s\"}",
        action_digest,
        action_summary,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        decision_binding_json,
        decision_binding_digest
    );
    assert(request_len > 0);
    request = malloc((size_t)request_len + 1);
    assert(request != NULL);
    assert(snprintf(
               request,
               (size_t)request_len + 1,
               "{\"request_id\":\"req-legacy-oversized-model\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"decision_binding\":%s,\"decision_binding_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               decision_binding_json,
               decision_binding_digest
           ) == request_len);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    free(request);
    free(decision_binding_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_structured_open_session_returns_ta_issued_confirmation_material(void) {
    static const char *expected_summary =
        "prepare_external_approval_summary: incident review share package [data_labels: contact_email, customer_impact, internal_incident_notes] -> public_cloud_model (draft customer-safe summary)";
    uint8_t header[TA_HEADER_LEN];
    int sockets[2];
    char expected_execution_lineage_digest[TOKEN_HEX_LEN + 1];
    char expected_action_digest[TOKEN_HEX_LEN + 1];
    cJSON *session_json;
    cJSON *derive_json;
    cJSON *issue_json;
    cJSON *verify_json;
    const char *session_id;
    const char *capability;
    const char *token;
    const char *action_digest;
    const char *action_summary;
    const char *display_hash;
    char derive_execution_proof[EXECUTION_PROOF_HEX_LEN + 1];
    char open_request[2200];
    char derive_request[2000];
    char issue_request[1600];
    char verify_request[1800];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];
    ExecutionProofContext proof_context = {0};

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    append_test_shared_buffer_lifecycle_events(41, 7, 5, 6, &proof_context);
    build_test_execution_lineage_digest(&proof_context, expected_execution_lineage_digest);
    issue_test_execution_proof_with_context(execution_proof, &proof_context);
    assert(snprintf(
               open_request,
               sizeof(open_request),
               "{\"request_id\":\"req-structured-1\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               TEST_RUNTIME_BINDING_HASH,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(open_request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(open_request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)open_request, strlen(open_request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);

    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;
    action_digest = cJSON_GetObjectItemCaseSensitive(session_json, "action_digest")->valuestring;
    action_summary = cJSON_GetObjectItemCaseSensitive(session_json, "action_summary")->valuestring;
    display_hash = cJSON_GetObjectItemCaseSensitive(session_json, "display_hash")->valuestring;
    assert(session_id != NULL);
    assert(capability != NULL);
    assert(action_digest != NULL);
    assert(action_summary != NULL);
    assert(display_hash != NULL);
    assert(strcmp(action_summary, expected_summary) == 0);
    assert(strlen(action_digest) == TOKEN_HEX_LEN);
    assert(strlen(display_hash) == TOKEN_HEX_LEN);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(session_json, "decision_binding_digest")->valuestring, TEST_DECISION_BINDING_DIGEST) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(session_json, "decision_binding") != NULL);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "action_intent_summary")->valuestring,
               expected_summary) == 0);
    assert(strlen(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "action_intent_digest")->valuestring) == TOKEN_HEX_LEN);
    assert(strlen(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "egress_intent_digest")->valuestring) == TOKEN_HEX_LEN);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding_digest")->valuestring, TEST_EXECUTION_BINDING_DIGEST) == 0);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(session_json, "execution_lineage_digest")->valuestring,
               expected_execution_lineage_digest
           ) == 0);
    build_test_structured_action_digest(
        expected_action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        cJSON_GetObjectItemCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
            "action_intent_digest"
        )->valuestring,
        cJSON_GetObjectItemCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
            "egress_intent_digest"
        )->valuestring,
        cJSON_GetObjectItemCaseSensitive(session_json, "intent_adjudication_digest")->valuestring,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST,
        expected_execution_lineage_digest
    );
    assert(strcmp(action_digest, expected_action_digest) == 0);

    issue_test_execution_proof_with_context(derive_execution_proof, &proof_context);
    assert(snprintf(
               derive_request,
               sizeof(derive_request),
               "{\"target\":\"llm.generate\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\","
               "\"execution_binding_digest\":\"%s\",\"execution_input_hash\":\"%s\","
               "\"execution_proof\":\"%s\",\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               TEST_RUNTIME_BINDING_HASH,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               derive_execution_proof
           ) < (int)sizeof(derive_request));
    assert(handle_derive_confirmation_material(
               sockets[0],
               (const uint8_t *)derive_request,
               (uint32_t)strlen(derive_request)
           ) == 0);
    derive_json = read_json_response(sockets[1], CMD_DERIVE_CONFIRMATION_MATERIAL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(derive_json, "action_digest")->valuestring, action_digest) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(derive_json, "action_summary")->valuestring, action_summary) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(derive_json, "display_hash")->valuestring, display_hash) == 0);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(derive_json, "execution_lineage_digest")->valuestring,
               expected_execution_lineage_digest
           ) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(derive_json, "decision_binding_digest")->valuestring, TEST_DECISION_BINDING_DIGEST) == 0);
    assert(cJSON_GetObjectItemCaseSensitive(derive_json, "decision_binding") != NULL);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(derive_json, "intent_binding"),
                   "action_intent_digest")->valuestring,
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "action_intent_digest")->valuestring) == 0);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(derive_json, "intent_binding"),
                   "egress_intent_digest")->valuestring,
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "egress_intent_digest")->valuestring) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(derive_json, "execution_binding_digest")->valuestring, TEST_EXECUTION_BINDING_DIGEST) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(
                      cJSON_GetObjectItemCaseSensitive(derive_json, "execution_binding"),
                      "input_origin")->valuestring,
                  "shared_buffer") == 0);
    assert(cJSON_GetArraySize(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(derive_json, "execution_binding"),
                   "protected_components"
               )
           ) == 1);
    assert(strcmp(
               cJSON_GetArrayItem(
                   cJSON_GetObjectItemCaseSensitive(
                       cJSON_GetObjectItemCaseSensitive(derive_json, "execution_binding"),
                       "protected_components"
                   ),
                   0
               )->valuestring,
               "risk_head"
           ) == 0);

    assert(snprintf(
               issue_request,
               sizeof(issue_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "action_intent_digest")->valuestring,
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "egress_intent_digest")->valuestring
           ) < (int)sizeof(issue_request));
    assert(handle_issue_confirm(
               sockets[0],
               (const uint8_t *)issue_request,
               (uint32_t)strlen(issue_request)
           ) == 0);
    issue_json = read_json_response(sockets[1], CMD_ISSUE_CONFIRM);
    token = cJSON_GetObjectItemCaseSensitive(issue_json, "token")->valuestring;
    assert(token != NULL);
    assert(cJSON_GetObjectItemCaseSensitive(issue_json, "intent_adjudication") != NULL);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(issue_json, "intent_adjudication_digest")->valuestring,
               cJSON_GetObjectItemCaseSensitive(session_json, "intent_adjudication_digest")->valuestring
           ) == 0);

    assert(snprintf(
               verify_request,
               sizeof(verify_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"token\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "action_intent_digest")->valuestring,
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding"),
                   "egress_intent_digest")->valuestring,
               token
           ) < (int)sizeof(verify_request));
    assert(handle_verify_confirm(
               sockets[0],
               (const uint8_t *)verify_request,
               (uint32_t)strlen(verify_request)
           ) == 0);
    verify_json = read_json_response(sockets[1], CMD_VERIFY_CONFIRM);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(verify_json, "valid")));

    cJSON_Delete(session_json);
    cJSON_Delete(derive_json);
    cJSON_Delete(issue_json);
    cJSON_Delete(verify_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_structured_open_session_accepts_long_intent_adjudication_payload(void) {
    int sockets[2];
    cJSON *session_json;
    cJSON *issue_json;
    cJSON *intent_binding;
    cJSON *intent_adjudication;
    char expected_execution_lineage_digest[TOKEN_HEX_LEN + 1];
    char expected_action_digest[TOKEN_HEX_LEN + 1];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];
    char long_subject[640];
    char long_purpose[384];
    char *serialized_intent_adjudication = NULL;
    char *open_request = NULL;
    char *issue_request = NULL;
    int open_request_len;
    int issue_request_len;
    const char *session_id;
    const char *capability;
    const char *action_digest;
    const char *action_summary;
    const char *display_hash;
    ExecutionProofContext proof_context = {0};

    build_repeated_phrase(
        long_subject,
        sizeof(long_subject),
        "incident review share package ",
        20
    );
    build_repeated_phrase(
        long_purpose,
        sizeof(long_purpose),
        "draft customer-safe summary ",
        12
    );

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    append_test_shared_buffer_lifecycle_events(41, 7, 5, 6, &proof_context);
    build_test_execution_lineage_digest(&proof_context, expected_execution_lineage_digest);
    issue_test_execution_proof_with_context(execution_proof, &proof_context);

    open_request_len = snprintf(
        NULL,
        0,
        "{\"request_id\":\"req-structured-long-intent\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
        TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
        "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
        "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\","
        "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
        "\"subject\":\"%s\","
        "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
        "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"%s\","
        "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
        TEST_DECISION_BINDING_DIGEST,
        TEST_RUNTIME_BINDING_HASH,
        TEST_EXECUTION_BINDING_DIGEST,
        TEST_EXECUTION_INPUT_HASH,
        execution_proof,
        long_subject,
        long_purpose
    );
    assert(open_request_len > 0);
    open_request = malloc((size_t)open_request_len + 1);
    assert(open_request != NULL);
    assert(snprintf(
               open_request,
               (size_t)open_request_len + 1,
               "{\"request_id\":\"req-structured-long-intent\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"%s\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"%s\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               TEST_RUNTIME_BINDING_HASH,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof,
               long_subject,
               long_purpose
           ) == open_request_len);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);

    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;
    action_digest = cJSON_GetObjectItemCaseSensitive(session_json, "action_digest")->valuestring;
    action_summary = cJSON_GetObjectItemCaseSensitive(session_json, "action_summary")->valuestring;
    display_hash = cJSON_GetObjectItemCaseSensitive(session_json, "display_hash")->valuestring;
    intent_binding = cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding");
    intent_adjudication = cJSON_GetObjectItemCaseSensitive(session_json, "intent_adjudication");
    assert(session_id != NULL);
    assert(capability != NULL);
    assert(action_digest != NULL);
    assert(action_summary != NULL);
    assert(display_hash != NULL);
    assert(intent_binding != NULL);
    assert(intent_adjudication != NULL);
    assert(strlen(action_summary) <= MAX_CONFIRMATION_SUMMARY - 1);
    assert(strstr(action_summary, "prepare_external_approval_summary: ") == action_summary);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(intent_adjudication, "subject")->valuestring,
               long_subject
           ) == 0);
    serialized_intent_adjudication = cJSON_PrintUnformatted(intent_adjudication);
    assert(serialized_intent_adjudication != NULL);
    assert(strlen(serialized_intent_adjudication) + 1 > 512);
    free(serialized_intent_adjudication);
    serialized_intent_adjudication = NULL;

    build_test_structured_action_digest(
        expected_action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        cJSON_GetObjectItemCaseSensitive(intent_binding, "action_intent_digest")->valuestring,
        cJSON_GetObjectItemCaseSensitive(intent_binding, "egress_intent_digest")->valuestring,
        cJSON_GetObjectItemCaseSensitive(session_json, "intent_adjudication_digest")->valuestring,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST,
        expected_execution_lineage_digest
    );
    assert(strcmp(action_digest, expected_action_digest) == 0);

    issue_request_len = snprintf(
        NULL,
        0,
        "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
        "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
        "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
        "\"egress_intent_digest\":\"%s\"}",
        session_id,
        capability,
        action_digest,
        action_summary,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        cJSON_GetObjectItemCaseSensitive(intent_binding, "action_intent_digest")->valuestring,
        cJSON_GetObjectItemCaseSensitive(intent_binding, "egress_intent_digest")->valuestring
    );
    assert(issue_request_len > 0);
    issue_request = malloc((size_t)issue_request_len + 1);
    assert(issue_request != NULL);
    assert(snprintf(
               issue_request,
               (size_t)issue_request_len + 1,
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               cJSON_GetObjectItemCaseSensitive(intent_binding, "action_intent_digest")->valuestring,
               cJSON_GetObjectItemCaseSensitive(intent_binding, "egress_intent_digest")->valuestring
           ) == issue_request_len);
    assert(handle_issue_confirm(
               sockets[0],
               (const uint8_t *)issue_request,
               (uint32_t)strlen(issue_request)
           ) == 0);

    issue_json = read_json_response(sockets[1], CMD_ISSUE_CONFIRM);
    assert(cJSON_GetObjectItemCaseSensitive(issue_json, "intent_adjudication") != NULL);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(
                   cJSON_GetObjectItemCaseSensitive(issue_json, "intent_adjudication"),
                   "subject"
               )->valuestring,
               long_subject
           ) == 0);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(issue_json, "intent_adjudication_digest")->valuestring,
               cJSON_GetObjectItemCaseSensitive(session_json, "intent_adjudication_digest")->valuestring
           ) == 0);

    free(open_request);
    free(issue_request);
    cJSON_Delete(session_json);
    cJSON_Delete(issue_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_structured_shared_buffer_open_session_requires_execution_lineage_context(void) {
    uint8_t header[TA_HEADER_LEN];
    uint32_t payload_len = 0;
    uint8_t cmd = 0;
    int sockets[2];
    uint8_t status = STATUS_OK;
    char open_request[2200];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    issue_test_execution_proof(execution_proof);
    assert(snprintf(
               open_request,
               sizeof(open_request),
               "{\"request_id\":\"req-structured-missing-lineage\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               TEST_RUNTIME_BINDING_HASH,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(open_request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(open_request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)open_request, strlen(open_request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], &status, sizeof(status)) == 0);
    assert(status == STATUS_ERROR);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_attest_quote_includes_runtime_binding_hash_and_storage_snapshot(void) {
    uint8_t nonce[NONCE_LEN];
    int sockets[2];
    cJSON *quote_json;

    memset(nonce, 0x42, sizeof(nonce));
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_attest(sockets[0], nonce, sizeof(nonce)) == 0);

    quote_json = read_json_response(sockets[1], CMD_ATTEST);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(quote_json, "measurement")->valuestring, "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(quote_json, "secure_inference_generation")->valueint == 7);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(quote_json, "runtime_binding_hash")->valuestring, TEST_RUNTIME_BINDING_HASH) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(quote_json, "storage_state")->valuestring, "ready") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(quote_json, "storage_reason")->valuestring, "none") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(quote_json, "persisted_generation")->valueint == 7);
    assert(cJSON_GetObjectItemCaseSensitive(quote_json, "witness_generation")->valueint == 7);
    assert(strlen(cJSON_GetObjectItemCaseSensitive(quote_json, "signature")->valuestring) == 128);

    cJSON_Delete(quote_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_verify_rejects_runtime_binding_hash_mismatch(void) {
    static const char *action_summary =
        "prepare_external_approval_summary: incident review share package [data_labels: contact_email, customer_impact, internal_incident_notes] -> public_cloud_model (draft customer-safe summary)";
    static const char *display_hash = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    int sockets[2];
    cJSON *session_json;
    cJSON *issue_json;
    cJSON *verify_json;
    const char *session_id;
    const char *capability;
    const char *token;
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1400];
    char issue_request[1024];
    char verify_request[1200];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        NULL,
        NULL
    );
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-egress-2\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;

    assert(snprintf(
               issue_request,
               sizeof(issue_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(issue_request));
    assert(handle_issue_confirm(
               sockets[0],
               (const uint8_t *)issue_request,
               (uint32_t)strlen(issue_request)
           ) == 0);
    issue_json = read_json_response(sockets[1], CMD_ISSUE_CONFIRM);
    token = cJSON_GetObjectItemCaseSensitive(issue_json, "token")->valuestring;

    assert(snprintf(
               verify_request,
               sizeof(verify_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"token\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               token
           ) < (int)sizeof(verify_request));
    assert(handle_verify_confirm(
               sockets[0],
               (const uint8_t *)verify_request,
               (uint32_t)strlen(verify_request)
           ) == 0);
    verify_json = read_json_response(sockets[1], CMD_VERIFY_CONFIRM);
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(verify_json, "valid")));

    cJSON_Delete(session_json);
    cJSON_Delete(issue_json);
    cJSON_Delete(verify_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_rejects_execution_binding_digest_mismatch(void) {
    static const char *action_digest =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char *action_summary =
        "prepare_external_approval_summary: execution binding mismatch [data_labels: contact_email] -> public_cloud_model (customer-safe draft)";
    static const char *display_hash =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char request[1800];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    issue_test_execution_proof(execution_proof);
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-egress-digest\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_bad_execution_proof_does_not_exhaust_session_slots(void) {
    static const char *action_summary =
        "prepare_external_approval_summary: bad proof does not leak session slots [data_labels: none] -> public_cloud_model (customer-safe draft)";
    static const char *display_hash =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char action_digest[TOKEN_HEX_LEN + 1];
    char bad_request[1800];
    char good_request[1800];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];
    cJSON *session_json;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    issue_test_execution_proof(execution_proof);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST
    );
    assert(snprintf(
               bad_request,
               sizeof(bad_request),
               "{\"request_id\":\"req-egress-proof-bad\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               TEST_EXECUTION_BINDING_DIGEST,
               "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211",
               execution_proof
           ) < (int)sizeof(bad_request));
    for (int attempt = 0; attempt < MAX_SESSIONS; attempt++) {
        assert(handle_open_session(sockets[0], (const uint8_t *)bad_request, (uint32_t)strlen(bad_request)) == 0);
        assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
        assert(ta_parse_header(header, &cmd, &payload_len) == 0);
        assert(cmd == CMD_OPEN_SESSION);
        assert(payload_len == 1);
        assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
        assert(payload[0] == STATUS_ERROR);
    }

    assert(snprintf(
               good_request,
               sizeof(good_request),
               "{\"request_id\":\"req-egress-proof-good\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(good_request));
    assert(handle_open_session(sockets[0], (const uint8_t *)good_request, (uint32_t)strlen(good_request)) == 0);
    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    assert(cJSON_GetObjectItemCaseSensitive(session_json, "session_id") != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding_digest")->valuestring, TEST_EXECUTION_BINDING_DIGEST) == 0);

    cJSON_Delete(session_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void assert_issue_and_verify_structured_session(
    int fd,
    int response_fd,
    const char *session_id,
    const char *capability,
    const char *action_digest,
    const char *action_summary,
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *action_intent_digest,
    const char *egress_intent_digest
) {
    char issue_request[1400];
    char verify_request[1500];
    cJSON *issue_json;
    cJSON *verify_json;
    const char *token;

    assert(snprintf(
               issue_request,
               sizeof(issue_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               runtime_binding_hash,
               action_intent_digest,
               egress_intent_digest
           ) < (int)sizeof(issue_request));
    assert(handle_issue_confirm(fd, (const uint8_t *)issue_request, (uint32_t)strlen(issue_request)) == 0);
    issue_json = read_json_response(response_fd, CMD_ISSUE_CONFIRM);
    token = cJSON_GetObjectItemCaseSensitive(issue_json, "token")->valuestring;
    assert(token != NULL);

    assert(snprintf(
               verify_request,
               sizeof(verify_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"token\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               runtime_binding_hash,
               action_intent_digest,
               egress_intent_digest,
               token
           ) < (int)sizeof(verify_request));
    assert(handle_verify_confirm(fd, (const uint8_t *)verify_request, (uint32_t)strlen(verify_request)) == 0);
    verify_json = read_json_response(response_fd, CMD_VERIFY_CONFIRM);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(verify_json, "valid")));

    cJSON_Delete(issue_json);
    cJSON_Delete(verify_json);
}

static void test_structured_shared_buffer_open_session_preserves_global_measurement_state(void) {
    uint8_t header[TA_HEADER_LEN];
    int sockets[2];
    char open_request[2200];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];
    char expected_execution_lineage_digest[TOKEN_HEX_LEN + 1];
    char expected_action_digest[TOKEN_HEX_LEN + 1];
    char measurement_before_hex[TOKEN_HEX_LEN + 1];
    cJSON *session_json;
    const cJSON *execution_binding_json;
    const cJSON *intent_binding_json;
    const char *session_id;
    const char *capability;
    const char *action_digest;
    const char *action_summary;
    const char *display_hash;
    const char *runtime_binding_hash;
    const char *action_intent_digest;
    const char *egress_intent_digest;
    ExecutionProofContext proof_context = {0};

    append_test_shared_buffer_lifecycle_events(41, 7, 5, 6, &proof_context);
    build_test_execution_lineage_digest(&proof_context, expected_execution_lineage_digest);
    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);
    ta_bytes_to_hex(g_runtime_measurement, sizeof(g_runtime_measurement), measurement_before_hex, sizeof(measurement_before_hex));
    issue_test_execution_proof_with_context(execution_proof, &proof_context);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(snprintf(
               open_request,
               sizeof(open_request),
               "{\"request_id\":\"req-structured-shared-buffer\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               TEST_RUNTIME_BINDING_HASH,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(open_request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(open_request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)open_request, strlen(open_request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);

    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    execution_binding_json = cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding");
    intent_binding_json = cJSON_GetObjectItemCaseSensitive(session_json, "intent_binding");
    assert(measurement_log_count(&g_measurement_log) == 3);
    assert(measurement_log_event(&g_measurement_log, 3) == NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(session_json, "measurement")->valuestring, measurement_before_hex) == 0);
    runtime_binding_hash = cJSON_GetObjectItemCaseSensitive(session_json, "runtime_binding_hash")->valuestring;
    assert(strcmp(runtime_binding_hash, TEST_RUNTIME_BINDING_HASH) == 0);
    assert(execution_binding_json != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(execution_binding_json, "mode")->valuestring, "shared_buffer_inference") == 0);
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(execution_binding_json, "runtime_binding_hash")->valuestring,
               TEST_RUNTIME_BINDING_HASH
           ) == 0);

    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;
    action_digest = cJSON_GetObjectItemCaseSensitive(session_json, "action_digest")->valuestring;
    action_summary = cJSON_GetObjectItemCaseSensitive(session_json, "action_summary")->valuestring;
    display_hash = cJSON_GetObjectItemCaseSensitive(session_json, "display_hash")->valuestring;
    action_intent_digest = cJSON_GetObjectItemCaseSensitive(intent_binding_json, "action_intent_digest")->valuestring;
    egress_intent_digest = cJSON_GetObjectItemCaseSensitive(intent_binding_json, "egress_intent_digest")->valuestring;
    assert(strcmp(
               cJSON_GetObjectItemCaseSensitive(session_json, "execution_lineage_digest")->valuestring,
               expected_execution_lineage_digest
           ) == 0);
    build_test_structured_action_digest(
        expected_action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        action_intent_digest,
        egress_intent_digest,
        cJSON_GetObjectItemCaseSensitive(session_json, "intent_adjudication_digest")->valuestring,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST,
        expected_execution_lineage_digest
    );
    assert(strcmp(action_digest, expected_action_digest) == 0);
    assert_issue_and_verify_structured_session(
        sockets[0],
        sockets[1],
        session_id,
        capability,
        action_digest,
        action_summary,
        display_hash,
        runtime_binding_hash,
        action_intent_digest,
        egress_intent_digest
    );

    cJSON_Delete(session_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_second_structured_prompt_challenge_keeps_first_pending_session_valid(void) {
    uint8_t header[TA_HEADER_LEN];
    int sockets[2];
    char prompt_execution_binding_json[MAX_EXECUTION_BINDING_JSON];
    char prompt_execution_binding_digest[TOKEN_HEX_LEN + 1];
    char prompt_runtime_binding_hash[TOKEN_HEX_LEN + 1];
    char execution_proof_one[EXECUTION_PROOF_HEX_LEN + 1];
    char execution_proof_two[EXECUTION_PROOF_HEX_LEN + 1];
    char measurement_before_hex[TOKEN_HEX_LEN + 1];
    char open_request[2200];
    cJSON *first_session_json;
    cJSON *second_session_json;
    const cJSON *first_intent_binding_json;
    const cJSON *first_execution_binding_json;
    const char *session_id;
    const char *capability;
    const char *action_digest;
    const char *action_summary;
    const char *display_hash;
    const char *runtime_binding_hash;
    const char *action_intent_digest;
    const char *egress_intent_digest;

    ta_bytes_to_hex(g_runtime_measurement, sizeof(g_runtime_measurement), measurement_before_hex, sizeof(measurement_before_hex));
    build_live_execution_binding_for_test(
        EXECUTION_BINDING_MODE_PROMPT_INFERENCE,
        EXECUTION_INPUT_ORIGIN_PROMPT,
        EXECUTION_BINDING_COMPONENT_RISK_ENCODER | EXECUTION_BINDING_COMPONENT_RISK_HEAD,
        0,
        prompt_execution_binding_json,
        sizeof(prompt_execution_binding_json),
        prompt_execution_binding_digest,
        sizeof(prompt_execution_binding_digest),
        prompt_runtime_binding_hash,
        sizeof(prompt_runtime_binding_hash)
    );
    issue_execution_proof_for_binding(
        prompt_execution_binding_json,
        prompt_execution_binding_digest,
        TEST_PROMPT_EXECUTION_INPUT_HASH,
        NULL,
        execution_proof_one
    );
    issue_execution_proof_for_binding(
        prompt_execution_binding_json,
        prompt_execution_binding_digest,
        TEST_PROMPT_EXECUTION_INPUT_HASH,
        NULL,
        execution_proof_two
    );

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(snprintf(
               open_request,
               sizeof(open_request),
               "{\"request_id\":\"req-structured-prompt-1\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               prompt_runtime_binding_hash,
               prompt_execution_binding_digest,
               TEST_PROMPT_EXECUTION_INPUT_HASH,
               execution_proof_one
           ) < (int)sizeof(open_request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(open_request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)open_request, strlen(open_request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);
    first_session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);

    assert(snprintf(
               open_request,
               sizeof(open_request),
               "{\"request_id\":\"req-structured-prompt-2\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               prompt_runtime_binding_hash,
               prompt_execution_binding_digest,
               TEST_PROMPT_EXECUTION_INPUT_HASH,
               execution_proof_two
           ) < (int)sizeof(open_request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(open_request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)open_request, strlen(open_request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);
    second_session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);

    assert(measurement_log_count(&g_measurement_log) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(first_session_json, "measurement")->valuestring, measurement_before_hex) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(second_session_json, "measurement")->valuestring, measurement_before_hex) == 0);
    first_execution_binding_json = cJSON_GetObjectItemCaseSensitive(first_session_json, "execution_binding");
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(first_execution_binding_json, "mode")->valuestring, "prompt_inference") == 0);

    first_intent_binding_json = cJSON_GetObjectItemCaseSensitive(first_session_json, "intent_binding");
    session_id = cJSON_GetObjectItemCaseSensitive(first_session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(first_session_json, "capability")->valuestring;
    action_digest = cJSON_GetObjectItemCaseSensitive(first_session_json, "action_digest")->valuestring;
    action_summary = cJSON_GetObjectItemCaseSensitive(first_session_json, "action_summary")->valuestring;
    display_hash = cJSON_GetObjectItemCaseSensitive(first_session_json, "display_hash")->valuestring;
    runtime_binding_hash = cJSON_GetObjectItemCaseSensitive(first_session_json, "runtime_binding_hash")->valuestring;
    action_intent_digest = cJSON_GetObjectItemCaseSensitive(first_intent_binding_json, "action_intent_digest")->valuestring;
    egress_intent_digest = cJSON_GetObjectItemCaseSensitive(first_intent_binding_json, "egress_intent_digest")->valuestring;
    assert_issue_and_verify_structured_session(
        sockets[0],
        sockets[1],
        session_id,
        capability,
        action_digest,
        action_summary,
        display_hash,
        runtime_binding_hash,
        action_intent_digest,
        egress_intent_digest
    );

    cJSON_Delete(first_session_json);
    cJSON_Delete(second_session_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_second_structured_approval_challenge_keeps_first_pending_session_valid(void) {
    uint8_t header[TA_HEADER_LEN];
    int sockets[2];
    char approval_execution_binding_json[MAX_EXECUTION_BINDING_JSON];
    char approval_execution_binding_digest[TOKEN_HEX_LEN + 1];
    char approval_runtime_binding_hash[TOKEN_HEX_LEN + 1];
    char measurement_before_hex[TOKEN_HEX_LEN + 1];
    char open_request[2200];
    cJSON *first_session_json;
    cJSON *second_session_json;
    const cJSON *first_intent_binding_json;
    const cJSON *first_execution_binding_json;
    const char *session_id;
    const char *capability;
    const char *action_digest;
    const char *action_summary;
    const char *display_hash;
    const char *runtime_binding_hash;
    const char *action_intent_digest;
    const char *egress_intent_digest;

    ta_bytes_to_hex(g_runtime_measurement, sizeof(g_runtime_measurement), measurement_before_hex, sizeof(measurement_before_hex));
    build_live_execution_binding_for_test(
        EXECUTION_BINDING_MODE_APPROVAL_ONLY,
        EXECUTION_INPUT_ORIGIN_NONE,
        EXECUTION_BINDING_COMPONENT_NONE,
        0,
        approval_execution_binding_json,
        sizeof(approval_execution_binding_json),
        approval_execution_binding_digest,
        sizeof(approval_execution_binding_digest),
        approval_runtime_binding_hash,
        sizeof(approval_runtime_binding_hash)
    );

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(snprintf(
               open_request,
               sizeof(open_request),
               "{\"request_id\":\"req-structured-approval-1\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               approval_runtime_binding_hash,
               approval_execution_binding_digest
           ) < (int)sizeof(open_request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(open_request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)open_request, strlen(open_request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);
    first_session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);

    assert(snprintf(
               open_request,
               sizeof(open_request),
               "{\"request_id\":\"req-structured-approval-2\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"action_intent\":{\"action_type\":\"prepare_external_approval_summary\","
               "\"subject\":\"incident review share package\","
               "\"data_labels\":[\"contact_email\",\"customer_impact\",\"internal_incident_notes\"],"
               "\"egress\":{\"channel\":\"public_cloud_model\",\"purpose\":\"draft customer-safe summary\","
               "\"destination\":\"cloud_llm:qwen3.5:9b\"}}}",
               TEST_DECISION_BINDING_DIGEST,
               approval_runtime_binding_hash,
               approval_execution_binding_digest
           ) < (int)sizeof(open_request));
    ta_write_header(header, CMD_OPEN_SESSION, (uint32_t)strlen(open_request));
    assert(ta_write_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_write_exact(sockets[1], (const uint8_t *)open_request, strlen(open_request)) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)open_request, (uint32_t)strlen(open_request)) == 0);
    second_session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);

    assert(measurement_log_count(&g_measurement_log) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(first_session_json, "measurement")->valuestring, measurement_before_hex) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(second_session_json, "measurement")->valuestring, measurement_before_hex) == 0);
    first_execution_binding_json = cJSON_GetObjectItemCaseSensitive(first_session_json, "execution_binding");
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(first_execution_binding_json, "mode")->valuestring, "approval_only") == 0);

    first_intent_binding_json = cJSON_GetObjectItemCaseSensitive(first_session_json, "intent_binding");
    session_id = cJSON_GetObjectItemCaseSensitive(first_session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(first_session_json, "capability")->valuestring;
    action_digest = cJSON_GetObjectItemCaseSensitive(first_session_json, "action_digest")->valuestring;
    action_summary = cJSON_GetObjectItemCaseSensitive(first_session_json, "action_summary")->valuestring;
    display_hash = cJSON_GetObjectItemCaseSensitive(first_session_json, "display_hash")->valuestring;
    runtime_binding_hash = cJSON_GetObjectItemCaseSensitive(first_session_json, "runtime_binding_hash")->valuestring;
    action_intent_digest = cJSON_GetObjectItemCaseSensitive(first_intent_binding_json, "action_intent_digest")->valuestring;
    egress_intent_digest = cJSON_GetObjectItemCaseSensitive(first_intent_binding_json, "egress_intent_digest")->valuestring;
    assert_issue_and_verify_structured_session(
        sockets[0],
        sockets[1],
        session_id,
        capability,
        action_digest,
        action_summary,
        display_hash,
        runtime_binding_hash,
        action_intent_digest,
        egress_intent_digest
    );

    cJSON_Delete(first_session_json);
    cJSON_Delete(second_session_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_rejects_stale_execution_proof_after_execution_hash_drift(void) {
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1600];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];

    issue_test_execution_proof(execution_proof);
    g_current_execution_runtime_binding_hash = TEST_EXECUTION_RUNTIME_BINDING_HASH_DRIFT;
    build_test_legacy_action_digest(
        action_digest,
        "summary_hash",
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST
    );

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-stale-execution-proof\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"summary\",\"display_hash\":\"summary_hash\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\","
               "\"action_intent_digest\":\"%s\",\"egress_intent_digest\":\"%s\","
               "\"execution_binding_digest\":\"%s\",\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\"}",
               action_digest,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_session_pool_full_keeps_execution_proof_retriable(void) {
    static const char *action_summary =
        "prepare_external_approval_summary: proof remains retriable when session pool is full [data_labels: none] -> public_cloud_model (customer-safe draft)";
    static const char *display_hash =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char first_session_id[SESSION_ID_HEX_LEN + 1] = {0};
    char first_capability[TOKEN_HEX_LEN + 1] = {0};
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1800];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];
    cJSON *session_json;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    for (int index = 0; index < MAX_SESSIONS; index++) {
        open_fill_session(
            sockets[0],
            sockets[1],
            index,
            index == 0 ? first_session_id : NULL,
            sizeof(first_session_id),
            index == 0 ? first_capability : NULL,
            sizeof(first_capability)
        );
    }

    issue_test_execution_proof(execution_proof);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST
    );
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-egress-proof-retry\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    assert(session_discard(first_session_id, first_capability) == 0);
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    assert(cJSON_GetObjectItemCaseSensitive(session_json, "session_id") != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(session_json, "execution_binding_digest")->valuestring, TEST_EXECUTION_BINDING_DIGEST) == 0);

    cJSON_Delete(session_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_open_session_consumes_execution_proof_after_success(void) {
    static const char *action_summary =
        "prepare_external_approval_summary: successful open consumes proof [data_labels: none] -> public_cloud_model (customer-safe draft)";
    static const char *display_hash =
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1800];
    char execution_proof[EXECUTION_PROOF_HEX_LEN + 1];
    cJSON *session_json;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    issue_test_execution_proof(execution_proof);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        TEST_EXECUTION_BINDING_JSON,
        TEST_EXECUTION_BINDING_DIGEST
    );
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-egress-proof-consume\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\",\"execution_binding_digest\":\"%s\","
               "\"execution_input_hash\":\"%s\",\"execution_proof\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST,
               TEST_EXECUTION_BINDING_DIGEST,
               TEST_EXECUTION_INPUT_HASH,
               execution_proof
           ) < (int)sizeof(request));

    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    assert(cJSON_GetObjectItemCaseSensitive(session_json, "session_id") != NULL);
    cJSON_Delete(session_json);

    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_OPEN_SESSION);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_issue_confirmation_rejects_missing_display_hash(void) {
    static const char *bad_request =
        "{\"session_id\":\"sid\",\"capability\":\"cap\",\"action_digest\":\"digest\","
        "\"action_summary\":\"summary\",\"runtime_binding_hash\":\""
        TEST_RUNTIME_BINDING_HASH "\"}";
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;
    int sockets[2];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_issue_confirm(sockets[0], (const uint8_t *)bad_request, (uint32_t)strlen(bad_request)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_ISSUE_CONFIRM);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_issue_confirmation_rejects_non_ready_storage(void) {
    static const char *action_summary =
        "prepare_external_approval_summary: runtime storage degraded [data_labels: none] -> public_cloud_model (diagnostic replay)";
    static const char *display_hash = "8899889988998899889988998899889988998899889988998899889988998899";
    int sockets[2];
    cJSON *session_json;
    const char *session_id;
    const char *capability;
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1400];
    char issue_request[1024];
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        NULL,
        NULL
    );
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-egress-3\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;

    g_runtime_storage_state = STORAGE_DEGRADED;
    assert(snprintf(
               issue_request,
               sizeof(issue_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(issue_request));
    assert(handle_issue_confirm(
               sockets[0],
               (const uint8_t *)issue_request,
               (uint32_t)strlen(issue_request)
           ) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_ISSUE_CONFIRM);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    cJSON_Delete(session_json);
    close(sockets[0]);
    close(sockets[1]);
}

static void test_issue_confirmation_rejects_challenge_bound_intent_digest_mismatch(void) {
    static const char *action_summary =
        "prepare_external_approval_summary: challenge-bound intent mismatch [data_labels: contact_email] -> public_cloud_model (customer-safe draft)";
    static const char *display_hash =
        "7766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa9988";
    int sockets[2];
    cJSON *session_json;
    const char *session_id;
    const char *capability;
    char action_digest[TOKEN_HEX_LEN + 1];
    char request[1400];
    char issue_request[1200];
    uint8_t header[TA_HEADER_LEN];
    uint8_t payload[1];
    uint8_t cmd = 0;
    uint32_t payload_len = 0;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    build_test_legacy_action_digest(
        action_digest,
        display_hash,
        TEST_RUNTIME_BINDING_HASH,
        TEST_DECISION_BINDING_DIGEST,
        TEST_ACTION_INTENT_DIGEST,
        TEST_EGRESS_INTENT_DIGEST,
        NULL,
        NULL
    );
    assert(snprintf(
               request,
               sizeof(request),
               "{\"request_id\":\"req-egress-4\",\"target\":\"llm.generate\",\"rights\":[\"confirm\",\"invoke\"],"
               "\"action_digest\":\"%s\",\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\"," TEST_DECISION_BINDING_OBJECT ",\"decision_binding_digest\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               TEST_DECISION_BINDING_DIGEST,
               TEST_ACTION_INTENT_DIGEST,
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(request));
    assert(handle_open_session(sockets[0], (const uint8_t *)request, (uint32_t)strlen(request)) == 0);
    session_json = read_json_response(sockets[1], CMD_OPEN_SESSION);
    session_id = cJSON_GetObjectItemCaseSensitive(session_json, "session_id")->valuestring;
    capability = cJSON_GetObjectItemCaseSensitive(session_json, "capability")->valuestring;

    assert(snprintf(
               issue_request,
               sizeof(issue_request),
               "{\"session_id\":\"%s\",\"capability\":\"%s\",\"action_digest\":\"%s\","
               "\"action_summary\":\"%s\",\"display_hash\":\"%s\","
               "\"runtime_binding_hash\":\"%s\",\"action_intent_digest\":\"%s\","
               "\"egress_intent_digest\":\"%s\"}",
               session_id,
               capability,
               action_digest,
               action_summary,
               display_hash,
               TEST_RUNTIME_BINDING_HASH,
               "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
               TEST_EGRESS_INTENT_DIGEST
           ) < (int)sizeof(issue_request));
    assert(handle_issue_confirm(
               sockets[0],
               (const uint8_t *)issue_request,
               (uint32_t)strlen(issue_request)
           ) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &payload_len) == 0);
    assert(cmd == CMD_ISSUE_CONFIRM);
    assert(payload_len == 1);
    assert(ta_read_exact(sockets[1], payload, sizeof(payload)) == 0);
    assert(payload[0] == STATUS_ERROR);

    cJSON_Delete(session_json);
    close(sockets[0]);
    close(sockets[1]);
}

int main(void) {
    printf("=== Confirmation Handler Tests ===\n");
    init_fixture();

    test_attest_quote_includes_runtime_binding_hash_and_storage_snapshot();
    printf("  PASS: attestation quote carries runtime binding hash and storage snapshot\n");

    cleanup_fixture();
    init_fixture();

    test_open_issue_verify_confirmation_contract();
    printf("  PASS: confirmation handler binds session, display hash, and runtime binding hash\n");

    cleanup_fixture();
    init_fixture();
    test_discard_session_contract();
    printf("  PASS: confirmation discard command releases an open session\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_rejects_legacy_action_digest_decision_binding_mismatch();
    printf("  PASS: legacy open-session rejects decision evidence not bound into action digest\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_accepts_max_budget_decision_binding_model_in_legacy_flow();
    printf("  PASS: legacy open-session accepts max-budget decision binding model values\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_rejects_overbudget_decision_binding_model_in_legacy_flow();
    printf("  PASS: legacy open-session rejects overbudget decision binding model values\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_rejects_canonical_overbudget_decision_binding_model_in_legacy_flow();
    printf("  PASS: legacy open-session rejects decision binding models that only overflow after JSON escaping\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_rejects_oversized_decision_binding_json();
    printf("  PASS: legacy open-session still rejects oversized decision binding evidence\n");

    cleanup_fixture();
    init_fixture();

    test_structured_open_session_returns_ta_issued_confirmation_material();
    printf("  PASS: structured open-session and derive return stable TA-issued confirmation material\n");

    cleanup_fixture();
    init_fixture();
    test_structured_open_session_accepts_long_intent_adjudication_payload();
    printf("  PASS: structured open-session accepts long intent adjudication payloads\n");

    cleanup_fixture();
    init_fixture();
    test_structured_shared_buffer_open_session_requires_execution_lineage_context();
    printf("  PASS: structured shared-buffer open-session requires lifecycle-backed execution lineage\n");

    cleanup_fixture();
    init_fixture();
    test_structured_shared_buffer_open_session_preserves_global_measurement_state();
    printf("  PASS: structured shared-buffer open-session keeps global measurement state stable\n");

    cleanup_fixture();
    init_fixture();
    test_second_structured_prompt_challenge_keeps_first_pending_session_valid();
    printf("  PASS: second structured prompt challenge does not invalidate first pending session\n");

    cleanup_fixture();
    init_fixture();
    test_second_structured_approval_challenge_keeps_first_pending_session_valid();
    printf("  PASS: second structured approval challenge does not invalidate first pending session\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_rejects_stale_execution_proof_after_execution_hash_drift();
    printf("  PASS: stale execution proof is rejected after execution runtime hash drift\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_rejects_execution_binding_digest_mismatch();
    printf("  PASS: confirmation handler rejects inconsistent execution binding evidence\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_bad_execution_proof_does_not_exhaust_session_slots();
    printf("  PASS: bad execution evidence does not leak confirmation sessions\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_session_pool_full_keeps_execution_proof_retriable();
    printf("  PASS: transient open-session failures do not consume execution proof\n");

    cleanup_fixture();
    init_fixture();
    test_open_session_consumes_execution_proof_after_success();
    printf("  PASS: successful open-session consumes execution proof\n");

    cleanup_fixture();
    init_fixture();
    test_verify_rejects_runtime_binding_hash_mismatch();
    printf("  PASS: confirmation verify fails when runtime binding hash changes\n");

    cleanup_fixture();
    init_fixture();
    test_issue_confirmation_rejects_missing_display_hash();
    printf("  PASS: confirmation handler rejects malformed payloads\n");

    cleanup_fixture();
    init_fixture();
    test_issue_confirmation_rejects_challenge_bound_intent_digest_mismatch();
    printf("  PASS: confirmation issue rejects challenge-bound intent digest mismatch\n");

    cleanup_fixture();
    init_fixture();
    test_issue_confirmation_rejects_non_ready_storage();
    printf("  PASS: confirmation issue fails closed when runtime storage is not ready\n");

    cleanup_fixture();
    printf("=== All confirmation handler tests passed ===\n");
    return 0;
}
