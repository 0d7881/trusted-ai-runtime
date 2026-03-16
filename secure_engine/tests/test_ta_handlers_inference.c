/**
 * @file test_ta_handlers_inference.c
 * @brief Handler-level tests for shared-memory inference cleanup.
 */

#include "measurement_log.h"
#include "execution_binding.h"
#include "execution_proof_store.h"
#include "runtime_state.h"
#include "session_mgr.h"
#include "shmem_registry.h"
#include "ta_handlers.h"
#include "ta_inference_txn.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"
#include "types.h"

#include <assert.h>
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

static int g_encoder_stub_success = 0;
static int g_head_stub_success = 0;
static uint32_t g_last_feature_len = 0;
static float g_last_threshold = 0.0f;
static float g_last_features[8];

void ta_bytes_to_hex(const uint8_t *src, size_t src_len, char *dst, size_t dst_len) {
    static const char hex[] = "0123456789abcdef";

    if (dst_len < src_len * 2 + 1) return;
    for (size_t index = 0; index < src_len; index++) {
        dst[index * 2] = hex[(src[index] >> 4) & 0x0F];
        dst[index * 2 + 1] = hex[src[index] & 0x0F];
    }
    dst[src_len * 2] = '\0';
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

void ta_write_f32_le(uint8_t out[4], float value) {
    memcpy(out, &value, sizeof(value));
}

uint32_t ta_read_u32_le(const uint8_t in[4]) {
    return ((uint32_t)in[0]) |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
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
    memset(out_key, 0, SHA256_DIGEST_SIZE);
}

int ta_reload_secure_inference_components(void) {
    return -1;
}

int ta_persist_runtime_state_and_refresh_measurement(const char *label) {
    (void)label;
    return 0;
}

int ta_compute_runtime_binding_hash(uint8_t digest[SHA256_DIGEST_SIZE]) {
    memset(digest, 0x33, SHA256_DIGEST_SIZE);
    return 0;
}

int ta_runtime_binding_hash_hex(char *out, size_t out_len) {
    if (out_len < SHA256_DIGEST_SIZE * 2 + 1) return -1;
    for (size_t index = 0; index < SHA256_DIGEST_SIZE * 2; index++) {
        out[index] = '3';
    }
    out[SHA256_DIGEST_SIZE * 2] = '\0';
    return 0;
}

int ta_compute_execution_binding_runtime_hash(uint8_t digest[SHA256_DIGEST_SIZE]) {
    return ta_compute_runtime_binding_hash(digest);
}

int ta_execution_binding_runtime_hash_hex(char *out, size_t out_len) {
    return ta_runtime_binding_hash_hex(out, out_len);
}

const char *runtime_storage_reason_name(RuntimeStorageReason reason) {
    switch (reason) {
        case STORAGE_REASON_NONE:
            return "none";
        case STORAGE_REASON_PERSIST_FAILED:
            return "persist_failed";
        case STORAGE_REASON_ROLLBACK_DETECTED:
            return "rollback_detected";
        case STORAGE_REASON_UNSEAL_FAILED:
            return "unseal_failed";
        case STORAGE_REASON_MEASUREMENT_MISMATCH:
            return "measurement_mismatch";
        case STORAGE_REASON_WITNESS_INVALID:
            return "witness_invalid";
        default:
            return "unknown";
    }
}

void session_invalidate_all(void) {
}

ComponentEntry *component_lookup(ComponentRegistry *reg, uint32_t id) {
    (void)reg;
    (void)id;
    return NULL;
}

ComponentEntry *component_lookup_by_name(ComponentRegistry *reg, const char *name) {
    (void)reg;
    (void)name;
    return NULL;
}

int component_load(ComponentRegistry *reg, const char *name,
                   const uint8_t *measurement, uint32_t *out_id) {
    (void)reg;
    (void)name;
    (void)measurement;
    (void)out_id;
    return -1;
}

int component_unload(ComponentRegistry *reg, uint32_t id) {
    (void)reg;
    (void)id;
    return -1;
}

void risk_encoder_free(RiskEncoder *encoder) {
    (void)encoder;
}

void risk_head_free(RiskHead *head) {
    (void)head;
}

int risk_encoder_encode_prompt(
    const RiskEncoder *encoder,
    const char *text,
    float *out_features,
    size_t out_len
) {
    if (!g_encoder_stub_success || !encoder || !text || !out_features) return -1;
    if (out_len < encoder->feature_dim || encoder->feature_dim != 4) return -1;
    out_features[0] = 0.25f;
    out_features[1] = 0.50f;
    out_features[2] = 0.75f;
    out_features[3] = 1.00f;
    return 0;
}

int risk_head_infer(
    const RiskHead *head,
    const float *features,
    size_t feature_len,
    float threshold,
    uint8_t *risk_level,
    float *sensitive_score
) {
    if (!g_head_stub_success || !head || !features || !risk_level || !sensitive_score) return -1;
    if (feature_len != head->input_dim) return -1;
    g_last_feature_len = (uint32_t)feature_len;
    g_last_threshold = threshold;
    memset(g_last_features, 0, sizeof(g_last_features));
    for (size_t i = 0; i < feature_len && i < sizeof(g_last_features) / sizeof(g_last_features[0]); i++) {
        g_last_features[i] = features[i];
    }
    *risk_level = RISK_SENSITIVE;
    *sensitive_score = 0.91f;
    return 0;
}

static void init_runtime(void) {
    static const uint8_t proof_key[32] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    };

    memset(g_runtime_measurement, 0, sizeof(g_runtime_measurement));
    measurement_log_init(&g_measurement_log);
    shmem_registry_init(&g_shmem_registry);
    execution_proof_store_init(proof_key, sizeof(proof_key));
    memset(&g_risk_encoder, 0, sizeof(g_risk_encoder));
    memset(&g_risk_head, 0, sizeof(g_risk_head));
    g_risk_encoder.loaded = 1;
    g_risk_encoder.feature_dim = 4;
    memset(g_risk_encoder.measurement, 0x11, sizeof(g_risk_encoder.measurement));
    g_risk_head.loaded = 1;
    g_risk_head.input_dim = 3;
    g_risk_head.hidden_dim = 2;
    g_risk_head.output_dim = 2;
    memset(g_risk_head.measurement, 0x22, sizeof(g_risk_head.measurement));
    g_runtime_storage_state = STORAGE_READY;
    g_secure_inference_generation = 7;
    g_encoder_stub_success = 0;
    g_head_stub_success = 0;
    g_last_feature_len = 0;
    g_last_threshold = 0.0f;
    memset(g_last_features, 0, sizeof(g_last_features));
}

static void read_command_response(
    int fd,
    uint8_t expected_cmd,
    uint8_t *payload,
    uint32_t payload_capacity,
    uint32_t *payload_len
) {
    uint8_t header[TA_HEADER_LEN];
    uint8_t cmd = 0;

    assert(ta_read_exact(fd, header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, payload_len) == 0);
    assert(cmd == expected_cmd);
    assert(*payload_len <= payload_capacity);
    assert(ta_read_exact(fd, payload, *payload_len) == 0);
}

static int bytes_any_nonzero(const uint8_t *data, size_t len) {
    for (size_t index = 0; index < len; index++) {
        if (data[index] != 0) return 1;
    }
    return 0;
}

static void fill_measurement_log_to_count(uint32_t target_count) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    memset(digest, 0x5A, sizeof(digest));
    while (measurement_log_count(&g_measurement_log) < target_count) {
        assert(
            measurement_log_extend(
                &g_measurement_log,
                MEVT_RUNTIME_BINARY,
                digest,
                "fill") == 0
        );
    }
}

static void assert_execution_proof_binding(
    const uint8_t execution_binding_digest[SHA256_DIGEST_SIZE],
    const uint8_t execution_input_hash[SHA256_DIGEST_SIZE],
    const uint8_t execution_proof[SHA256_DIGEST_SIZE],
    const char *expected_input_origin_json,
    const char *expected_components_json,
    const char *expected_mode
) {
    char execution_binding_digest_hex[EXECUTION_PROOF_HEX_LEN + 1];
    char execution_input_hash_hex[EXECUTION_PROOF_HEX_LEN + 1];
    char execution_proof_hex[EXECUTION_PROOF_HEX_LEN + 1];
    char recovered_binding_json[1024];
    char recovered_digest_hex[EXECUTION_PROOF_HEX_LEN + 1];

    ta_bytes_to_hex(
        execution_binding_digest,
        SHA256_DIGEST_SIZE,
        execution_binding_digest_hex,
        sizeof(execution_binding_digest_hex)
    );
    ta_bytes_to_hex(
        execution_input_hash,
        SHA256_DIGEST_SIZE,
        execution_input_hash_hex,
        sizeof(execution_input_hash_hex)
    );
    ta_bytes_to_hex(
        execution_proof,
        SHA256_DIGEST_SIZE,
        execution_proof_hex,
        sizeof(execution_proof_hex)
    );
    assert(execution_proof_store_validate(
               execution_proof_hex,
               execution_binding_digest_hex,
               execution_input_hash_hex,
               recovered_binding_json,
               sizeof(recovered_binding_json),
               recovered_digest_hex,
               sizeof(recovered_digest_hex),
               NULL
           ) == 0);
    assert(strcmp(recovered_digest_hex, execution_binding_digest_hex) == 0);
    assert(strstr(recovered_binding_json, expected_input_origin_json) != NULL);
    assert(strstr(recovered_binding_json, expected_components_json) != NULL);
    assert(strstr(recovered_binding_json, expected_mode) != NULL);
}

static void test_buffer_ref_failure_zeroizes_consumed_buffer(void) {
    static const float features[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    uint8_t raw[sizeof(features)];
    uint8_t payload[10];
    uint8_t header[TA_HEADER_LEN];
    uint8_t response[8];
    uint8_t cmd = 0;
    uint32_t response_len = 0;
    int sockets[2];

    memcpy(raw, features, sizeof(raw));
    init_runtime();
    assert(shmem_register(&g_shmem_registry, 41, raw, sizeof(raw), SHMEM_INPUT) == 0);

    payload[0] = 0x01;
    payload[1] = 0;
    ta_write_u32_le(payload + 2, 41);
    ta_write_f32_le(payload + 6, 0.70f);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_risk(sockets[0], payload, sizeof(payload)) == 0);
    assert(ta_read_exact(sockets[1], header, sizeof(header)) == 0);
    assert(ta_parse_header(header, &cmd, &response_len) == 0);
    assert(cmd == CMD_INFER_RISK);
    assert(response_len == 1);
    assert(ta_read_exact(sockets[1], response, response_len) == 0);
    assert(response[0] == STATUS_ERROR);

    assert(g_shmem_registry.slots[0].buffer_id == 41);
    assert(g_shmem_registry.slots[0].state == SHMEM_ZEROIZED);
    assert(g_shmem_registry.slots[0].epoch == 2);
    for (size_t i = 0; i < sizeof(raw); i++) {
        assert(g_shmem_registry.slots[0].data[i] == 0);
    }
    assert(measurement_log_count(&g_measurement_log) == 3);
    assert(measurement_log_event(&g_measurement_log, 0)->event_type == MEVT_BUFFER_BIND);
    assert(measurement_log_event(&g_measurement_log, 1)->event_type == MEVT_BUFFER_CONSUME);
    assert(measurement_log_event(&g_measurement_log, 2)->event_type == MEVT_BUFFER_ZEROIZE);
    assert(measurement_log_event(&g_measurement_log, 0)->runtime_generation == 7);
    assert(measurement_log_event(&g_measurement_log, 0)->buffer_epoch == 1);
    assert(measurement_log_event(&g_measurement_log, 1)->buffer_epoch == 1);
    assert(measurement_log_event(&g_measurement_log, 2)->buffer_epoch == 2);
    assert(
        measurement_log_event(&g_measurement_log, 0)->execution_input_origin ==
        EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    );
    assert(
        measurement_log_event(&g_measurement_log, 1)->execution_input_origin ==
        EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    );
    assert(
        measurement_log_event(&g_measurement_log, 2)->execution_input_origin ==
        EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    );

    close(sockets[0]);
    close(sockets[1]);
}

static void test_raw_vector_success_returns_measurement_and_generation(void) {
    uint8_t payload[10 + 3 * sizeof(float)];
    uint8_t response[240];
    uint32_t response_len = 0;
    float features[] = {0.4f, 0.5f, 0.6f};
    int sockets[2];

    init_runtime();
    g_head_stub_success = 1;
    payload[0] = INFER_INPUT_RAW_VECTOR_TAG;
    payload[1] = 0;
    memcpy(payload + 10, features, sizeof(features));
    ta_write_u32_le(payload + 2, 3);
    ta_write_f32_le(payload + 6, 0.65f);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_risk(sockets[0], payload, sizeof(payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 215);
    assert(response[0] == STATUS_OK);
    assert(response[1] == RISK_SENSITIVE);
    assert(ta_read_f32_le(response + 2) == 0.91f);
    assert(ta_read_u32_le(response + 70) == 7);
    assert(ta_read_u32_le(response + 74) == 0);
    assert(response[78] == EXECUTION_INPUT_ORIGIN_RAW_VECTOR);
    assert(bytes_any_nonzero(response + 79, SHA256_DIGEST_SIZE));
    assert(ta_read_u32_le(response + 111) == 3);
    assert(ta_read_u32_le(response + 115) == 4);
    assert(bytes_any_nonzero(response + 119, SHA256_DIGEST_SIZE));
    assert(bytes_any_nonzero(response + 151, SHA256_DIGEST_SIZE));
    assert(bytes_any_nonzero(response + 183, SHA256_DIGEST_SIZE) == 0);
    assert(g_last_feature_len == 3);
    assert(g_last_threshold == 0.65f);
    assert(g_last_features[0] == 0.4f);
    assert(g_last_features[1] == 0.5f);
    assert(g_last_features[2] == 0.6f);
    assert(measurement_log_count(&g_measurement_log) == 0);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_tagged_two_feature_raw_vector_is_not_misparsed_as_prompt(void) {
    uint8_t payload[10 + 2 * sizeof(float)];
    uint8_t response[240];
    uint32_t response_len = 0;
    float features[] = {0.2f, 0.8f};
    int sockets[2];

    init_runtime();
    g_head_stub_success = 1;
    g_risk_head.input_dim = 2;
    payload[0] = INFER_INPUT_RAW_VECTOR_TAG;
    payload[1] = 0;
    memcpy(payload + 10, features, sizeof(features));
    ta_write_u32_le(payload + 2, 2);
    ta_write_f32_le(payload + 6, 0.65f);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_risk(sockets[0], payload, sizeof(payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 215);
    assert(response[0] == STATUS_OK);
    assert(response[78] == EXECUTION_INPUT_ORIGIN_RAW_VECTOR);
    assert(g_last_feature_len == 2);
    assert(g_last_threshold == 0.65f);
    assert(g_last_features[0] == 0.2f);
    assert(g_last_features[1] == 0.8f);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_infer_status_exposes_storage_reason_and_generations(void) {
    uint8_t response[200];
    uint32_t response_len = 0;
    const char *reason = "rollback_detected";
    size_t state_offset = 18 + SHA256_DIGEST_SIZE * 2;
    size_t persisted_offset = state_offset + 1;
    size_t witness_offset = persisted_offset + 4;
    size_t binding_hash_offset = witness_offset + 4;
    size_t execution_binding_hash_offset = binding_hash_offset + SHA256_DIGEST_SIZE;
    size_t encoder_epoch_offset = execution_binding_hash_offset + SHA256_DIGEST_SIZE;
    size_t head_epoch_offset = encoder_epoch_offset + 4;
    size_t reason_len_offset = head_epoch_offset + 4;
    int sockets[2];

    init_runtime();
    g_runtime_storage_state = STORAGE_DEGRADED;
    g_runtime_storage_reason = STORAGE_REASON_ROLLBACK_DETECTED;
    g_runtime_persisted_generation = 6;
    g_runtime_witness_generation = 8;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_status(sockets[0]) == 0);
    read_command_response(sockets[1], CMD_INFER_STATUS, response, sizeof(response), &response_len);
    assert(response[0] == STATUS_OK);
    assert(response[1] == 0);
    assert(ta_read_u32_le(response + 14 + SHA256_DIGEST_SIZE * 2) == 7);
    assert(response[state_offset] == STORAGE_DEGRADED);
    assert(ta_read_u32_le(response + persisted_offset) == 6);
    assert(ta_read_u32_le(response + witness_offset) == 8);
    assert(memcmp(response + binding_hash_offset, "\x33\x33\x33\x33\x33\x33\x33\x33"
                                                 "\x33\x33\x33\x33\x33\x33\x33\x33"
                                                 "\x33\x33\x33\x33\x33\x33\x33\x33"
                                                 "\x33\x33\x33\x33\x33\x33\x33\x33", SHA256_DIGEST_SIZE) == 0);
    assert(memcmp(response + execution_binding_hash_offset, "\x33\x33\x33\x33\x33\x33\x33\x33"
                                                            "\x33\x33\x33\x33\x33\x33\x33\x33"
                                                            "\x33\x33\x33\x33\x33\x33\x33\x33"
                                                            "\x33\x33\x33\x33\x33\x33\x33\x33", SHA256_DIGEST_SIZE) == 0);
    assert(ta_read_u32_le(response + encoder_epoch_offset) == 3);
    assert(ta_read_u32_le(response + head_epoch_offset) == 4);
    assert(response[reason_len_offset] == strlen(reason));
    assert(memcmp(response + reason_len_offset + 1, reason, strlen(reason)) == 0);
    assert(response_len == reason_len_offset + 1 + strlen(reason));

    close(sockets[0]);
    close(sockets[1]);
}

static void test_buffer_ref_success_returns_epoch_and_zeroizes_buffer(void) {
    static const float features[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    uint8_t raw[sizeof(features)];
    uint8_t payload[10];
    uint8_t response[240];
    uint32_t response_len = 0;
    int sockets[2];

    memcpy(raw, features, sizeof(raw));
    init_runtime();
    g_head_stub_success = 1;
    g_risk_head.input_dim = 4;
    assert(shmem_register(&g_shmem_registry, 41, raw, sizeof(raw), SHMEM_INPUT) == 0);

    payload[0] = 0x01;
    payload[1] = INFER_FLAG_INCLUDE_EXECUTION_PROOF;
    ta_write_u32_le(payload + 2, 41);
    ta_write_f32_le(payload + 6, 0.70f);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_risk(sockets[0], payload, sizeof(payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 215);
    assert(response[0] == STATUS_OK);
    assert(response[1] == RISK_SENSITIVE);
    assert(ta_read_u32_le(response + 74) == 2);
    assert(response[78] == EXECUTION_INPUT_ORIGIN_SHARED_BUFFER);
    assert(bytes_any_nonzero(response + 79, SHA256_DIGEST_SIZE));
    assert(ta_read_u32_le(response + 111) == 3);
    assert(ta_read_u32_le(response + 115) == 4);
    assert(bytes_any_nonzero(response + 119, SHA256_DIGEST_SIZE));
    assert(bytes_any_nonzero(response + 151, SHA256_DIGEST_SIZE));
    assert(bytes_any_nonzero(response + 183, SHA256_DIGEST_SIZE));
    assert(g_last_feature_len == 4);
    assert(g_last_threshold == 0.70f);
    assert(g_shmem_registry.slots[0].state == SHMEM_ZEROIZED);
    assert(g_shmem_registry.slots[0].epoch == 2);
    assert(measurement_log_count(&g_measurement_log) == 3);
    assert(measurement_log_event(&g_measurement_log, 0)->runtime_generation == 7);
    assert(measurement_log_event(&g_measurement_log, 2)->buffer_epoch == 2);
    assert(
        measurement_log_event(&g_measurement_log, 2)->execution_input_origin ==
        EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    );
    assert_execution_proof_binding(
        response + 119,
        response + 151,
        response + 183,
        "\"input_origin\":\"shared_buffer\"",
        "\"protected_components\":[\"risk_head\"]",
        "\"mode\":\"shared_buffer_inference\""
    );

    close(sockets[0]);
    close(sockets[1]);
}

static void test_prompt_mode_success_uses_encoder_features(void) {
    static const char prompt[] = "salary review";
    uint8_t payload[6 + sizeof(prompt) - 1];
    uint8_t response[240];
    uint32_t response_len = 0;
    int sockets[2];

    init_runtime();
    g_encoder_stub_success = 1;
    g_head_stub_success = 1;
    g_risk_head.input_dim = 4;
    payload[0] = INFER_INPUT_PROMPT_TAG;
    payload[1] = INFER_FLAG_INCLUDE_EXECUTION_PROOF;
    ta_write_f32_le(payload + 2, 0.55f);
    memcpy(payload + 6, prompt, sizeof(prompt) - 1);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_risk(sockets[0], payload, sizeof(payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 215);
    assert(response[0] == STATUS_OK);
    assert(response[1] == RISK_SENSITIVE);
    assert(ta_read_u32_le(response + 74) == 0);
    assert(response[78] == EXECUTION_INPUT_ORIGIN_PROMPT);
    assert(bytes_any_nonzero(response + 79, SHA256_DIGEST_SIZE));
    assert(ta_read_u32_le(response + 111) == 3);
    assert(ta_read_u32_le(response + 115) == 4);
    assert(bytes_any_nonzero(response + 119, SHA256_DIGEST_SIZE));
    assert(bytes_any_nonzero(response + 151, SHA256_DIGEST_SIZE));
    assert(bytes_any_nonzero(response + 183, SHA256_DIGEST_SIZE));
    assert(g_last_feature_len == 4);
    assert(g_last_threshold == 0.55f);
    assert(g_last_features[0] == 0.25f);
    assert(g_last_features[3] == 1.00f);
    assert(measurement_log_count(&g_measurement_log) == 0);
    assert_execution_proof_binding(
        response + 119,
        response + 151,
        response + 183,
        "\"input_origin\":\"prompt\"",
        "\"protected_components\":[\"risk_encoder\",\"risk_head\"]",
        "\"mode\":\"prompt_inference\""
    );

    close(sockets[0]);
    close(sockets[1]);
}

static void test_raw_vector_with_execution_proof_reports_head_only_component(void) {
    float features[] = {0.4f, 0.5f, 0.6f};
    InferenceRequest request = {0};
    InferenceResult result = {0};

    init_runtime();
    g_head_stub_success = 1;
    request.mode = INFER_INPUT_RAW_VECTOR;
    request.include_execution_proof = 1;
    request.feature_dim = 3;
    request.threshold = 0.65f;
    request.feature_bytes = (const uint8_t *)features;
    request.feature_bytes_len = sizeof(features);

    assert(ta_run_infer_txn(&request, &result) == 0);
    assert(result.risk_level == RISK_SENSITIVE);
    assert(result.generation == 7);
    assert(measurement_log_count(&g_measurement_log) == 0);
    assert_execution_proof_binding(
        result.execution_binding_digest,
        result.execution_input_hash,
        result.execution_proof,
        "\"input_origin\":\"raw_vector\"",
        "\"protected_components\":[\"risk_head\"]",
        "\"mode\":\"raw_vector_inference\""
    );
}

static void test_live_execution_binding_contract_fits_storage_budget(void) {
    typedef struct {
        ExecutionBindingMode mode;
        ExecutionInputOrigin input_origin;
        uint32_t protected_components;
        uint32_t buffer_epoch;
        const char *expected_mode;
        const char *expected_input_origin;
        const char *expected_components;
    } ExecutionBindingCase;

    static const ExecutionBindingCase cases[] = {
        {
            EXECUTION_BINDING_MODE_APPROVAL_ONLY,
            EXECUTION_INPUT_ORIGIN_NONE,
            EXECUTION_BINDING_COMPONENT_NONE,
            0,
            "\"mode\":\"approval_only\"",
            "\"input_origin\":\"none\"",
            "\"protected_components\":[]",
        },
        {
            EXECUTION_BINDING_MODE_PROMPT_INFERENCE,
            EXECUTION_INPUT_ORIGIN_PROMPT,
            EXECUTION_BINDING_COMPONENT_RISK_ENCODER |
                EXECUTION_BINDING_COMPONENT_RISK_HEAD,
            0,
            "\"mode\":\"prompt_inference\"",
            "\"input_origin\":\"prompt\"",
            "\"protected_components\":[\"risk_encoder\",\"risk_head\"]",
        },
        {
            EXECUTION_BINDING_MODE_SHARED_BUFFER_INFERENCE,
            EXECUTION_INPUT_ORIGIN_SHARED_BUFFER,
            EXECUTION_BINDING_COMPONENT_RISK_HEAD,
            6,
            "\"mode\":\"shared_buffer_inference\"",
            "\"input_origin\":\"shared_buffer\"",
            "\"protected_components\":[\"risk_head\"]",
        },
        {
            EXECUTION_BINDING_MODE_RAW_VECTOR_INFERENCE,
            EXECUTION_INPUT_ORIGIN_RAW_VECTOR,
            EXECUTION_BINDING_COMPONENT_RISK_HEAD,
            0,
            "\"mode\":\"raw_vector_inference\"",
            "\"input_origin\":\"raw_vector\"",
            "\"protected_components\":[\"risk_head\"]",
        },
    };
    char binding_json[MAX_EXECUTION_BINDING_JSON];
    char binding_digest[TOKEN_HEX_LEN + 1];
    char runtime_binding_hash[TOKEN_HEX_LEN + 1];

    init_runtime();
    for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
        memset(binding_json, 0, sizeof(binding_json));
        memset(binding_digest, 0, sizeof(binding_digest));
        memset(runtime_binding_hash, 0, sizeof(runtime_binding_hash));
        assert(ta_build_live_execution_binding(
                   cases[index].mode,
                   cases[index].input_origin,
                   cases[index].protected_components,
                   cases[index].buffer_epoch,
                   binding_json,
                   sizeof(binding_json),
                   binding_digest,
                   sizeof(binding_digest),
                   runtime_binding_hash,
                   sizeof(runtime_binding_hash)
               ) == 0);
        assert(strlen(binding_json) + 1 <= MAX_EXECUTION_BINDING_JSON);
        assert(strlen(binding_digest) == TOKEN_HEX_LEN);
        assert(strcmp(runtime_binding_hash, "3333333333333333333333333333333333333333333333333333333333333333") == 0);
        assert(strstr(binding_json, cases[index].expected_mode) != NULL);
        assert(strstr(binding_json, cases[index].expected_input_origin) != NULL);
        assert(strstr(binding_json, cases[index].expected_components) != NULL);
    }
}

static void test_prompt_mode_without_execution_proof_does_not_exhaust_store(void) {
    static const char prompt[] = "salary review";
    uint8_t payload_without_proof[6 + sizeof(prompt) - 1];
    uint8_t payload_with_proof[6 + sizeof(prompt) - 1];
    uint8_t response[240];
    uint32_t response_len = 0;
    int sockets[2];

    init_runtime();
    g_encoder_stub_success = 1;
    g_head_stub_success = 1;
    g_risk_head.input_dim = 4;
    payload_without_proof[0] = INFER_INPUT_PROMPT_TAG;
    payload_without_proof[1] = 0;
    ta_write_f32_le(payload_without_proof + 2, 0.55f);
    memcpy(payload_without_proof + 6, prompt, sizeof(prompt) - 1);
    payload_with_proof[0] = INFER_INPUT_PROMPT_TAG;
    payload_with_proof[1] = INFER_FLAG_INCLUDE_EXECUTION_PROOF;
    ta_write_f32_le(payload_with_proof + 2, 0.55f);
    memcpy(payload_with_proof + 6, prompt, sizeof(prompt) - 1);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    for (int attempt = 0; attempt <= MAX_EXECUTION_PROOFS; attempt++) {
        assert(handle_infer_risk(sockets[0], payload_without_proof, sizeof(payload_without_proof)) == 0);
        read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
        assert(response_len == 215);
        assert(response[0] == STATUS_OK);
        assert(response[78] == EXECUTION_INPUT_ORIGIN_PROMPT);
        assert(bytes_any_nonzero(response + 183, SHA256_DIGEST_SIZE) == 0);
    }
    assert(handle_infer_risk(sockets[0], payload_with_proof, sizeof(payload_with_proof)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 215);
    assert(response[0] == STATUS_OK);
    assert(response[78] == EXECUTION_INPUT_ORIGIN_PROMPT);
    assert(bytes_any_nonzero(response + 183, SHA256_DIGEST_SIZE));
    assert(measurement_log_count(&g_measurement_log) == 0);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_shared_memory_register_and_release_events_carry_shared_buffer_origin(void) {
    static const float features[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    uint8_t raw[sizeof(features)];
    uint8_t register_payload[9 + sizeof(raw)];
    uint8_t release_payload[4];
    uint8_t response[8];
    uint32_t response_len = 0;
    int sockets[2];

    memcpy(raw, features, sizeof(raw));
    init_runtime();
    register_payload[8] = SHMEM_INPUT;
    ta_write_u32_le(register_payload, 41);
    ta_write_u32_le(register_payload + 4, sizeof(raw));
    memcpy(register_payload + 9, raw, sizeof(raw));
    ta_write_u32_le(release_payload, 41);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_register_shmem(sockets[0], register_payload, sizeof(register_payload)) == 0);
    read_command_response(
        sockets[1],
        CMD_REGISTER_SHARED_MEM,
        response,
        sizeof(response),
        &response_len
    );
    assert(response_len == 1);
    assert(response[0] == STATUS_OK);
    assert(measurement_log_count(&g_measurement_log) == 1);
    assert(measurement_log_event(&g_measurement_log, 0)->event_type == MEVT_BUFFER_REGISTER);
    assert(measurement_log_event(&g_measurement_log, 0)->buffer_epoch == 0);
    assert(
        measurement_log_event(&g_measurement_log, 0)->execution_input_origin ==
        EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    );

    assert(handle_release_shmem(sockets[0], release_payload, sizeof(release_payload)) == 0);
    read_command_response(
        sockets[1],
        CMD_RELEASE_SHARED_MEM,
        response,
        sizeof(response),
        &response_len
    );
    assert(response_len == 1);
    assert(response[0] == STATUS_OK);
    assert(measurement_log_count(&g_measurement_log) == 2);
    assert(measurement_log_event(&g_measurement_log, 1)->event_type == MEVT_BUFFER_RELEASE);
    assert(measurement_log_event(&g_measurement_log, 1)->buffer_epoch == 0);
    assert(
        measurement_log_event(&g_measurement_log, 1)->execution_input_origin ==
        EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    );

    close(sockets[0]);
    close(sockets[1]);
}

static void test_register_shared_memory_rolls_back_when_register_event_append_fails(void) {
    static const float features[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    uint8_t raw[sizeof(features)];
    uint8_t register_payload[9 + sizeof(raw)];
    uint8_t response[8];
    uint32_t response_len = 0;
    int sockets[2];

    memcpy(raw, features, sizeof(raw));
    init_runtime();
    fill_measurement_log_to_count(MAX_MEASUREMENT_EVENTS);
    register_payload[8] = SHMEM_INPUT;
    ta_write_u32_le(register_payload, 41);
    ta_write_u32_le(register_payload + 4, sizeof(raw));
    memcpy(register_payload + 9, raw, sizeof(raw));

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_register_shmem(sockets[0], register_payload, sizeof(register_payload)) == 0);
    read_command_response(
        sockets[1],
        CMD_REGISTER_SHARED_MEM,
        response,
        sizeof(response),
        &response_len
    );
    assert(response_len == 1);
    assert(response[0] == STATUS_ERROR);
    assert(measurement_log_count(&g_measurement_log) == MAX_MEASUREMENT_EVENTS);
    assert(shmem_lookup(&g_shmem_registry, 41) == NULL);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_buffer_ref_bind_event_failure_restores_registered_buffer(void) {
    static const float features[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    uint8_t raw[sizeof(features)];
    uint8_t register_payload[9 + sizeof(raw)];
    uint8_t infer_payload[10];
    uint8_t response[240];
    uint32_t response_len = 0;
    SharedBuffer *buf;
    int sockets[2];

    memcpy(raw, features, sizeof(raw));
    init_runtime();
    g_head_stub_success = 1;
    g_risk_head.input_dim = 4;
    register_payload[8] = SHMEM_INPUT;
    ta_write_u32_le(register_payload, 41);
    ta_write_u32_le(register_payload + 4, sizeof(raw));
    memcpy(register_payload + 9, raw, sizeof(raw));
    infer_payload[0] = INFER_INPUT_BUFFER_REF_TAG;
    infer_payload[1] = 0;
    ta_write_u32_le(infer_payload + 2, 41);
    ta_write_f32_le(infer_payload + 6, 0.70f);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_register_shmem(sockets[0], register_payload, sizeof(register_payload)) == 0);
    read_command_response(
        sockets[1],
        CMD_REGISTER_SHARED_MEM,
        response,
        sizeof(response),
        &response_len
    );
    assert(response_len == 1);
    assert(response[0] == STATUS_OK);

    fill_measurement_log_to_count(MAX_MEASUREMENT_EVENTS);
    assert(handle_infer_risk(sockets[0], infer_payload, sizeof(infer_payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 1);
    assert(response[0] == STATUS_ERROR);
    assert(measurement_log_count(&g_measurement_log) == MAX_MEASUREMENT_EVENTS);
    buf = shmem_lookup(&g_shmem_registry, 41);
    assert(buf != NULL);
    assert(buf->state == SHMEM_ACTIVE);
    assert(buf->epoch == 0);
    assert(memcmp(buf->data, raw, sizeof(raw)) == 0);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_buffer_ref_consume_event_failure_restores_registered_buffer(void) {
    static const float features[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    uint8_t raw[sizeof(features)];
    uint8_t register_payload[9 + sizeof(raw)];
    uint8_t infer_payload[10];
    uint8_t response[240];
    uint32_t response_len = 0;
    SharedBuffer *buf;
    int sockets[2];

    memcpy(raw, features, sizeof(raw));
    init_runtime();
    g_head_stub_success = 1;
    g_risk_head.input_dim = 4;
    register_payload[8] = SHMEM_INPUT;
    ta_write_u32_le(register_payload, 41);
    ta_write_u32_le(register_payload + 4, sizeof(raw));
    memcpy(register_payload + 9, raw, sizeof(raw));
    infer_payload[0] = INFER_INPUT_BUFFER_REF_TAG;
    infer_payload[1] = 0;
    ta_write_u32_le(infer_payload + 2, 41);
    ta_write_f32_le(infer_payload + 6, 0.70f);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_register_shmem(sockets[0], register_payload, sizeof(register_payload)) == 0);
    read_command_response(
        sockets[1],
        CMD_REGISTER_SHARED_MEM,
        response,
        sizeof(response),
        &response_len
    );
    assert(response_len == 1);
    assert(response[0] == STATUS_OK);

    fill_measurement_log_to_count(MAX_MEASUREMENT_EVENTS - 1);
    assert(handle_infer_risk(sockets[0], infer_payload, sizeof(infer_payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 1);
    assert(response[0] == STATUS_ERROR);
    assert(measurement_log_count(&g_measurement_log) == MAX_MEASUREMENT_EVENTS - 1);
    buf = shmem_lookup(&g_shmem_registry, 41);
    assert(buf != NULL);
    assert(buf->state == SHMEM_ACTIVE);
    assert(buf->epoch == 0);
    assert(memcmp(buf->data, raw, sizeof(raw)) == 0);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_invalid_prompt_payload_returns_error(void) {
    uint8_t payload[6] = {INFER_INPUT_PROMPT_TAG, 0, 0, 0, 0, 0};
    uint8_t response[8];
    uint32_t response_len = 0;
    int sockets[2];

    init_runtime();
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_risk(sockets[0], payload, sizeof(payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 1);
    assert(response[0] == STATUS_ERROR);
    assert(measurement_log_count(&g_measurement_log) == 0);

    close(sockets[0]);
    close(sockets[1]);
}

static void test_raw_vector_rejects_nonzero_flags(void) {
    uint8_t payload[10 + sizeof(float)];
    uint8_t response[8];
    uint32_t response_len = 0;
    float feature = 0.4f;
    int sockets[2];

    init_runtime();
    payload[0] = INFER_INPUT_RAW_VECTOR_TAG;
    payload[1] = INFER_FLAG_INCLUDE_EXECUTION_PROOF;
    ta_write_u32_le(payload + 2, 1);
    ta_write_f32_le(payload + 6, 0.65f);
    memcpy(payload + 10, &feature, sizeof(feature));

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_infer_risk(sockets[0], payload, sizeof(payload)) == 0);
    read_command_response(sockets[1], CMD_INFER_RISK, response, sizeof(response), &response_len);
    assert(response_len == 1);
    assert(response[0] == STATUS_ERROR);
    assert(measurement_log_count(&g_measurement_log) == 0);

    close(sockets[0]);
    close(sockets[1]);
}

int main(void) {
    test_buffer_ref_failure_zeroizes_consumed_buffer();
    test_shared_memory_register_and_release_events_carry_shared_buffer_origin();
    test_register_shared_memory_rolls_back_when_register_event_append_fails();
    test_buffer_ref_bind_event_failure_restores_registered_buffer();
    test_buffer_ref_consume_event_failure_restores_registered_buffer();
    test_raw_vector_success_returns_measurement_and_generation();
    test_tagged_two_feature_raw_vector_is_not_misparsed_as_prompt();
    test_raw_vector_with_execution_proof_reports_head_only_component();
    test_live_execution_binding_contract_fits_storage_budget();
    test_infer_status_exposes_storage_reason_and_generations();
    test_buffer_ref_success_returns_epoch_and_zeroizes_buffer();
    test_prompt_mode_success_uses_encoder_features();
    test_prompt_mode_without_execution_proof_does_not_exhaust_store();
    test_invalid_prompt_payload_returns_error();
    test_raw_vector_rejects_nonzero_flags();
    puts("PASS: ta_handlers_inference tests");
    return 0;
}
