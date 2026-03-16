#define _GNU_SOURCE

/**
 * @file test_ta_handlers_artifact.c
 * @brief Handler-level tests for transactional artifact lifecycle updates.
 */

#include "component_registry.h"
#include "measurement_log.h"
#include "runtime_state.h"
#include "session_mgr.h"
#include "ta_handlers.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <assert.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

static int g_force_persist_failure = 0;
static int g_session_invalidate_calls = 0;

void ta_bytes_to_hex(const uint8_t *src, size_t src_len, char *dst, size_t dst_len) {
    static const char hex[] = "0123456789abcdef";

    if (dst_len < src_len * 2 + 1) return;
    for (size_t i = 0; i < src_len; i++) {
        dst[i * 2] = hex[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = hex[src[i] & 0x0F];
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
    FILE *file = fopen(path, "rb");
    sha256_ctx ctx;
    uint8_t buffer[4096];
    size_t read_len;

    assert(file != NULL);
    sha256_init(&ctx);
    while ((read_len = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        sha256_update(&ctx, buffer, read_len);
    }
    fclose(file);
    sha256_final(&ctx, digest);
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
    ComponentEntry *entry;

    if (!name) return 0;
    entry = component_lookup_by_name(&g_component_registry, name);
    if (!entry) return 0;
    return entry->load_epoch;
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
    return g_force_persist_failure ? -1 : 0;
}

void session_invalidate_all(void) {
    g_session_invalidate_calls++;
}

static void write_u32(FILE *file, uint32_t value) {
    uint8_t raw[4];

    ta_write_u32_le(raw, value);
    assert(fwrite(raw, 1, sizeof(raw), file) == sizeof(raw));
}

static void write_f32(FILE *file, float value) {
    assert(fwrite(&value, sizeof(value), 1, file) == 1);
}

static void write_valid_head(const char *path) {
    static const float w1[] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f,
        0.0f, 0.0f, 1.0f,
    };
    static const float b1[] = {0.0f, 0.0f, 0.0f};
    static const float w2[] = {
        -1.0f, 1.0f,
        -1.0f, 1.0f,
        -1.0f, 1.0f,
    };
    static const float b2[] = {0.0f, 0.0f};
    FILE *file = fopen(path, "wb");

    assert(file != NULL);
    assert(fwrite(RISK_HEAD_MAGIC, 1, 4, file) == 4);
    write_u32(file, RISK_HEAD_VERSION);
    write_u32(file, 4);
    write_u32(file, 3);
    write_u32(file, 2);
    for (size_t i = 0; i < sizeof(w1) / sizeof(w1[0]); i++) write_f32(file, w1[i]);
    for (size_t i = 0; i < sizeof(b1) / sizeof(b1[0]); i++) write_f32(file, b1[i]);
    for (size_t i = 0; i < sizeof(w2) / sizeof(w2[0]); i++) write_f32(file, w2[i]);
    for (size_t i = 0; i < sizeof(b2) / sizeof(b2[0]); i++) write_f32(file, b2[i]);
    fclose(file);
}

static void write_valid_encoder(const char *path) {
    static const char json[] =
        "{"
        "\"feature_dim\":4,"
        "\"max_tokens\":8,"
        "\"vocab\":{"
        "\"salary\":[0.8,0.1,0.0,0.0],"
        "\"review\":[0.2,0.0,0.0,0.0]"
        "},"
        "\"unknown_embedding\":[0.0,0.0,0.0,0.0],"
        "\"bias\":[0.1,0.0,0.0,0.0]"
        "}";
    FILE *file = fopen(path, "wb");

    assert(file != NULL);
    assert(fwrite(json, 1, sizeof(json) - 1, file) == sizeof(json) - 1);
    fclose(file);
}

static void read_file_bytes(const char *path, uint8_t **out_data, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    long file_size;

    assert(file != NULL);
    assert(fseek(file, 0, SEEK_END) == 0);
    file_size = ftell(file);
    assert(file_size >= 0);
    assert(fseek(file, 0, SEEK_SET) == 0);
    *out_data = malloc((size_t)file_size);
    assert(*out_data != NULL);
    assert(fread(*out_data, 1, (size_t)file_size, file) == (size_t)file_size);
    fclose(file);
    *out_len = (size_t)file_size;
}

static void init_fixture(char root_dir[256], char encoder_path[512], char head_path[512]) {
    char template[] = "/tmp/tagw_artifact_XXXXXX";
    char models_dir[512];
    uint32_t component_id = 0;

    assert(mkdtemp(template) != NULL);
    assert(snprintf(root_dir, 256, "%s", template) < 256);
    assert(snprintf(g_storage_dir, sizeof(g_storage_dir), "%s", root_dir) < (int)sizeof(g_storage_dir));
    assert(snprintf(models_dir, sizeof(models_dir), "%s/models", root_dir) < (int)sizeof(models_dir));
    assert(snprintf(encoder_path, 512, "%s/models/risk_encoder.json", root_dir) < 512);
    assert(snprintf(head_path, 512, "%s/models/risk_head.bin", root_dir) < 512);
    assert(mkdir(models_dir, 0700) == 0);

    write_valid_encoder(encoder_path);
    write_valid_head(head_path);
    assert(risk_encoder_load(encoder_path, &g_risk_encoder) == 0);
    assert(risk_head_load(head_path, &g_risk_head) == 0);
    measurement_log_init(&g_measurement_log);
    component_registry_init(&g_component_registry);
    g_runtime_storage_state = STORAGE_READY;
    g_secure_inference_generation = 3;
    g_force_persist_failure = 0;
    g_session_invalidate_calls = 0;
    memset(g_runtime_measurement, 0x5A, sizeof(g_runtime_measurement));
    assert(component_load(&g_component_registry, "risk_encoder", g_risk_encoder.measurement, &component_id) == 0);
    assert(component_load(&g_component_registry, "risk_head", g_risk_head.measurement, &component_id) == 0);
}

static void cleanup_fixture(const char *root_dir) {
    char models_dir[512];
    char encoder_path[512];
    char head_path[512];

    risk_encoder_free(&g_risk_encoder);
    risk_head_free(&g_risk_head);
    assert(snprintf(models_dir, sizeof(models_dir), "%s/models", root_dir) < (int)sizeof(models_dir));
    assert(snprintf(encoder_path, sizeof(encoder_path), "%s/risk_encoder.json", models_dir) < (int)sizeof(encoder_path));
    assert(snprintf(head_path, sizeof(head_path), "%s/risk_head.bin", models_dir) < (int)sizeof(head_path));
    remove(encoder_path);
    remove(head_path);
    rmdir(models_dir);
    rmdir(root_dir);
}

static void read_response_payload(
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

static void read_response(int fd, uint8_t expected_cmd, uint8_t *status_out) {
    uint8_t payload[64];
    uint32_t payload_len = 0;

    read_response_payload(fd, expected_cmd, payload, sizeof(payload), &payload_len);
    assert(payload_len >= 1);
    *status_out = payload[0];
}

static void test_invalid_provision_keeps_existing_runtime(void) {
    char root_dir[256];
    char encoder_path[512];
    char head_path[512];
    char staged_path[512];
    uint8_t *original_head = NULL;
    size_t original_head_len = 0;
    uint8_t payload[64];
    uint8_t status = STATUS_OK;
    int sockets[2];

    init_fixture(root_dir, encoder_path, head_path);
    read_file_bytes(head_path, &original_head, &original_head_len);
    assert(snprintf(staged_path, sizeof(staged_path), "%s.tmp", head_path) < (int)sizeof(staged_path));

    payload[0] = 9;
    memcpy(payload + 1, "risk_head", 9);
    memcpy(payload + 10, "bad-head", 8);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_provision_artifact(sockets[0], payload, 18) == 0);
    read_response(sockets[1], CMD_PROVISION_ARTIFACT, &status);
    assert(status == STATUS_ERROR);
    assert(g_secure_inference_generation == 3);
    assert(g_session_invalidate_calls == 0);
    assert(g_risk_head.loaded == 1);
    assert(component_lookup_by_name(&g_component_registry, "risk_head") != NULL);
    assert(access(staged_path, F_OK) != 0);

    {
        uint8_t *current_head = NULL;
        size_t current_head_len = 0;

        read_file_bytes(head_path, &current_head, &current_head_len);
        assert(current_head_len == original_head_len);
        assert(memcmp(current_head, original_head, current_head_len) == 0);
        free(current_head);
    }

    free(original_head);
    close(sockets[0]);
    close(sockets[1]);
    cleanup_fixture(root_dir);
}

static void test_revoke_rollback_restores_previous_runtime(void) {
    char root_dir[256];
    char encoder_path[512];
    char head_path[512];
    uint8_t *original_head = NULL;
    size_t original_head_len = 0;
    uint8_t payload[4];
    uint8_t status = STATUS_OK;
    ComponentEntry *entry;
    int sockets[2];

    init_fixture(root_dir, encoder_path, head_path);
    read_file_bytes(head_path, &original_head, &original_head_len);
    entry = component_lookup_by_name(&g_component_registry, "risk_head");
    assert(entry != NULL);
    ta_write_u32_le(payload, entry->id);
    g_force_persist_failure = 1;

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_revoke_artifact(sockets[0], payload, sizeof(payload)) == 0);
    read_response(sockets[1], CMD_REVOKE_ARTIFACT, &status);
    assert(status == STATUS_ERROR);
    assert(g_secure_inference_generation == 3);
    assert(g_session_invalidate_calls == 0);
    assert(g_risk_head.loaded == 1);
    assert(component_lookup_by_name(&g_component_registry, "risk_head") != NULL);
    assert(access(head_path, F_OK) == 0);
    assert(measurement_log_count(&g_measurement_log) == 0);

    {
        uint8_t *current_head = NULL;
        size_t current_head_len = 0;

        read_file_bytes(head_path, &current_head, &current_head_len);
        assert(current_head_len == original_head_len);
        assert(memcmp(current_head, original_head, current_head_len) == 0);
        free(current_head);
    }

    g_force_persist_failure = 0;
    free(original_head);
    close(sockets[0]);
    close(sockets[1]);
    cleanup_fixture(root_dir);
}

static void test_successful_provision_updates_runtime_and_response(void) {
    char root_dir[256];
    char encoder_path[512];
    char head_path[512];
    uint8_t *head_bytes = NULL;
    size_t head_len = 0;
    uint8_t payload[512];
    uint8_t response[64];
    uint32_t response_len = 0;
    uint32_t component_id = 0;
    int sockets[2];

    init_fixture(root_dir, encoder_path, head_path);
    read_file_bytes(head_path, &head_bytes, &head_len);
    assert(head_len + 10 <= sizeof(payload));
    payload[0] = 9;
    memcpy(payload + 1, "risk_head", 9);
    memcpy(payload + 10, head_bytes, head_len);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_provision_artifact(sockets[0], payload, (uint32_t)(10 + head_len)) == 0);
    read_response_payload(sockets[1], CMD_PROVISION_ARTIFACT, response, sizeof(response), &response_len);
    assert(response_len == 37);
    assert(response[0] == STATUS_OK);
    component_id = ta_read_u32_le(response + 1);
    assert(component_id != 0);
    assert(g_secure_inference_generation == 4);
    assert(g_session_invalidate_calls == 1);
    assert(component_lookup_by_name(&g_component_registry, "risk_head") != NULL);
    assert(measurement_log_count(&g_measurement_log) == 3);
    assert(memcmp(response + 5, g_risk_head.measurement, SHA256_DIGEST_SIZE) == 0);

    free(head_bytes);
    close(sockets[0]);
    close(sockets[1]);
    cleanup_fixture(root_dir);
}

static void test_successful_revoke_removes_component_and_cleans_backup(void) {
    char root_dir[256];
    char encoder_path[512];
    char head_path[512];
    char backup_path[512];
    uint8_t payload[4];
    uint8_t status = STATUS_ERROR;
    ComponentEntry *entry;
    int sockets[2];

    init_fixture(root_dir, encoder_path, head_path);
    assert(snprintf(backup_path, sizeof(backup_path), "%s.bak", head_path) < (int)sizeof(backup_path));
    entry = component_lookup_by_name(&g_component_registry, "risk_head");
    assert(entry != NULL);
    ta_write_u32_le(payload, entry->id);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_revoke_artifact(sockets[0], payload, sizeof(payload)) == 0);
    read_response(sockets[1], CMD_REVOKE_ARTIFACT, &status);
    assert(status == STATUS_OK);
    assert(g_secure_inference_generation == 4);
    assert(g_session_invalidate_calls == 1);
    assert(component_lookup_by_name(&g_component_registry, "risk_head") == NULL);
    assert(access(head_path, F_OK) != 0);
    assert(access(backup_path, F_OK) != 0);
    assert(measurement_log_count(&g_measurement_log) == 2);

    close(sockets[0]);
    close(sockets[1]);
    cleanup_fixture(root_dir);
}

int main(void) {
    test_invalid_provision_keeps_existing_runtime();
    test_revoke_rollback_restores_previous_runtime();
    test_successful_provision_updates_runtime_and_response();
    test_successful_revoke_removes_component_and_cleans_backup();
    puts("PASS: ta_handlers_artifact tests");
    return 0;
}
