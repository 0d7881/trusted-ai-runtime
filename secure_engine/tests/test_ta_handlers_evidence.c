/**
 * @file test_ta_handlers_evidence.c
 * @brief Handler-level tests for evidence command contracts.
 */

#include "component_registry.h"
#include "measurement_log.h"
#include "ta_handlers.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <assert.h>
#include <signal.h>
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

void ta_bytes_to_hex(const uint8_t *src, size_t src_len, char *dst, size_t dst_len) {
    (void)src;
    (void)src_len;
    (void)dst;
    (void)dst_len;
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
    return 0;
}

const char *runtime_storage_reason_name(RuntimeStorageReason reason) {
    (void)reason;
    return "none";
}

void session_invalidate_all(void) {
}

void risk_encoder_free(RiskEncoder *encoder) {
    (void)encoder;
}

static void init_fixture(void) {
    uint8_t digest_a[SHA256_DIGEST_SIZE];
    uint8_t digest_b[SHA256_DIGEST_SIZE];
    uint32_t component_id = 0;

    memset(g_runtime_measurement, 0xA5, sizeof(g_runtime_measurement));
    memset(digest_a, 0x11, sizeof(digest_a));
    memset(digest_b, 0x22, sizeof(digest_b));
    memset(g_risk_head.measurement, 0x44, sizeof(g_risk_head.measurement));
    measurement_log_init(&g_measurement_log);
    component_registry_init(&g_component_registry);
    assert(measurement_log_extend(&g_measurement_log, MEVT_RUNTIME_BINARY, digest_a, "runtime") == 0);
    assert(measurement_log_extend_with_metadata(
               &g_measurement_log,
               MEVT_BUFFER_BIND,
               digest_b,
               "bind_buf_7",
               5,
               0,
               7,
               EXECUTION_INPUT_ORIGIN_SHARED_BUFFER) == 0);
    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);
    assert(component_load(&g_component_registry, "risk_encoder", digest_a, &component_id) == 0);
    assert(component_load(&g_component_registry, "risk_head", digest_b, &component_id) == 0);
}

static void read_payload(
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

static void test_measurement_log_contract(void) {
    uint8_t payload[2048];
    uint32_t payload_len = 0;
    int sockets[2];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_measurement_log(sockets[0]) == 0);
    read_payload(sockets[1], CMD_MEASUREMENT_LOG, payload, sizeof(payload), &payload_len);

    assert(payload[0] == STATUS_OK);
    assert(memcmp(payload + 1, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE) == 0);
    assert(ta_read_u32_le(payload + 1 + SHA256_DIGEST_SIZE) == measurement_log_count(&g_measurement_log));
    assert(payload_len > 1 + SHA256_DIGEST_SIZE + 4);
    {
        size_t first_event_pos = 1 + SHA256_DIGEST_SIZE + 4;

        assert(ta_read_u32_le(payload + first_event_pos + 4 + 1 + SHA256_DIGEST_SIZE) == 0);
        assert(ta_read_u32_le(payload + first_event_pos + 4 + 1 + SHA256_DIGEST_SIZE + 4) == 0);
        assert(ta_read_u32_le(payload + first_event_pos + 4 + 1 + SHA256_DIGEST_SIZE + 8) == 0);
        assert(payload[first_event_pos + 4 + 1 + SHA256_DIGEST_SIZE + 12] == 0);
        assert(payload[first_event_pos + 4 + 1 + SHA256_DIGEST_SIZE + 13] == 7);
    }

    {
        size_t second_event_pos =
            1 + SHA256_DIGEST_SIZE + 4 + 4 + 1 + SHA256_DIGEST_SIZE + 4 + 4 + 4 + 1 + 1 + 7;

        assert(payload[second_event_pos + 4] == MEVT_BUFFER_BIND);
        assert(ta_read_u32_le(payload + second_event_pos + 5 + SHA256_DIGEST_SIZE) == 5);
        assert(ta_read_u32_le(payload + second_event_pos + 5 + SHA256_DIGEST_SIZE + 4) == 0);
        assert(ta_read_u32_le(payload + second_event_pos + 5 + SHA256_DIGEST_SIZE + 8) == 7);
        assert(payload[second_event_pos + 5 + SHA256_DIGEST_SIZE + 12] == EXECUTION_INPUT_ORIGIN_SHARED_BUFFER);
        assert(payload[second_event_pos + 5 + SHA256_DIGEST_SIZE + 13] == 10);
        assert(memcmp(
                   payload + second_event_pos + 5 + SHA256_DIGEST_SIZE + 14,
                   "bind_buf_7",
                   10) == 0);
    }

    close(sockets[0]);
    close(sockets[1]);
}

static void test_component_status_contract(void) {
    uint8_t payload[2048];
    uint32_t payload_len = 0;
    int sockets[2];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(handle_component_status(sockets[0], NULL, 0) == 0);
    read_payload(sockets[1], CMD_COMPONENT_STATUS, payload, sizeof(payload), &payload_len);

    assert(payload[0] == STATUS_OK);
    assert(payload[1] == 2);
    assert(payload_len > 1 + 1);

    close(sockets[0]);
    close(sockets[1]);
}

int main(void) {
    printf("=== Evidence Handler Tests ===\n");
    init_fixture();

    test_measurement_log_contract();
    printf("  PASS: measurement log handler returns PCR and event count\n");

    test_component_status_contract();
    printf("  PASS: component status handler returns protected component entries\n");

    printf("=== All evidence handler tests passed ===\n");
    return 0;
}
