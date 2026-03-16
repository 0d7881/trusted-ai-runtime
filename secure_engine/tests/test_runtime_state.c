#define _POSIX_C_SOURCE 200809L

/**
 * @file test_runtime_state.c
 * @brief Runtime state persistence tests for sealed state and verifier witness semantics.
 */

#include "measurement_log.h"
#include "runtime_state.h"
#include "ta_runtime.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

typedef struct {
    char root_dir[256];
    char storage_dir[512];
    char verifier_dir[512];
    char state_path[512];
    char witness_path[512];
} RuntimeStateFixture;

static void init_fixture(RuntimeStateFixture *fixture) {
    char template[] = "/tmp/runtime_state_XXXXXX";

    assert(mkdtemp(template) != NULL);
    assert(snprintf(fixture->root_dir, sizeof(fixture->root_dir), "%s", template) < (int)sizeof(fixture->root_dir));
    assert(snprintf(fixture->storage_dir, sizeof(fixture->storage_dir), "%s/storage", fixture->root_dir) <
           (int)sizeof(fixture->storage_dir));
    assert(snprintf(fixture->verifier_dir, sizeof(fixture->verifier_dir), "%s/verifier", fixture->root_dir) <
           (int)sizeof(fixture->verifier_dir));
    assert(snprintf(fixture->state_path, sizeof(fixture->state_path), "%s/runtime_state.sealed", fixture->storage_dir) <
           (int)sizeof(fixture->state_path));
    assert(snprintf(
               fixture->witness_path,
               sizeof(fixture->witness_path),
               "%s/runtime_state_witness.jsonl",
               fixture->verifier_dir) < (int)sizeof(fixture->witness_path));
    assert(mkdir(fixture->storage_dir, 0700) == 0);
    assert(mkdir(fixture->verifier_dir, 0700) == 0);

    memset(g_attest_key, 0x11, sizeof(g_attest_key));
    memset(g_audit_key, 0x22, sizeof(g_audit_key));
    g_attest_key_loaded = 1;
    g_audit_key_loaded = 1;
    memset(g_runtime_measurement, 0, sizeof(g_runtime_measurement));
    measurement_log_init(&g_measurement_log);
    memset(&g_risk_encoder, 0, sizeof(g_risk_encoder));
    memset(&g_risk_head, 0, sizeof(g_risk_head));
    g_risk_encoder.loaded = 1;
    g_risk_head.loaded = 1;
    memset(g_risk_encoder.measurement, 0x33, sizeof(g_risk_encoder.measurement));
    memset(g_risk_head.measurement, 0x44, sizeof(g_risk_head.measurement));
    assert(snprintf(g_verifier_dir, sizeof(g_verifier_dir), "%s", fixture->verifier_dir) < (int)sizeof(g_verifier_dir));

    g_secure_inference_generation = 3;
    g_runtime_storage_state = STORAGE_READY;
    g_runtime_storage_reason = STORAGE_REASON_NONE;
    g_runtime_persisted_generation = 0;
    g_runtime_witness_generation = 0;
}

static void reset_for_restore(void) {
    measurement_log_init(&g_measurement_log);
    memset(g_runtime_measurement, 0, sizeof(g_runtime_measurement));
    g_secure_inference_generation = 0;
    g_runtime_storage_state = STORAGE_UNINITIALIZED;
    g_runtime_storage_reason = STORAGE_REASON_NONE;
    g_runtime_persisted_generation = 0;
    g_runtime_witness_generation = 0;
}

static void cleanup_fixture(const RuntimeStateFixture *fixture) {
    char state_tmp_path[544];
    char witness_tmp_path[544];
    char state_backup_path[544];
    char witness_backup_path[544];

    assert(snprintf(state_tmp_path, sizeof(state_tmp_path), "%s.tmp", fixture->state_path) < (int)sizeof(state_tmp_path));
    assert(snprintf(
               witness_tmp_path,
               sizeof(witness_tmp_path),
               "%s.tmp",
               fixture->witness_path) < (int)sizeof(witness_tmp_path));
    assert(snprintf(
               state_backup_path,
               sizeof(state_backup_path),
               "%s.bak",
               fixture->state_path) < (int)sizeof(state_backup_path));
    assert(snprintf(
               witness_backup_path,
               sizeof(witness_backup_path),
               "%s.bak",
               fixture->witness_path) < (int)sizeof(witness_backup_path));

    remove(fixture->state_path);
    remove(fixture->witness_path);
    remove(state_tmp_path);
    remove(witness_tmp_path);
    remove(state_backup_path);
    remove(witness_backup_path);
    rmdir(fixture->storage_dir);
    rmdir(fixture->verifier_dir);
    rmdir(fixture->root_dir);
}

static void tamper_witness_signature(const char *path) {
    FILE *file = fopen(path, "rb");
    long file_size;
    char *content = NULL;
    char *signature = NULL;

    assert(file != NULL);
    assert(fseek(file, 0, SEEK_END) == 0);
    file_size = ftell(file);
    assert(file_size > 0);
    assert(fseek(file, 0, SEEK_SET) == 0);
    content = malloc((size_t)file_size + 1);
    assert(content != NULL);
    assert(fread(content, 1, (size_t)file_size, file) == (size_t)file_size);
    fclose(file);
    content[file_size] = '\0';
    signature = strstr(content, "\"signature\":\"");
    assert(signature != NULL);
    signature += strlen("\"signature\":\"");
    signature[0] = signature[0] == '0' ? '1' : '0';

    file = fopen(path, "wb");
    assert(file != NULL);
    assert(fwrite(content, 1, (size_t)file_size, file) == (size_t)file_size);
    fclose(file);
    free(content);
}

static void test_restore_without_state_is_uninitialized(void) {
    RuntimeStateFixture fixture;

    init_fixture(&fixture);
    reset_for_restore();
    assert(runtime_state_restore(fixture.storage_dir) == 0);
    assert(g_runtime_storage_state == STORAGE_UNINITIALIZED);
    assert(g_runtime_storage_reason == STORAGE_REASON_NONE);
    assert(g_secure_inference_generation == 0);
    cleanup_fixture(&fixture);
}

static void test_persist_then_restore_recovers_generation(void) {
    RuntimeStateFixture fixture;

    init_fixture(&fixture);
    assert(runtime_state_persist(fixture.storage_dir) == 0);
    reset_for_restore();
    assert(runtime_state_restore(fixture.storage_dir) == 0);
    assert(g_runtime_storage_state == STORAGE_READY);
    assert(g_runtime_storage_reason == STORAGE_REASON_NONE);
    assert(g_secure_inference_generation == 3);
    assert(g_runtime_persisted_generation == 3);
    assert(g_runtime_witness_generation == 3);
    cleanup_fixture(&fixture);
}

static void test_missing_state_with_witness_is_rollback_detected(void) {
    RuntimeStateFixture fixture;

    init_fixture(&fixture);
    assert(runtime_state_persist(fixture.storage_dir) == 0);
    assert(remove(fixture.state_path) == 0);
    reset_for_restore();
    assert(runtime_state_restore(fixture.storage_dir) == 0);
    assert(g_runtime_storage_state == STORAGE_DEGRADED);
    assert(g_runtime_storage_reason == STORAGE_REASON_ROLLBACK_DETECTED);
    assert(g_runtime_persisted_generation == 0);
    assert(g_runtime_witness_generation == 3);
    cleanup_fixture(&fixture);
}

static void test_invalid_witness_is_degraded(void) {
    RuntimeStateFixture fixture;

    init_fixture(&fixture);
    assert(runtime_state_persist(fixture.storage_dir) == 0);
    tamper_witness_signature(fixture.witness_path);
    reset_for_restore();
    assert(runtime_state_restore(fixture.storage_dir) == 0);
    assert(g_runtime_storage_state == STORAGE_DEGRADED);
    assert(g_runtime_storage_reason == STORAGE_REASON_WITNESS_INVALID);
    cleanup_fixture(&fixture);
}

static void test_measurement_mismatch_is_degraded(void) {
    RuntimeStateFixture fixture;

    init_fixture(&fixture);
    assert(runtime_state_persist(fixture.storage_dir) == 0);
    reset_for_restore();
    g_risk_head.measurement[0] ^= 0xFF;
    assert(runtime_state_restore(fixture.storage_dir) == 0);
    assert(g_runtime_storage_state == STORAGE_DEGRADED);
    assert(g_runtime_storage_reason == STORAGE_REASON_MEASUREMENT_MISMATCH);
    assert(g_runtime_persisted_generation == 3);
    assert(g_runtime_witness_generation == 3);
    cleanup_fixture(&fixture);
}

int main(void) {
    test_restore_without_state_is_uninitialized();
    test_persist_then_restore_recovers_generation();
    test_missing_state_with_witness_is_rollback_detected();
    test_invalid_witness_is_degraded();
    test_measurement_mismatch_is_degraded();
    puts("PASS: runtime_state tests");
    return 0;
}
