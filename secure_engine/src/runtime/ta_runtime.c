/**
 * @file ta_runtime.c
 * @brief Shared runtime state and utility helpers for mock_ta.
 */

#include "ta_runtime.h"

#include "policy_core.h"
#include "redact.h"
#include "execution_proof_store.h"
#include "securec_shim.h"
#include "session_mgr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

uint32_t ta_component_load_epoch(const char *name) {
    ComponentEntry *entry = component_lookup_by_name(&g_component_registry, name);

    return entry ? entry->load_epoch : 0;
}

static int ta_set_storage_dir(const char *storage_dir) {
    size_t dir_len;

    if (!storage_dir) return -1;
    dir_len = strlen(storage_dir);
    if (dir_len == 0 || dir_len >= sizeof(g_storage_dir)) return -1;
    if (memcpy_s(g_storage_dir, sizeof(g_storage_dir), storage_dir, dir_len + 1) != EOK) return -1;
    if (snprintf_s(
            g_attest_private_key_path,
            sizeof(g_attest_private_key_path),
            sizeof(g_attest_private_key_path) - 1,
            "%s/attest_private.pem",
            g_storage_dir) < 0) {
        g_storage_dir[0] = '\0';
        return -1;
    }
    return 0;
}

static int ta_set_verifier_dir(const char *verifier_dir) {
    size_t dir_len;

    if (!verifier_dir) return -1;
    dir_len = strlen(verifier_dir);
    if (dir_len == 0 || dir_len >= sizeof(g_verifier_dir)) return -1;
    return memcpy_s(g_verifier_dir, sizeof(g_verifier_dir), verifier_dir, dir_len + 1) == EOK ? 0 : -1;
}

static int ta_load_runtime_key(
    const char *file_name,
    uint8_t *key,
    size_t key_len,
    int *loaded_flag
) {
    char key_path[512];
    int written = snprintf(key_path, sizeof(key_path), "%s/%s", g_storage_dir, file_name);

    if (written < 0 || (size_t)written >= sizeof(key_path)) return -1;
    if (ta_load_key(key_path, key, key_len) != 0) return -1;
    *loaded_flag = 1;
    return 0;
}

static int ta_load_secure_storage_keys(void) {
    static const uint8_t audit_label[] = "audit-hmac-key-v1";

    g_audit_key_loaded = 0;
    g_attest_key_loaded = 0;
    if (ta_load_runtime_key("root_key", g_attest_key, sizeof(g_attest_key), &g_attest_key_loaded) != 0) {
        return -1;
    }
    hmac_sha256(g_attest_key, sizeof(g_attest_key), audit_label, sizeof(audit_label) - 1, g_audit_key);
    g_audit_key_loaded = 1;
    {
        FILE *key_file = fopen(g_attest_private_key_path, "rb");

        if (!key_file) return -1;
        fclose(key_file);
    }
    return 0;
}

static void ta_register_loaded_component(
    const char *name,
    const uint8_t measurement[SHA256_DIGEST_SIZE]
) {
    ComponentEntry *entry;
    uint32_t component_id;

    if (component_load(&g_component_registry, name, measurement, &component_id) != 0) return;
    entry = component_lookup(&g_component_registry, component_id);
    if (!entry) return;
    measurement_log_extend_with_metadata(
        &g_measurement_log,
        MEVT_COMPONENT_LOAD,
        measurement,
        name,
        g_secure_inference_generation,
        entry->load_epoch,
        0,
        EXECUTION_INPUT_ORIGIN_NONE
    );
    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);
}

static void ta_restore_or_initialize_runtime_state(void) {
    if (runtime_state_restore(g_storage_dir) != 0) {
        fprintf(stderr, "ta: runtime state restore failed; secure inference degraded\n");
        return;
    }
    if (g_runtime_storage_state != STORAGE_UNINITIALIZED) return;

    g_secure_inference_generation = (g_risk_encoder.loaded && g_risk_head.loaded) ? 1u : 0u;
    if (runtime_state_persist(g_storage_dir) == 0) {
        g_runtime_storage_state = STORAGE_READY;
        return;
    }
    g_runtime_storage_state = STORAGE_DEGRADED;
}

void ta_bytes_to_hex(const uint8_t *src, size_t src_len, char *dst, size_t dst_len) {
    static const char HEX[] = "0123456789abcdef";

    if (dst_len < src_len * 2 + 1) return;
    for (size_t i = 0; i < src_len; i++) {
        dst[i * 2] = HEX[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = HEX[src[i] & 0x0F];
    }
    dst[src_len * 2] = '\0';
}

int ta_load_key(const char *path, uint8_t *key, size_t key_len) {
    FILE *file = fopen(path, "rb");
    size_t read_len;

    if (!file) return -1;
    read_len = fread(key, 1, key_len, file);
    fclose(file);
    return read_len == key_len ? 0 : -1;
}

void ta_sha256_file_digest(const char *path, uint8_t digest[SHA256_DIGEST_SIZE]) {
    sha256_ctx ctx;
    FILE *file = fopen(path, "rb");
    uint8_t buffer[4096];
    size_t read_len;

    sha256_init(&ctx);
    if (file) {
        while ((read_len = fread(buffer, 1, sizeof(buffer), file)) > 0) {
            sha256_update(&ctx, buffer, read_len);
        }
        fclose(file);
    }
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

void ta_compute_runtime_measurement(const char *exe_path, const char *storage_dir) {
    char rules_path[512];
    uint8_t digest[SHA256_DIGEST_SIZE];

    measurement_log_init(&g_measurement_log);

    ta_sha256_file_digest(exe_path, digest);
    measurement_log_extend(&g_measurement_log, MEVT_RUNTIME_BINARY, digest, exe_path);

    snprintf(rules_path, sizeof(rules_path), "%s/rules.json", storage_dir);
    ta_sha256_file_digest(rules_path, digest);
    measurement_log_extend(&g_measurement_log, MEVT_POLICY_RULES, digest, "rules.json");

    if (g_risk_head.loaded) {
        memcpy(digest, g_risk_head.measurement, SHA256_DIGEST_SIZE);
        measurement_log_extend(&g_measurement_log, MEVT_RISK_HEAD_LOAD, digest, "risk_head");
    }
    if (g_risk_encoder.loaded) {
        memcpy(digest, g_risk_encoder.measurement, SHA256_DIGEST_SIZE);
        measurement_log_extend(&g_measurement_log, MEVT_RISK_ENCODER_LOAD, digest, "risk_encoder");
    }

    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);
}

static int ta_compute_binding_hash(
    uint8_t digest[SHA256_DIGEST_SIZE],
    int include_runtime_measurement
) {
    static const uint8_t ZERO_DIGEST[SHA256_DIGEST_SIZE] = {0};
    uint8_t word[4];
    sha256_ctx ctx;

    if (!digest) return -1;

    sha256_init(&ctx);
    if (include_runtime_measurement) {
        sha256_update(&ctx, g_runtime_measurement, SHA256_DIGEST_SIZE);
    }
    sha256_update(
        &ctx,
        g_risk_encoder.loaded ? g_risk_encoder.measurement : ZERO_DIGEST,
        SHA256_DIGEST_SIZE
    );
    sha256_update(
        &ctx,
        g_risk_head.loaded ? g_risk_head.measurement : ZERO_DIGEST,
        SHA256_DIGEST_SIZE
    );
    ta_write_u32_le(word, g_secure_inference_generation);
    sha256_update(&ctx, word, sizeof(word));
    ta_write_u32_le(word, ta_component_load_epoch("risk_encoder"));
    sha256_update(&ctx, word, sizeof(word));
    ta_write_u32_le(word, ta_component_load_epoch("risk_head"));
    sha256_update(&ctx, word, sizeof(word));
    word[0] = (uint8_t)g_runtime_storage_state;
    sha256_update(&ctx, word, 1);
    word[0] = (uint8_t)g_runtime_storage_reason;
    sha256_update(&ctx, word, 1);
    ta_write_u32_le(word, g_runtime_persisted_generation);
    sha256_update(&ctx, word, sizeof(word));
    ta_write_u32_le(word, g_runtime_witness_generation);
    sha256_update(&ctx, word, sizeof(word));
    sha256_final(&ctx, digest);
    return 0;
}

int ta_compute_runtime_binding_hash(uint8_t digest[SHA256_DIGEST_SIZE]) {
    return ta_compute_binding_hash(digest, 1);
}

int ta_runtime_binding_hash_hex(char *out, size_t out_len) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    if (!out || out_len < SHA256_DIGEST_SIZE * 2 + 1) return -1;
    if (ta_compute_runtime_binding_hash(digest) != 0) return -1;
    ta_bytes_to_hex(digest, sizeof(digest), out, out_len);
    return 0;
}

int ta_compute_execution_binding_runtime_hash(uint8_t digest[SHA256_DIGEST_SIZE]) {
    return ta_compute_binding_hash(digest, 0);
}

int ta_execution_binding_runtime_hash_hex(char *out, size_t out_len) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    if (!out || out_len < SHA256_DIGEST_SIZE * 2 + 1) return -1;
    if (ta_compute_execution_binding_runtime_hash(digest) != 0) return -1;
    ta_bytes_to_hex(digest, sizeof(digest), out, out_len);
    return 0;
}

void ta_derive_capability_key(uint8_t out_key[SHA256_DIGEST_SIZE]) {
    const uint8_t label[] = "capability-key-v1";

    hmac_sha256(g_attest_key, sizeof(g_attest_key), label, sizeof(label) - 1, out_key);
}

int ta_reload_secure_inference_components(void) {
    char encoder_path[512];
    char head_path[512];
    static const char encoder_suffix[] = "/models/risk_encoder.json";
    static const char head_suffix[] = "/models/risk_head.bin";

    if (strlen(g_storage_dir) + sizeof(encoder_suffix) > sizeof(encoder_path)) return -1;
    if (strlen(g_storage_dir) + sizeof(head_suffix) > sizeof(head_path)) return -1;

    risk_encoder_free(&g_risk_encoder);
    risk_head_free(&g_risk_head);

    memcpy(encoder_path, g_storage_dir, strlen(g_storage_dir));
    memcpy(encoder_path + strlen(g_storage_dir), encoder_suffix, sizeof(encoder_suffix));
    memcpy(head_path, g_storage_dir, strlen(g_storage_dir));
    memcpy(head_path + strlen(g_storage_dir), head_suffix, sizeof(head_suffix));

    if (risk_encoder_load(encoder_path, &g_risk_encoder) != 0) {
        risk_encoder_free(&g_risk_encoder);
    }
    if (risk_head_load(head_path, &g_risk_head) != 0) {
        risk_head_free(&g_risk_head);
    }

    return (g_risk_encoder.loaded && g_risk_head.loaded) ? 0 : -1;
}

int ta_persist_runtime_state_and_refresh_measurement(const char *label) {
    (void)label;
    if (runtime_state_persist(g_storage_dir) != 0) {
        g_runtime_storage_state = STORAGE_DEGRADED;
        return -1;
    }
    return 0;
}

int ta_runtime_bootstrap(
    const TaRuntimeConfig *config,
    uint8_t capability_key[SHA256_DIGEST_SIZE]
) {
    if (!config || !config->exe_path || !config->config_path || !config->storage_dir || !config->verifier_dir) {
        return -1;
    }
    if (ta_set_storage_dir(config->storage_dir) != 0) return -1;
    if (ta_set_verifier_dir(config->verifier_dir) != 0) return -1;

    if (policy_init(config->config_path) != 0) {
        fprintf(stderr, "ta: policy_init failed\n");
        goto error;
    }
    if (redact_init(config->config_path) != 0) {
        fprintf(stderr, "ta: redact_init failed\n");
        goto error;
    }
    if (ta_load_secure_storage_keys() != 0) {
        fprintf(stderr, "ta: secure storage keys are missing\n");
        goto error;
    }

    component_registry_init(&g_component_registry);
    shmem_registry_init(&g_shmem_registry);
    if (ta_reload_secure_inference_components() != 0) {
        fprintf(
            stderr,
            "ta: secure inference pipeline not fully provisioned in %s/models\n",
            g_storage_dir
        );
    }

    ta_compute_runtime_measurement(config->exe_path, g_storage_dir);
    ta_derive_capability_key(capability_key);
    session_mgr_init(capability_key, SHA256_DIGEST_SIZE);
    execution_proof_store_init(capability_key, SHA256_DIGEST_SIZE);

    if (g_risk_encoder.loaded) {
        ta_register_loaded_component("risk_encoder", g_risk_encoder.measurement);
    }
    if (g_risk_head.loaded) {
        ta_register_loaded_component("risk_head", g_risk_head.measurement);
    }
    ta_restore_or_initialize_runtime_state();
    return 0;

error:
    ta_runtime_shutdown();
    return -1;
}

void ta_runtime_shutdown(void) {
    shmem_registry_reset(&g_shmem_registry);
    session_mgr_reset();
    execution_proof_store_reset();
    policy_cleanup();
    redact_cleanup();
    risk_encoder_free(&g_risk_encoder);
    risk_head_free(&g_risk_head);
    component_registry_init(&g_component_registry);
    measurement_log_init(&g_measurement_log);
    memset(g_runtime_measurement, 0, sizeof(g_runtime_measurement));
    memset(g_audit_key, 0, sizeof(g_audit_key));
    memset(g_attest_key, 0, sizeof(g_attest_key));
    memset(g_storage_dir, 0, sizeof(g_storage_dir));
    memset(g_verifier_dir, 0, sizeof(g_verifier_dir));
    memset(g_attest_private_key_path, 0, sizeof(g_attest_private_key_path));
    g_audit_key_loaded = 0;
    g_attest_key_loaded = 0;
    g_sandbox_locked = 0;
}
