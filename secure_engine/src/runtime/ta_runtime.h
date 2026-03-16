/**
 * @file ta_runtime.h
 * @brief Shared runtime state and utility helpers for mock_ta.
 */

#ifndef TAGW_TA_RUNTIME_H
#define TAGW_TA_RUNTIME_H

#include "component_registry.h"
#include "crypto_openssl.h"
#include "hmac_sha256.h"
#include "measurement_log.h"
#include "risk_encoder.h"
#include "risk_head.h"
#include "runtime_state.h"
#include "shmem_registry.h"

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

extern uint8_t g_audit_key[32];
extern uint8_t g_attest_key[32];
extern char g_attest_private_key_path[512];
extern uint8_t g_runtime_measurement[SHA256_DIGEST_SIZE];
extern MeasurementLog g_measurement_log;
extern ComponentRegistry g_component_registry;
extern int g_sandbox_locked;
extern char g_storage_dir[512];
extern char g_verifier_dir[512];
extern RiskEncoder g_risk_encoder;
extern RiskHead g_risk_head;
extern ShmemRegistry g_shmem_registry;
extern int g_audit_key_loaded;
extern int g_attest_key_loaded;
extern volatile sig_atomic_t g_running;

typedef struct {
    const char *exe_path;
    const char *config_path;
    const char *storage_dir;
    const char *verifier_dir;
} TaRuntimeConfig;

void ta_bytes_to_hex(const uint8_t *src, size_t src_len, char *dst, size_t dst_len);
int ta_load_key(const char *path, uint8_t *key, size_t key_len);
void ta_sha256_file_digest(const char *path, uint8_t digest[SHA256_DIGEST_SIZE]);
void ta_write_u32_le(uint8_t out[4], uint32_t value);
void ta_write_f32_le(uint8_t out[4], float value);
uint32_t ta_read_u32_le(const uint8_t in[4]);
float ta_read_f32_le(const uint8_t in[4]);
uint32_t ta_component_load_epoch(const char *name);
void ta_compute_runtime_measurement(const char *exe_path, const char *storage_dir);
int ta_compute_runtime_binding_hash(uint8_t digest[SHA256_DIGEST_SIZE]);
int ta_runtime_binding_hash_hex(char *out, size_t out_len);
int ta_compute_execution_binding_runtime_hash(uint8_t digest[SHA256_DIGEST_SIZE]);
int ta_execution_binding_runtime_hash_hex(char *out, size_t out_len);
void ta_derive_capability_key(uint8_t out_key[SHA256_DIGEST_SIZE]);
int ta_reload_secure_inference_components(void);
int ta_persist_runtime_state_and_refresh_measurement(const char *label);
int ta_runtime_bootstrap(const TaRuntimeConfig *config, uint8_t capability_key[SHA256_DIGEST_SIZE]);
void ta_runtime_shutdown(void);

#endif /* TAGW_TA_RUNTIME_H */
