/**
 * @file runtime_state_internal.h
 * @brief Internal helpers shared by runtime state restore and persist paths.
 */

#ifndef TAGW_RUNTIME_STATE_INTERNAL_H
#define TAGW_RUNTIME_STATE_INTERNAL_H

#include "crypto_openssl.h"
#include "risk_encoder.h"
#include "risk_head.h"
#include "runtime_state.h"
#include "sealed_storage.h"
#include "securec_shim.h"
#include "ta_runtime.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RUNTIME_STATE_VERSION 1u
#define RUNTIME_STATE_WITNESS_VERSION 1u
#define HEX_LEN 64
#define PATH_CAP 512
#define WITNESS_LINE_CAP 640

typedef struct {
    uint32_t version;
    uint32_t secure_inference_generation;
    uint8_t encoder_measurement[SHA256_DIGEST_SIZE];
    uint8_t head_measurement[SHA256_DIGEST_SIZE];
} PersistedRuntimeState;

typedef struct {
    uint32_t version;
    uint32_t generation;
    char measurement_hex[HEX_LEN + 1];
    char encoder_measurement_hex[HEX_LEN + 1];
    char head_measurement_hex[HEX_LEN + 1];
    char prev_hash_hex[HEX_LEN + 1];
    char signature_hex[HEX_LEN + 1];
} RuntimeStateWitness;

void reset_runtime_tracking(void);
void set_runtime_state_status(
    RuntimeStorageState state,
    RuntimeStorageReason reason,
    uint32_t persisted_generation,
    uint32_t witness_generation
);
int hex_to_bytes(const char *src, uint8_t *dst, size_t dst_len);
int build_state_path(const char *storage_dir, char out_path[PATH_CAP]);
int build_witness_path(char out_path[PATH_CAP]);
int read_file(const char *path, uint8_t **out_blob, size_t *out_len);
void populate_state(PersistedRuntimeState *state);
int state_matches_runtime(const PersistedRuntimeState *state);
int load_last_witness_record(
    const char *path,
    RuntimeStateWitness *record,
    char last_hash_hex[HEX_LEN + 1],
    int *exists
);
int build_runtime_state_label(const char *prefix, const char *suffix, char out[64]);
int append_runtime_state_event(MeasurementEventType event_type, const char *label);
int preview_sync_measurement(const char *label, uint8_t measurement[SHA256_DIGEST_SIZE]);
int persist_with_witness(
    const char *storage_dir,
    const PersistedRuntimeState *state,
    const uint8_t seal_measurement[SHA256_DIGEST_SIZE]
);
int apply_degraded_reason(
    RuntimeStorageReason reason,
    uint32_t persisted_generation,
    uint32_t witness_generation
);

#endif /* TAGW_RUNTIME_STATE_INTERNAL_H */
