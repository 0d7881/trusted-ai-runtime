/**
 * @file runtime_state.h
 * @brief Measurement-bound runtime state persistence.
 */

#ifndef TAGW_RUNTIME_STATE_H
#define TAGW_RUNTIME_STATE_H

#include <stdint.h>

typedef enum {
    STORAGE_UNINITIALIZED = 0,
    STORAGE_READY = 1,
    STORAGE_DEGRADED = 2,
} RuntimeStorageState;

typedef enum {
    STORAGE_REASON_NONE = 0,
    STORAGE_REASON_PERSIST_FAILED = 1,
    STORAGE_REASON_ROLLBACK_DETECTED = 2,
    STORAGE_REASON_UNSEAL_FAILED = 3,
    STORAGE_REASON_MEASUREMENT_MISMATCH = 4,
    STORAGE_REASON_WITNESS_INVALID = 5,
} RuntimeStorageReason;

extern uint32_t g_secure_inference_generation;
extern RuntimeStorageState g_runtime_storage_state;
extern RuntimeStorageReason g_runtime_storage_reason;
extern uint32_t g_runtime_persisted_generation;
extern uint32_t g_runtime_witness_generation;

int runtime_state_restore(const char *storage_dir);
int runtime_state_persist(const char *storage_dir);
const char *runtime_storage_state_name(RuntimeStorageState state);
const char *runtime_storage_reason_name(RuntimeStorageReason reason);

#endif /* TAGW_RUNTIME_STATE_H */
