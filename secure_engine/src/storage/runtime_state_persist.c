/**
 * @file runtime_state_persist.c
 * @brief Persist path for measurement-bound runtime state.
 */

#include "runtime_state_internal.h"

int runtime_state_persist(const char *storage_dir) {
    char label[64];
    PersistedRuntimeState state;
    uint8_t seal_measurement[SHA256_DIGEST_SIZE];

    if (!storage_dir || !g_attest_key_loaded || !g_audit_key_loaded || g_verifier_dir[0] == '\0') {
        fprintf(stderr, "ta: runtime_state_persist precondition failed\n");
        return -1;
    }
    if (measurement_log_count(&g_measurement_log) >= MAX_MEASUREMENT_EVENTS) {
        fprintf(stderr, "ta: runtime_state_persist measurement log is full\n");
        set_runtime_state_status(
            STORAGE_DEGRADED,
            STORAGE_REASON_PERSIST_FAILED,
            g_runtime_persisted_generation,
            g_runtime_witness_generation
        );
        return -1;
    }

    populate_state(&state);
    if (build_runtime_state_label("runtime_state_sync_gen", NULL, label) != 0) {
        return -1;
    }
    preview_sync_measurement(label, seal_measurement);
    if (persist_with_witness(storage_dir, &state, seal_measurement) != 0) {
        fprintf(stderr, "ta: runtime_state_persist witness commit failed\n");
        set_runtime_state_status(
            STORAGE_DEGRADED,
            STORAGE_REASON_PERSIST_FAILED,
            g_runtime_persisted_generation,
            g_runtime_witness_generation
        );
        return -1;
    }
    if (append_runtime_state_event(MEVT_RUNTIME_STATE_SYNC, label) != 0) {
        fprintf(stderr, "ta: runtime_state_persist sync event failed\n");
        set_runtime_state_status(
            STORAGE_DEGRADED,
            STORAGE_REASON_PERSIST_FAILED,
            state.secure_inference_generation,
            state.secure_inference_generation
        );
        return -1;
    }

    g_runtime_storage_state = STORAGE_READY;
    g_runtime_storage_reason = STORAGE_REASON_NONE;
    g_runtime_persisted_generation = state.secure_inference_generation;
    g_runtime_witness_generation = state.secure_inference_generation;
    return 0;
}
