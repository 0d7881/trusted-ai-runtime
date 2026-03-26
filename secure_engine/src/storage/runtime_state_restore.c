/**
 * @file runtime_state_restore.c
 * @brief Restore path for measurement-bound runtime state.
 */

#include "runtime_state_internal.h"

int runtime_state_restore(const char *storage_dir) {
    char state_path[PATH_CAP];
    char witness_path[PATH_CAP];
    char label[64];
    uint8_t witness_measurement[SHA256_DIGEST_SIZE];
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    uint8_t plaintext[sizeof(PersistedRuntimeState)];
    size_t plain_len = sizeof(plaintext);
    PersistedRuntimeState state;
    RuntimeStateWitness witness;
    char last_hash_hex[HEX_LEN + 1];
    int witness_exists = 0;

    if (!storage_dir || !g_attest_key_loaded || !g_audit_key_loaded || g_verifier_dir[0] == '\0') {
        fprintf(stderr, "ta: runtime_state_restore precondition failed\n");
        return -1;
    }
    if (build_state_path(storage_dir, state_path) != 0) return -1;
    if (build_witness_path(witness_path) != 0) return -1;
    if (load_last_witness_record(witness_path, &witness, last_hash_hex, &witness_exists) != 0) {
        fprintf(stderr, "ta: runtime_state_restore witness invalid\n");
        reset_runtime_tracking();
        g_runtime_persisted_generation = 0;
        g_runtime_witness_generation = 0;
        return apply_degraded_reason(STORAGE_REASON_WITNESS_INVALID, 0, 0);
    }

    if (read_file(state_path, &blob, &blob_len) != 0) {
        if (!witness_exists) {
            reset_runtime_tracking();
            g_runtime_storage_state = STORAGE_UNINITIALIZED;
            g_runtime_storage_reason = STORAGE_REASON_NONE;
            return 0;
        }
        fprintf(stderr, "ta: runtime_state_restore rollback detected (missing sealed state)\n");
        reset_runtime_tracking();
        return apply_degraded_reason(STORAGE_REASON_ROLLBACK_DETECTED, 0, witness.generation);
    }

    if (!witness_exists) {
        fprintf(stderr, "ta: runtime_state_restore witness missing\n");
        free(blob);
        reset_runtime_tracking();
        return apply_degraded_reason(STORAGE_REASON_WITNESS_INVALID, 0, 0);
    }
    if (hex_to_bytes(witness.measurement_hex, witness_measurement, sizeof(witness_measurement)) != 0) {
        fprintf(stderr, "ta: runtime_state_restore witness measurement malformed\n");
        free(blob);
        reset_runtime_tracking();
        return apply_degraded_reason(STORAGE_REASON_WITNESS_INVALID, 0, 0);
    }

    if (sealed_store_unseal(
            g_attest_key,
            sizeof(g_attest_key),
            witness_measurement,
            blob,
            blob_len,
            plaintext,
            &plain_len) != 0 ||
        plain_len != sizeof(state)) {
        fprintf(stderr, "ta: runtime_state_restore unseal failed\n");
        free(blob);
        crypto_secure_clear(plaintext, sizeof(plaintext));
        reset_runtime_tracking();
        return apply_degraded_reason(STORAGE_REASON_UNSEAL_FAILED, 0, witness.generation);
    }
    free(blob);

    if (memcpy_s(&state, sizeof(state), plaintext, sizeof(state)) != EOK) {
        fprintf(stderr, "ta: runtime_state_restore plaintext copy failed\n");
        crypto_secure_clear(plaintext, sizeof(plaintext));
        reset_runtime_tracking();
        return apply_degraded_reason(STORAGE_REASON_UNSEAL_FAILED, 0, witness.generation);
    }
    crypto_secure_clear(plaintext, sizeof(plaintext));

    if (state.secure_inference_generation < witness.generation) {
        fprintf(stderr, "ta: runtime_state_restore rollback detected\n");
        reset_runtime_tracking();
        return apply_degraded_reason(
            STORAGE_REASON_ROLLBACK_DETECTED,
            state.secure_inference_generation,
            witness.generation
        );
    }
    if (state.secure_inference_generation > witness.generation) {
        fprintf(stderr, "ta: runtime_state_restore witness generation mismatch\n");
        reset_runtime_tracking();
        return apply_degraded_reason(
            STORAGE_REASON_WITNESS_INVALID,
            state.secure_inference_generation,
            witness.generation
        );
    }
    if (state_matches_runtime(&state) != 0) {
        fprintf(stderr, "ta: runtime_state_restore measurement mismatch\n");
        reset_runtime_tracking();
        return apply_degraded_reason(
            STORAGE_REASON_MEASUREMENT_MISMATCH,
            state.secure_inference_generation,
            witness.generation
        );
    }

    g_secure_inference_generation = state.secure_inference_generation;
    g_runtime_storage_state = STORAGE_READY;
    g_runtime_storage_reason = STORAGE_REASON_NONE;
    g_runtime_persisted_generation = state.secure_inference_generation;
    g_runtime_witness_generation = witness.generation;
    if (build_runtime_state_label("runtime_state_restore_gen", NULL, label) == 0) {
        (void)append_runtime_state_event(MEVT_RUNTIME_STATE_RESTORE, label);
    }
    return 0;
}
