/**
 * @file runtime_state.c
 * @brief Rollback-evident runtime state persistence backed by sealed state and verifier witness.
 */

#include "runtime_state.h"

#include "crypto_openssl.h"
#include "risk_encoder.h"
#include "risk_head.h"
#include "sealed_storage.h"
#include "securec_shim.h"
#include "ta_runtime.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

uint32_t g_secure_inference_generation = 0;
RuntimeStorageState g_runtime_storage_state = STORAGE_UNINITIALIZED;
RuntimeStorageReason g_runtime_storage_reason = STORAGE_REASON_NONE;
uint32_t g_runtime_persisted_generation = 0;
uint32_t g_runtime_witness_generation = 0;

static void reset_runtime_tracking(void) {
    g_secure_inference_generation = 0;
    g_runtime_persisted_generation = 0;
    g_runtime_witness_generation = 0;
}

static void set_runtime_state_status(
    RuntimeStorageState state,
    RuntimeStorageReason reason,
    uint32_t persisted_generation,
    uint32_t witness_generation
) {
    g_runtime_storage_state = state;
    g_runtime_storage_reason = reason;
    g_runtime_persisted_generation = persisted_generation;
    g_runtime_witness_generation = witness_generation;
    if (state != STORAGE_READY) {
        g_secure_inference_generation = 0;
    }
}

static void bytes_to_hex_local(
    const uint8_t *src,
    size_t src_len,
    char *dst,
    size_t dst_len
) {
    static const char HEX[] = "0123456789abcdef";

    if (!src || !dst || dst_len < src_len * 2 + 1) return;
    for (size_t i = 0; i < src_len; i++) {
        dst[i * 2] = HEX[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = HEX[src[i] & 0x0F];
    }
    dst[src_len * 2] = '\0';
}

static int hex_to_bytes(
    const char *src,
    uint8_t *dst,
    size_t dst_len
) {
    static const signed char HEX_MAP[256] = {
        ['0'] = 0, ['1'] = 1, ['2'] = 2, ['3'] = 3, ['4'] = 4,
        ['5'] = 5, ['6'] = 6, ['7'] = 7, ['8'] = 8, ['9'] = 9,
        ['a'] = 10, ['b'] = 11, ['c'] = 12, ['d'] = 13, ['e'] = 14, ['f'] = 15,
    };

    if (!src || !dst) return -1;
    if (strlen(src) != dst_len * 2) return -1;
    for (size_t i = 0; i < dst_len; i++) {
        signed char high = HEX_MAP[(unsigned char)src[i * 2]];
        signed char low = HEX_MAP[(unsigned char)src[i * 2 + 1]];

        if (high < 0 || low < 0) return -1;
        dst[i] = (uint8_t)((high << 4) | low);
    }
    return 0;
}

static void hash_line_hex(const char *line, char out_hex[HEX_LEN + 1]) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    sha256((const uint8_t *)line, strlen(line), digest);
    bytes_to_hex_local(digest, sizeof(digest), out_hex, HEX_LEN + 1);
}

static void extend_measurement_preview(
    const uint8_t current_measurement[SHA256_DIGEST_SIZE],
    const uint8_t digest[SHA256_DIGEST_SIZE],
    uint8_t next_measurement[SHA256_DIGEST_SIZE]
) {
    uint8_t concat[SHA256_DIGEST_SIZE * 2];

    memcpy(concat, current_measurement, SHA256_DIGEST_SIZE);
    memcpy(concat + SHA256_DIGEST_SIZE, digest, SHA256_DIGEST_SIZE);
    sha256(concat, sizeof(concat), next_measurement);
}

static void runtime_state_measurements(
    uint8_t encoder_measurement[SHA256_DIGEST_SIZE],
    uint8_t head_measurement[SHA256_DIGEST_SIZE]
) {
    memset(encoder_measurement, 0, SHA256_DIGEST_SIZE);
    memset(head_measurement, 0, SHA256_DIGEST_SIZE);
    if (g_risk_encoder.loaded) {
        memcpy(encoder_measurement, g_risk_encoder.measurement, SHA256_DIGEST_SIZE);
    }
    if (g_risk_head.loaded) {
        memcpy(head_measurement, g_risk_head.measurement, SHA256_DIGEST_SIZE);
    }
}

static int build_state_path(const char *storage_dir, char out_path[PATH_CAP]) {
    return snprintf(out_path, PATH_CAP, "%s/runtime_state.sealed", storage_dir) >= PATH_CAP ? -1 : 0;
}

static int build_witness_path(char out_path[PATH_CAP]) {
    if (g_verifier_dir[0] == '\0') return -1;
    return snprintf(out_path, PATH_CAP, "%s/runtime_state_witness.jsonl", g_verifier_dir) >= PATH_CAP ? -1 : 0;
}

static int build_variant_path(const char *path, const char *suffix, char out_path[PATH_CAP]) {
    return snprintf(out_path, PATH_CAP, "%s%s", path, suffix) >= PATH_CAP ? -1 : 0;
}

static int read_file(const char *path, uint8_t **out_blob, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    long file_size;
    uint8_t *blob;
    size_t read_len;

    if (!file) return -1;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    file_size = ftell(file);
    if (file_size < 0) {
        fclose(file);
        return -1;
    }
    if (fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }

    blob = malloc((size_t)file_size);
    if (!blob) {
        fclose(file);
        return -1;
    }

    read_len = fread(blob, 1, (size_t)file_size, file);
    fclose(file);
    if (read_len != (size_t)file_size) {
        free(blob);
        return -1;
    }

    *out_blob = blob;
    *out_len = read_len;
    return 0;
}

static int write_fd_all(int fd, const uint8_t *blob, size_t blob_len) {
    size_t written = 0;

    while (written < blob_len) {
        ssize_t chunk = write(fd, blob + written, blob_len - written);

        if (chunk <= 0) return -1;
        written += (size_t)chunk;
    }
    return 0;
}

static int write_bytes_file(const char *path, const uint8_t *blob, size_t blob_len) {
    int fd = -1;

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd < 0) return -1;
    if (write_fd_all(fd, blob, blob_len) != 0) {
        close(fd);
        return -1;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return -1;
    }
    return close(fd) == 0 ? 0 : -1;
}

static void populate_state(PersistedRuntimeState *state) {
    memset(state, 0, sizeof(*state));
    state->version = RUNTIME_STATE_VERSION;
    state->secure_inference_generation = g_secure_inference_generation;
    runtime_state_measurements(state->encoder_measurement, state->head_measurement);
}

static int state_matches_runtime(const PersistedRuntimeState *state) {
    uint8_t encoder_measurement[SHA256_DIGEST_SIZE];
    uint8_t head_measurement[SHA256_DIGEST_SIZE];

    if (state->version != RUNTIME_STATE_VERSION) return -1;
    runtime_state_measurements(encoder_measurement, head_measurement);
    if (!crypto_constant_time_eq(state->encoder_measurement, encoder_measurement, SHA256_DIGEST_SIZE)) {
        return -1;
    }
    if (!crypto_constant_time_eq(state->head_measurement, head_measurement, SHA256_DIGEST_SIZE)) {
        return -1;
    }
    return 0;
}

static int build_unsigned_witness_json(
    const RuntimeStateWitness *record,
    char out[WITNESS_LINE_CAP]
) {
    return snprintf_s(
        out,
        WITNESS_LINE_CAP,
        WITNESS_LINE_CAP - 1,
        "{\"version\":%u,\"generation\":%u,\"measurement\":\"%s\","
        "\"encoder_measurement\":\"%s\",\"head_measurement\":\"%s\","
        "\"prev_hash\":\"%s\"}",
        record->version,
        record->generation,
        record->measurement_hex,
        record->encoder_measurement_hex,
        record->head_measurement_hex,
        record->prev_hash_hex
    ) < 0 ? -1 : 0;
}

static int build_signed_witness_line(
    const RuntimeStateWitness *record,
    char out[WITNESS_LINE_CAP]
) {
    return snprintf_s(
        out,
        WITNESS_LINE_CAP,
        WITNESS_LINE_CAP - 1,
        "{\"version\":%u,\"generation\":%u,\"measurement\":\"%s\","
        "\"encoder_measurement\":\"%s\",\"head_measurement\":\"%s\","
        "\"prev_hash\":\"%s\",\"signature\":\"%s\"}",
        record->version,
        record->generation,
        record->measurement_hex,
        record->encoder_measurement_hex,
        record->head_measurement_hex,
        record->prev_hash_hex,
        record->signature_hex
    ) < 0 ? -1 : 0;
}

static int sign_witness_body(const char *unsigned_json, char signature_hex[HEX_LEN + 1]) {
    uint8_t signature[SHA256_DIGEST_SIZE];

    if (!unsigned_json || !g_audit_key_loaded) return -1;
    hmac_sha256(g_audit_key, sizeof(g_audit_key), (const uint8_t *)unsigned_json, strlen(unsigned_json), signature);
    bytes_to_hex_local(signature, sizeof(signature), signature_hex, HEX_LEN + 1);
    crypto_secure_clear(signature, sizeof(signature));
    return 0;
}

static int parse_witness_line(const char *line, RuntimeStateWitness *record) {
    int matched;

    if (!line || !record) return -1;
    memset(record, 0, sizeof(*record));
    matched = sscanf(
        line,
        "{\"version\":%u,\"generation\":%u,\"measurement\":\"%64[0-9a-f]\","
        "\"encoder_measurement\":\"%64[0-9a-f]\",\"head_measurement\":\"%64[0-9a-f]\","
        "\"prev_hash\":\"%64[0-9a-f]\",\"signature\":\"%64[0-9a-f]\"}",
        &record->version,
        &record->generation,
        record->measurement_hex,
        record->encoder_measurement_hex,
        record->head_measurement_hex,
        record->prev_hash_hex,
        record->signature_hex
    );
    if (matched != 7) return -1;
    if (strlen(record->measurement_hex) != HEX_LEN) return -1;
    if (strlen(record->encoder_measurement_hex) != HEX_LEN) return -1;
    if (strlen(record->head_measurement_hex) != HEX_LEN) return -1;
    if (strlen(record->prev_hash_hex) != HEX_LEN) return -1;
    if (strlen(record->signature_hex) != HEX_LEN) return -1;
    return record->version == RUNTIME_STATE_WITNESS_VERSION ? 0 : -1;
}

static int load_last_witness_record(
    const char *path,
    RuntimeStateWitness *record,
    char last_hash_hex[HEX_LEN + 1],
    int *exists
) {
    FILE *file = NULL;
    char line[WITNESS_LINE_CAP];
    char expected_prev_hash[HEX_LEN + 1];
    RuntimeStateWitness current;
    int saw_line = 0;

    if (!record || !last_hash_hex || !exists) return -1;
    memset(record, 0, sizeof(*record));
    memset(last_hash_hex, 0, HEX_LEN + 1);
    memset(expected_prev_hash, '0', HEX_LEN);
    expected_prev_hash[HEX_LEN] = '\0';
    memcpy(last_hash_hex, expected_prev_hash, HEX_LEN + 1);
    *exists = 0;

    file = fopen(path, "rb");
    if (!file) return access(path, F_OK) == 0 ? -1 : 0;

    while (fgets(line, sizeof(line), file) != NULL) {
        char unsigned_json[WITNESS_LINE_CAP];
        char signature_hex[HEX_LEN + 1];
        char normalized_line[WITNESS_LINE_CAP];
        size_t line_len = strcspn(line, "\r\n");

        line[line_len] = '\0';
        if (line[0] == '\0') continue;
        saw_line = 1;
        if (line_len + 1 == sizeof(line) && line[line_len - 1] != '\0') {
            fclose(file);
            return -1;
        }
        if (parse_witness_line(line, &current) != 0) {
            fclose(file);
            return -1;
        }
        if (!crypto_constant_time_eq(current.prev_hash_hex, expected_prev_hash, HEX_LEN)) {
            fclose(file);
            return -1;
        }
        if (build_unsigned_witness_json(&current, unsigned_json) != 0) {
            fclose(file);
            return -1;
        }
        if (sign_witness_body(unsigned_json, signature_hex) != 0) {
            fclose(file);
            return -1;
        }
        if (!crypto_constant_time_eq(signature_hex, current.signature_hex, HEX_LEN)) {
            fclose(file);
            return -1;
        }
        if (build_signed_witness_line(&current, normalized_line) != 0) {
            fclose(file);
            return -1;
        }
        hash_line_hex(normalized_line, expected_prev_hash);
        *record = current;
        memcpy(last_hash_hex, expected_prev_hash, HEX_LEN + 1);
        *exists = 1;
    }

    fclose(file);
    if (!saw_line) {
        *exists = 0;
        memset(record, 0, sizeof(*record));
        memset(last_hash_hex, '0', HEX_LEN);
        last_hash_hex[HEX_LEN] = '\0';
    }
    return 0;
}

static int write_witness_temp(
    const char *tmp_path,
    const char *current_path,
    const char *line
) {
    int fd = -1;
    uint8_t *existing = NULL;
    size_t existing_len = 0;

    if (access(current_path, F_OK) == 0 && read_file(current_path, &existing, &existing_len) != 0) {
        return -1;
    }

    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        free(existing);
        return -1;
    }
    if ((existing_len > 0 && write_fd_all(fd, existing, existing_len) != 0) ||
        write_fd_all(fd, (const uint8_t *)line, strlen(line)) != 0 ||
        write_fd_all(fd, (const uint8_t *)"\n", 1) != 0 ||
        fsync(fd) != 0) {
        close(fd);
        free(existing);
        return -1;
    }
    free(existing);
    return close(fd) == 0 ? 0 : -1;
}

static int commit_state_and_witness_files(
    const char *state_path,
    const uint8_t *sealed_blob,
    size_t sealed_blob_len,
    const char *witness_path,
    const char *witness_line
) {
    char state_tmp_path[PATH_CAP];
    char witness_tmp_path[PATH_CAP];
    char state_backup_path[PATH_CAP];
    char witness_backup_path[PATH_CAP];
    int had_state = access(state_path, F_OK) == 0;
    int had_witness = access(witness_path, F_OK) == 0;
    int state_backed_up = 0;
    int witness_backed_up = 0;
    int state_committed = 0;
    int witness_committed = 0;

    if (build_variant_path(state_path, ".tmp", state_tmp_path) != 0) return -1;
    if (build_variant_path(witness_path, ".tmp", witness_tmp_path) != 0) return -1;
    if (build_variant_path(state_path, ".bak", state_backup_path) != 0) return -1;
    if (build_variant_path(witness_path, ".bak", witness_backup_path) != 0) return -1;

    remove(state_tmp_path);
    remove(witness_tmp_path);
    if (write_bytes_file(state_tmp_path, sealed_blob, sealed_blob_len) != 0) goto rollback;
    if (write_witness_temp(witness_tmp_path, witness_path, witness_line) != 0) goto rollback;

    remove(state_backup_path);
    remove(witness_backup_path);
    if (had_state) {
        if (rename(state_path, state_backup_path) != 0) goto rollback;
        state_backed_up = 1;
    }
    if (had_witness) {
        if (rename(witness_path, witness_backup_path) != 0) goto rollback;
        witness_backed_up = 1;
    }
    if (rename(state_tmp_path, state_path) != 0) goto rollback;
    state_committed = 1;
    if (rename(witness_tmp_path, witness_path) != 0) goto rollback;
    witness_committed = 1;

    if (state_backed_up) remove(state_backup_path);
    if (witness_backed_up) remove(witness_backup_path);
    return 0;

rollback:
    if (!state_committed) remove(state_tmp_path);
    if (!witness_committed) remove(witness_tmp_path);
    if (state_committed) {
        remove(state_path);
        if (state_backed_up) rename(state_backup_path, state_path);
    }
    if (witness_committed) {
        remove(witness_path);
        if (witness_backed_up) rename(witness_backup_path, witness_path);
    }
    if (!state_committed && state_backed_up) rename(state_backup_path, state_path);
    if (!witness_committed && witness_backed_up) rename(witness_backup_path, witness_path);
    return -1;
}

static int build_runtime_state_label(
    const char *prefix,
    const char *suffix,
    char out[64]
) {
    if (suffix) {
        return snprintf_s(out, 64, 63, "%s_%s", prefix, suffix) < 0 ? -1 : 0;
    }
    return snprintf_s(out, 64, 63, "%s_%u", prefix, g_secure_inference_generation) < 0 ? -1 : 0;
}

static int append_runtime_state_event(
    MeasurementEventType event_type,
    const char *label
) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    sha256((const uint8_t *)label, strlen(label), digest);
    if (measurement_log_extend_with_metadata(
            &g_measurement_log,
            event_type,
            digest,
            label,
            g_secure_inference_generation,
            0,
            0,
            EXECUTION_INPUT_ORIGIN_NONE) != 0) {
        return -1;
    }
    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);
    return 0;
}

static int preview_sync_measurement(
    const char *label,
    uint8_t measurement[SHA256_DIGEST_SIZE]
) {
    uint8_t digest[SHA256_DIGEST_SIZE];

    sha256((const uint8_t *)label, strlen(label), digest);
    extend_measurement_preview(g_runtime_measurement, digest, measurement);
    return 0;
}

static void populate_witness_record(
    const PersistedRuntimeState *state,
    const uint8_t measurement[SHA256_DIGEST_SIZE],
    const char *prev_hash_hex,
    RuntimeStateWitness *record
) {
    record->version = RUNTIME_STATE_WITNESS_VERSION;
    record->generation = state->secure_inference_generation;
    bytes_to_hex_local(measurement, SHA256_DIGEST_SIZE, record->measurement_hex, sizeof(record->measurement_hex));
    bytes_to_hex_local(
        state->encoder_measurement,
        SHA256_DIGEST_SIZE,
        record->encoder_measurement_hex,
        sizeof(record->encoder_measurement_hex)
    );
    bytes_to_hex_local(
        state->head_measurement,
        SHA256_DIGEST_SIZE,
        record->head_measurement_hex,
        sizeof(record->head_measurement_hex)
    );
    memcpy(record->prev_hash_hex, prev_hash_hex, HEX_LEN + 1);
}

static int persist_with_witness(
    const char *storage_dir,
    const PersistedRuntimeState *state,
    const uint8_t seal_measurement[SHA256_DIGEST_SIZE]
) {
    char state_path[PATH_CAP];
    char witness_path[PATH_CAP];
    char last_hash_hex[HEX_LEN + 1];
    char unsigned_json[WITNESS_LINE_CAP];
    char witness_line[WITNESS_LINE_CAP];
    RuntimeStateWitness last_record;
    RuntimeStateWitness current_record;
    uint8_t sealed_blob[sizeof(PersistedRuntimeState) + SEALED_OVERHEAD];
    size_t sealed_blob_len = sizeof(sealed_blob);
    int witness_exists = 0;

    if (build_state_path(storage_dir, state_path) != 0) return -1;
    if (build_witness_path(witness_path) != 0) return -1;
    if (load_last_witness_record(witness_path, &last_record, last_hash_hex, &witness_exists) != 0) return -1;
    if (sealed_store_seal(
            g_attest_key,
            sizeof(g_attest_key),
            seal_measurement,
            (const uint8_t *)state,
            sizeof(*state),
            sealed_blob,
            &sealed_blob_len) != 0) {
        return -1;
    }

    memset(&current_record, 0, sizeof(current_record));
    populate_witness_record(state, seal_measurement, last_hash_hex, &current_record);
    if (build_unsigned_witness_json(&current_record, unsigned_json) != 0) {
        crypto_secure_clear(sealed_blob, sizeof(sealed_blob));
        return -1;
    }
    if (sign_witness_body(unsigned_json, current_record.signature_hex) != 0) {
        crypto_secure_clear(sealed_blob, sizeof(sealed_blob));
        return -1;
    }
    if (build_signed_witness_line(&current_record, witness_line) != 0) {
        crypto_secure_clear(sealed_blob, sizeof(sealed_blob));
        return -1;
    }
    if (commit_state_and_witness_files(state_path, sealed_blob, sealed_blob_len, witness_path, witness_line) != 0) {
        crypto_secure_clear(sealed_blob, sizeof(sealed_blob));
        return -1;
    }

    crypto_secure_clear(sealed_blob, sizeof(sealed_blob));
    (void)witness_exists;
    return 0;
}

static int apply_degraded_reason(
    RuntimeStorageReason reason,
    uint32_t persisted_generation,
    uint32_t witness_generation
) {
    char label[64];
    const char *reason_name = runtime_storage_reason_name(reason);

    set_runtime_state_status(STORAGE_DEGRADED, reason, persisted_generation, witness_generation);
    if (build_runtime_state_label("runtime_state_degraded", reason_name, label) != 0) return -1;
    return append_runtime_state_event(MEVT_RUNTIME_STATE_DEGRADED, label);
}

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

const char *runtime_storage_state_name(RuntimeStorageState state) {
    switch (state) {
        case STORAGE_UNINITIALIZED:
            return "uninitialized";
        case STORAGE_READY:
            return "ready";
        case STORAGE_DEGRADED:
            return "degraded";
        default:
            return "unknown";
    }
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
