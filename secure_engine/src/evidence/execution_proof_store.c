/**
 * @file execution_proof_store.c
 * @brief Short-lived Secure World execution proof store.
 */

#include "execution_proof_store.h"

#include "crypto_openssl.h"
#include "securec_shim.h"
#include "session_mgr.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef struct {
    char proof[EXECUTION_PROOF_HEX_LEN + 1];
    char execution_binding_json[MAX_EXECUTION_BINDING_JSON];
    char execution_binding_digest[TOKEN_HEX_LEN + 1];
    char execution_input_hash[TOKEN_HEX_LEN + 1];
    ExecutionProofContext context;
    uint64_t expires_at;
    uint8_t active;
    uint8_t reserved;
} ExecutionProofEntry;

static ExecutionProofEntry g_execution_proofs[MAX_EXECUTION_PROOFS];
static uint8_t g_execution_proof_key[SHA256_DIGEST_SIZE];
static size_t g_execution_proof_key_len = 0;
static uint64_t g_execution_proof_counter = 0;

static void bytes_to_hex(const uint8_t *src, size_t src_len, char *dst, size_t dst_len) {
    static const char HEX[] = "0123456789abcdef";
    size_t index;

    if (!src || !dst || dst_len < src_len * 2 + 1) return;
    for (index = 0; index < src_len; index++) {
        dst[index * 2] = HEX[(src[index] >> 4) & 0x0F];
        dst[index * 2 + 1] = HEX[src[index] & 0x0F];
    }
    dst[index * 2] = '\0';
}

static uint64_t now_seconds(void) {
    time_t now = time(NULL);

    return now < 0 ? 0 : (uint64_t)now;
}

static void execution_proof_clear(ExecutionProofEntry *entry) {
    crypto_secure_clear(entry, sizeof(*entry));
}

static int proof_is_expired(const ExecutionProofEntry *entry, uint64_t now) {
    return entry->active && entry->expires_at > 0 && now >= entry->expires_at;
}

static void proof_prune_expired(uint64_t now) {
    for (int index = 0; index < MAX_EXECUTION_PROOFS; index++) {
        if (proof_is_expired(&g_execution_proofs[index], now)) {
            execution_proof_clear(&g_execution_proofs[index]);
        }
    }
}

static int first_free_slot(void) {
    for (int index = 0; index < MAX_EXECUTION_PROOFS; index++) {
        if (!g_execution_proofs[index].active) return index;
    }
    return -1;
}

static int fixed_hex_matches(const char *expected, const char *actual) {
    if (!expected || !actual) return 0;
    if (strlen(expected) != TOKEN_HEX_LEN || strlen(actual) != TOKEN_HEX_LEN) return 0;
    return crypto_constant_time_eq(expected, actual, TOKEN_HEX_LEN);
}

void execution_proof_store_init(const uint8_t *root_key, size_t key_len) {
    static const uint8_t label[] = "execution-proof-key-v1";

    execution_proof_store_reset();
    if (!root_key || key_len == 0) return;
    hmac_sha256(root_key, key_len, label, sizeof(label) - 1, g_execution_proof_key);
    g_execution_proof_key_len = sizeof(g_execution_proof_key);
}

void execution_proof_store_reset(void) {
    crypto_secure_clear(g_execution_proofs, sizeof(g_execution_proofs));
    crypto_secure_clear(g_execution_proof_key, sizeof(g_execution_proof_key));
    g_execution_proof_key_len = 0;
    g_execution_proof_counter = 0;
}

void execution_proof_store_invalidate_all(void) {
    for (int index = 0; index < MAX_EXECUTION_PROOFS; index++) {
        execution_proof_clear(&g_execution_proofs[index]);
    }
}

int execution_proof_store_issue(
    const char *execution_binding_json,
    const char *execution_binding_digest,
    const char *execution_input_hash,
    const ExecutionProofContext *context,
    uint8_t out_proof[SHA256_DIGEST_SIZE]
) {
    char material[1024];
    char proof_hex[EXECUTION_PROOF_HEX_LEN + 1];
    uint64_t now = now_seconds();
    uint64_t expires_at = now + EXECUTION_PROOF_TTL_SECONDS;
    int slot;

    if (
        !execution_binding_json ||
        !execution_binding_digest ||
        !execution_input_hash ||
        !out_proof
    ) {
        return -1;
    }
    if (g_execution_proof_key_len == 0) return -1;
    if (
        strlen(execution_binding_digest) != TOKEN_HEX_LEN ||
        strlen(execution_input_hash) != TOKEN_HEX_LEN
    ) {
        return -1;
    }

    proof_prune_expired(now);
    slot = first_free_slot();
    if (slot < 0) return -1;
    g_execution_proof_counter++;
    if (snprintf_s(
            material,
            sizeof(material),
            sizeof(material) - 1,
            "proof|%llu|%s|%s|%llu",
            (unsigned long long)g_execution_proof_counter,
            execution_binding_digest,
            execution_input_hash,
            (unsigned long long)expires_at) < 0) {
        return -1;
    }
    hmac_sha256(
        g_execution_proof_key,
        g_execution_proof_key_len,
        (const uint8_t *)material,
        strlen(material),
        out_proof
    );
    bytes_to_hex(out_proof, SHA256_DIGEST_SIZE, proof_hex, sizeof(proof_hex));
    if (
        strcpy_s(g_execution_proofs[slot].proof, sizeof(g_execution_proofs[slot].proof), proof_hex) != EOK ||
        strcpy_s(
            g_execution_proofs[slot].execution_binding_json,
            sizeof(g_execution_proofs[slot].execution_binding_json),
            execution_binding_json) != EOK ||
        strcpy_s(
            g_execution_proofs[slot].execution_binding_digest,
            sizeof(g_execution_proofs[slot].execution_binding_digest),
            execution_binding_digest) != EOK ||
        strcpy_s(
            g_execution_proofs[slot].execution_input_hash,
            sizeof(g_execution_proofs[slot].execution_input_hash),
            execution_input_hash) != EOK
    ) {
        execution_proof_clear(&g_execution_proofs[slot]);
        return -1;
    }
    if (context) {
        g_execution_proofs[slot].context = *context;
    }
    g_execution_proofs[slot].expires_at = expires_at;
    g_execution_proofs[slot].active = 1;
    return 0;
}

int execution_proof_store_reserve(
    const char *proof_hex,
    const char *execution_binding_digest,
    const char *execution_input_hash,
    ExecutionProofReservation *reservation,
    char *execution_binding_json_out,
    size_t execution_binding_json_out_size,
    char *execution_binding_digest_out,
    size_t execution_binding_digest_out_size,
    ExecutionProofContext *context_out
) {
    uint64_t now = now_seconds();

    if (
        !proof_hex ||
        !execution_binding_digest ||
        !execution_input_hash ||
        !reservation ||
        !execution_binding_json_out ||
        execution_binding_json_out_size == 0 ||
        !execution_binding_digest_out ||
        execution_binding_digest_out_size < TOKEN_HEX_LEN + 1
    ) {
        return -1;
    }
    reservation->slot = -1;
    reservation->active = 0;
    if (
        strlen(proof_hex) != EXECUTION_PROOF_HEX_LEN ||
        strlen(execution_binding_digest) != TOKEN_HEX_LEN ||
        strlen(execution_input_hash) != TOKEN_HEX_LEN
    ) {
        return -1;
    }

    proof_prune_expired(now);
    for (int index = 0; index < MAX_EXECUTION_PROOFS; index++) {
        ExecutionProofEntry *entry = &g_execution_proofs[index];

        if (!entry->active) continue;
        if (entry->reserved) continue;
        if (
            !crypto_constant_time_eq(entry->proof, proof_hex, EXECUTION_PROOF_HEX_LEN) ||
            !fixed_hex_matches(entry->execution_binding_digest, execution_binding_digest) ||
            !fixed_hex_matches(entry->execution_input_hash, execution_input_hash)
        ) {
            continue;
        }
        if (
            strcpy_s(
                execution_binding_json_out,
                execution_binding_json_out_size,
                entry->execution_binding_json) != EOK ||
            strcpy_s(
                execution_binding_digest_out,
                execution_binding_digest_out_size,
                entry->execution_binding_digest) != EOK
        ) {
            return -1;
        }
        if (context_out) *context_out = entry->context;
        entry->reserved = 1;
        reservation->slot = index;
        reservation->active = 1;
        return 0;
    }
    return -1;
}

int execution_proof_store_validate(
    const char *proof_hex,
    const char *execution_binding_digest,
    const char *execution_input_hash,
    char *execution_binding_json_out,
    size_t execution_binding_json_out_size,
    char *execution_binding_digest_out,
    size_t execution_binding_digest_out_size,
    ExecutionProofContext *context_out
) {
    uint64_t now = now_seconds();

    if (
        !proof_hex ||
        !execution_binding_digest ||
        !execution_input_hash ||
        !execution_binding_json_out ||
        execution_binding_json_out_size == 0 ||
        !execution_binding_digest_out ||
        execution_binding_digest_out_size < TOKEN_HEX_LEN + 1
    ) {
        return -1;
    }
    if (
        strlen(proof_hex) != EXECUTION_PROOF_HEX_LEN ||
        strlen(execution_binding_digest) != TOKEN_HEX_LEN ||
        strlen(execution_input_hash) != TOKEN_HEX_LEN
    ) {
        return -1;
    }

    proof_prune_expired(now);
    for (int index = 0; index < MAX_EXECUTION_PROOFS; index++) {
        const ExecutionProofEntry *entry = &g_execution_proofs[index];

        if (!entry->active) continue;
        if (
            !crypto_constant_time_eq(entry->proof, proof_hex, EXECUTION_PROOF_HEX_LEN) ||
            !fixed_hex_matches(entry->execution_binding_digest, execution_binding_digest) ||
            !fixed_hex_matches(entry->execution_input_hash, execution_input_hash)
        ) {
            continue;
        }
        if (
            strcpy_s(
                execution_binding_json_out,
                execution_binding_json_out_size,
                entry->execution_binding_json) != EOK ||
            strcpy_s(
                execution_binding_digest_out,
                execution_binding_digest_out_size,
                entry->execution_binding_digest) != EOK
        ) {
            return -1;
        }
        if (context_out) *context_out = entry->context;
        return 0;
    }
    return -1;
}

int execution_proof_store_commit(const ExecutionProofReservation *reservation) {
    ExecutionProofEntry *entry;

    if (!reservation || !reservation->active) return -1;
    if (reservation->slot < 0 || reservation->slot >= MAX_EXECUTION_PROOFS) return -1;
    entry = &g_execution_proofs[reservation->slot];
    if (!entry->active || !entry->reserved) return -1;
    execution_proof_clear(entry);
    return 0;
}

int execution_proof_store_release(const ExecutionProofReservation *reservation) {
    ExecutionProofEntry *entry;

    if (!reservation || !reservation->active) return -1;
    if (reservation->slot < 0 || reservation->slot >= MAX_EXECUTION_PROOFS) return -1;
    entry = &g_execution_proofs[reservation->slot];
    if (!entry->active || !entry->reserved) return -1;
    entry->reserved = 0;
    return 0;
}
