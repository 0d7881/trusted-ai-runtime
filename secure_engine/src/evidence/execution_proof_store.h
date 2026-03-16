/**
 * @file execution_proof_store.h
 * @brief Short-lived Secure World execution proof store.
 */

#ifndef TAGW_EXECUTION_PROOF_STORE_H
#define TAGW_EXECUTION_PROOF_STORE_H

#include "hmac_sha256.h"

#include <stddef.h>
#include <stdint.h>

#define MAX_EXECUTION_PROOFS 32
#define EXECUTION_PROOF_HEX_LEN (SHA256_DIGEST_SIZE * 2)
#ifndef EXECUTION_PROOF_TTL_SECONDS
#define EXECUTION_PROOF_TTL_SECONDS 30u
#endif

typedef struct {
    int slot;
    uint8_t active;
} ExecutionProofReservation;

typedef struct {
    uint8_t has_buffer_lifecycle_events;
    uint32_t buffer_bind_event_index;
    uint32_t buffer_consume_event_index;
    uint32_t buffer_zeroize_event_index;
} ExecutionProofContext;

void execution_proof_store_init(const uint8_t *root_key, size_t key_len);
void execution_proof_store_reset(void);
void execution_proof_store_invalidate_all(void);

int execution_proof_store_issue(
    const char *execution_binding_json,
    const char *execution_binding_digest,
    const char *execution_input_hash,
    const ExecutionProofContext *context,
    uint8_t out_proof[SHA256_DIGEST_SIZE]
);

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
);

int execution_proof_store_validate(
    const char *proof_hex,
    const char *execution_binding_digest,
    const char *execution_input_hash,
    char *execution_binding_json_out,
    size_t execution_binding_json_out_size,
    char *execution_binding_digest_out,
    size_t execution_binding_digest_out_size,
    ExecutionProofContext *context_out
);

int execution_proof_store_commit(const ExecutionProofReservation *reservation);
int execution_proof_store_release(const ExecutionProofReservation *reservation);

#endif /* TAGW_EXECUTION_PROOF_STORE_H */
