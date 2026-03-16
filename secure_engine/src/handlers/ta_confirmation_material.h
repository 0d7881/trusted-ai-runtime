/**
 * @file ta_confirmation_material.h
 * @brief Shared confirmation-material helpers for mock_ta handlers.
 */

#ifndef TAGW_TA_CONFIRMATION_MATERIAL_H
#define TAGW_TA_CONFIRMATION_MATERIAL_H

#include "execution_binding.h"
#include "execution_proof_store.h"
#include "session_mgr.h"
#include "vendor/cJSON.h"

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char action_digest[MAX_CONFIRMATION_DIGEST];
    char action_summary[MAX_CONFIRMATION_SUMMARY];
    char display_hash[TOKEN_HEX_LEN + 1];
    char decision_binding_json[MAX_DECISION_BINDING_JSON];
    char decision_binding_digest[TOKEN_HEX_LEN + 1];
    char action_intent_digest[TOKEN_HEX_LEN + 1];
    char egress_intent_digest[TOKEN_HEX_LEN + 1];
    char intent_adjudication_digest[TOKEN_HEX_LEN + 1];
    char execution_binding_json[MAX_EXECUTION_BINDING_JSON];
    char execution_binding_digest[TOKEN_HEX_LEN + 1];
    char execution_lineage_digest[TOKEN_HEX_LEN + 1];
    int has_egress_intent_digest;
    int execution_binding_present;
    cJSON *intent_adjudication;
} DerivedConfirmationMaterial;

void secure_free_heap_string(char **value);
int add_bound_decision_binding_to_response(cJSON *response, const SecureSession *session);
int add_decision_binding_json_to_response(
    cJSON *response,
    const char *decision_binding_json,
    const char *decision_binding_digest
);
int add_bound_execution_binding_to_response(cJSON *response, const SecureSession *session);
int add_bound_intent_adjudication_to_response(
    cJSON *response,
    const char *session_id,
    const char *capability,
    const SecureSession *session
);
int add_execution_binding_json_to_response(
    cJSON *response,
    const char *execution_binding_json,
    const char *execution_binding_digest
);
void derived_confirmation_material_reset(DerivedConfirmationMaterial *material);
int rebuild_derived_confirmation_action_digest(
    DerivedConfirmationMaterial *material,
    const char *runtime_binding_hash
);
int add_derived_confirmation_material_to_response(
    cJSON *response,
    const DerivedConfirmationMaterial *material
);
int runtime_binding_hash_matches(const char *runtime_binding_hash);
void release_execution_proof_reservation_if_needed(
    const ExecutionProofReservation *reservation
);
int resolve_decision_binding(
    const cJSON *root,
    const char *expected_target,
    char *decision_binding_json,
    size_t decision_binding_json_size,
    char *decision_binding_digest,
    size_t decision_binding_digest_size
);
int validate_legacy_action_digest(
    const char *action_digest,
    const char *display_hash,
    const char *runtime_binding_hash,
    const char *decision_binding_digest,
    int has_action_intent_digest,
    const char *action_intent_digest,
    int has_egress_intent_digest,
    const char *egress_intent_digest,
    int execution_binding_present,
    const char *execution_binding_json,
    const char *execution_binding_digest
);
int resolve_session_execution_binding(
    const char *runtime_binding_hash,
    int has_execution_binding_digest,
    const char *execution_binding_digest,
    int has_execution_input_hash,
    const char *execution_input_hash,
    int has_execution_proof,
    const char *execution_proof,
    int consume_execution_proof,
    ExecutionProofReservation *execution_proof_reservation,
    char *execution_binding_json,
    size_t execution_binding_json_size,
    char *resolved_execution_binding_digest,
    size_t resolved_execution_binding_digest_size,
    ExecutionProofContext *execution_proof_context
);
int derive_confirmation_material(
    const cJSON *root,
    const char *target,
    int consume_execution_proof,
    ExecutionProofReservation *execution_proof_reservation,
    ExecutionProofContext *execution_proof_context,
    DerivedConfirmationMaterial *material
);

#endif /* TAGW_TA_CONFIRMATION_MATERIAL_H */
