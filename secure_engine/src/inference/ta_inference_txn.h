/**
 * @file ta_inference_txn.h
 * @brief Internal Secure World inference orchestration.
 */

#ifndef TAGW_TA_INFERENCE_TXN_H
#define TAGW_TA_INFERENCE_TXN_H

#include "hmac_sha256.h"
#include "ta_inference_parse.h"

#include <stdint.h>

typedef struct {
    uint8_t risk_level;
    float sensitive_score;
    uint32_t generation;
    int include_buffer_epoch;
    uint32_t buffer_epoch;
    uint8_t execution_input_origin;
    uint8_t execution_runtime_binding_hash[SHA256_DIGEST_SIZE];
    uint32_t encoder_load_epoch;
    uint32_t head_load_epoch;
    uint8_t execution_binding_digest[SHA256_DIGEST_SIZE];
    uint8_t execution_input_hash[SHA256_DIGEST_SIZE];
    uint8_t execution_proof[SHA256_DIGEST_SIZE];
} InferenceResult;

int ta_run_infer_txn(const InferenceRequest *request, InferenceResult *result);

#endif /* TAGW_TA_INFERENCE_TXN_H */
