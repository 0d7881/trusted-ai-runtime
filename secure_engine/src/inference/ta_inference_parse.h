/**
 * @file ta_inference_parse.h
 * @brief Internal request parsing for secure inference handlers.
 */

#ifndef TAGW_TA_INFERENCE_PARSE_H
#define TAGW_TA_INFERENCE_PARSE_H

#include <stdint.h>

typedef enum {
    INFER_INPUT_RAW_VECTOR = 0,
    INFER_INPUT_BUFFER_REF = 1,
    INFER_INPUT_PROMPT = 2,
} InferenceInputMode;

typedef struct {
    InferenceInputMode mode;
    uint8_t include_execution_proof;
    float threshold;
    uint32_t buffer_id;
    uint32_t feature_dim;
    const uint8_t *prompt_bytes;
    uint32_t prompt_len;
    const uint8_t *feature_bytes;
    uint32_t feature_bytes_len;
} InferenceRequest;

int ta_parse_infer_request(const uint8_t *payload, uint32_t len, InferenceRequest *out);

#endif /* TAGW_TA_INFERENCE_PARSE_H */
