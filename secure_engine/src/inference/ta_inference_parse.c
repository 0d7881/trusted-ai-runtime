/**
 * @file ta_inference_parse.c
 * @brief Internal request parsing for secure inference handlers.
 */

#include "ta_inference_parse.h"

#include "ta_protocol.h"
#include "ta_runtime.h"

#include <string.h>

static int parse_buffer_ref_request(const uint8_t *payload, InferenceRequest *out) {
    out->mode = INFER_INPUT_BUFFER_REF;
    out->include_execution_proof = (payload[1] & INFER_FLAG_INCLUDE_EXECUTION_PROOF) ? 1 : 0;
    out->buffer_id = ta_read_u32_le(payload + 2);
    out->threshold = ta_read_f32_le(payload + 6);
    return 0;
}

static int parse_prompt_request(const uint8_t *payload, uint32_t len, InferenceRequest *out) {
    uint32_t prompt_len = len - 6;

    if (prompt_len == 0 || prompt_len >= TA_MAX_PAYLOAD) return -1;
    out->mode = INFER_INPUT_PROMPT;
    out->include_execution_proof = (payload[1] & INFER_FLAG_INCLUDE_EXECUTION_PROOF) ? 1 : 0;
    out->threshold = ta_read_f32_le(payload + 2);
    out->prompt_bytes = payload + 6;
    out->prompt_len = prompt_len;
    return 0;
}

static int parse_raw_vector_request(const uint8_t *payload, uint32_t len, InferenceRequest *out) {
    uint32_t feature_dim;
    uint32_t feature_bytes_len;

    if (len < 10 || payload[1] != 0) return -1;
    feature_dim = ta_read_u32_le(payload + 2);
    feature_bytes_len = len - 10;
    if (feature_bytes_len != feature_dim * sizeof(float)) return -1;
    out->mode = INFER_INPUT_RAW_VECTOR;
    out->feature_dim = feature_dim;
    out->threshold = ta_read_f32_le(payload + 6);
    out->feature_bytes = payload + 10;
    out->feature_bytes_len = feature_bytes_len;
    return 0;
}

int ta_parse_infer_request(const uint8_t *payload, uint32_t len, InferenceRequest *out) {
    if (!payload || !out) return -1;

    memset(out, 0, sizeof(*out));
    if (len == 10 && payload[0] == INFER_INPUT_BUFFER_REF_TAG) {
        return parse_buffer_ref_request(payload, out);
    }
    if (len >= 6 && payload[0] == INFER_INPUT_PROMPT_TAG) {
        return parse_prompt_request(payload, len, out);
    }
    if (len >= 10 && payload[0] == INFER_INPUT_RAW_VECTOR_TAG) {
        return parse_raw_vector_request(payload, len, out);
    }
    return -1;
}
