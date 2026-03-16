/**
 * @file risk_encoder.h
 * @brief Protected prompt encoder loader and inference-prep API.
 */

#ifndef TAGW_RISK_ENCODER_H
#define TAGW_RISK_ENCODER_H

#include "hmac_sha256.h"

#include <stddef.h>
#include <stdint.h>

#define MAX_ENCODER_TOKEN_LEN 64

typedef struct {
    char *token;
    float *vector;
} RiskEncoderEntry;

typedef struct {
    uint32_t feature_dim;
    uint32_t max_tokens;
    uint32_t vocab_size;
    RiskEncoderEntry *entries;
    float *unknown_embedding;
    float *bias;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    int loaded;
} RiskEncoder;

int risk_encoder_load(const char *path, RiskEncoder *encoder);
void risk_encoder_free(RiskEncoder *encoder);
int risk_encoder_measurement_hex(const RiskEncoder *encoder, char *out, size_t out_len);
int risk_encoder_encode_prompt(
    const RiskEncoder *encoder,
    const char *text,
    float *out_features,
    size_t out_len
);

#endif /* TAGW_RISK_ENCODER_H */
