/**
 * @file risk_head.h
 * @brief Protected risk-head loader and inference API.
 */

#ifndef TAGW_RISK_HEAD_H
#define TAGW_RISK_HEAD_H

#include "hmac_sha256.h"

#include <stddef.h>
#include <stdint.h>

#define RISK_HEAD_MAGIC "SIRH"
#define RISK_HEAD_VERSION 1u

typedef struct {
    uint32_t input_dim;
    uint32_t hidden_dim;
    uint32_t output_dim;
    float *w1;
    float *b1;
    float *w2;
    float *b2;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    int loaded;
} RiskHead;

int risk_head_load(const char *path, RiskHead *head);
void risk_head_free(RiskHead *head);
int risk_head_measurement_hex(const RiskHead *head, char *out, size_t out_len);
int risk_head_infer(
    const RiskHead *head,
    const float *features,
    size_t feature_len,
    float threshold,
    uint8_t *risk_level,
    float *sensitive_score
);

#endif /* TAGW_RISK_HEAD_H */
