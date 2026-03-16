/**
 * @file risk_head.c
 * @brief Protected risk-head artifact parsing and inference.
 */

#include "risk_head.h"
#include "types.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char magic[4];
    uint32_t version;
    uint32_t input_dim;
    uint32_t hidden_dim;
    uint32_t output_dim;
} RiskHeadHeader;

static uint32_t read_u32_le(const uint8_t raw[4]) {
    return ((uint32_t)raw[0]) |
           ((uint32_t)raw[1] << 8) |
           ((uint32_t)raw[2] << 16) |
           ((uint32_t)raw[3] << 24);
}

static int read_header(FILE *file, RiskHeadHeader *header) {
    uint8_t raw[20];

    if (fread(raw, 1, sizeof(raw), file) != sizeof(raw)) return -1;
    memcpy(header->magic, raw, 4);
    header->version = read_u32_le(raw + 4);
    header->input_dim = read_u32_le(raw + 8);
    header->hidden_dim = read_u32_le(raw + 12);
    header->output_dim = read_u32_le(raw + 16);
    return 0;
}

static int read_floats(FILE *file, float *buffer, size_t count) {
    return fread(buffer, sizeof(float), count, file) == count ? 0 : -1;
}

static int valid_header(const RiskHeadHeader *header) {
    if (memcmp(header->magic, RISK_HEAD_MAGIC, 4) != 0) return 0;
    if (header->version != RISK_HEAD_VERSION) return 0;
    if (header->input_dim == 0 || header->hidden_dim == 0) return 0;
    if (header->output_dim != 2) return 0;
    return 1;
}

static int alloc_weights(const RiskHeadHeader *header, RiskHead *head) {
    size_t w1_count = (size_t)header->input_dim * header->hidden_dim;
    size_t b1_count = header->hidden_dim;
    size_t w2_count = (size_t)header->hidden_dim * header->output_dim;
    size_t b2_count = header->output_dim;

    head->w1 = calloc(w1_count, sizeof(float));
    head->b1 = calloc(b1_count, sizeof(float));
    head->w2 = calloc(w2_count, sizeof(float));
    head->b2 = calloc(b2_count, sizeof(float));
    if (!head->w1 || !head->b1 || !head->w2 || !head->b2) return -1;

    head->input_dim = header->input_dim;
    head->hidden_dim = header->hidden_dim;
    head->output_dim = header->output_dim;
    return 0;
}

static int hash_file(const char *path, uint8_t digest[SHA256_DIGEST_SIZE]) {
    uint8_t buf[4096];
    sha256_ctx ctx;
    FILE *file = fopen(path, "rb");
    size_t read_len;

    if (!file) return -1;

    sha256_init(&ctx);
    while ((read_len = fread(buf, 1, sizeof(buf), file)) > 0) {
        sha256_update(&ctx, buf, read_len);
    }
    fclose(file);
    sha256_final(&ctx, digest);
    return 0;
}

int risk_head_load(const char *path, RiskHead *head) {
    FILE *file;
    RiskHeadHeader header;
    size_t w1_count;
    size_t b1_count;
    size_t w2_count;
    size_t b2_count;

    memset(head, 0, sizeof(*head));
    file = fopen(path, "rb");
    if (!file) return -1;

    if (read_header(file, &header) != 0 || !valid_header(&header)) {
        fclose(file);
        return -1;
    }

    if (alloc_weights(&header, head) != 0) {
        fclose(file);
        risk_head_free(head);
        return -1;
    }

    w1_count = (size_t)header.input_dim * header.hidden_dim;
    b1_count = header.hidden_dim;
    w2_count = (size_t)header.hidden_dim * header.output_dim;
    b2_count = header.output_dim;

    if (read_floats(file, head->w1, w1_count) != 0 ||
        read_floats(file, head->b1, b1_count) != 0 ||
        read_floats(file, head->w2, w2_count) != 0 ||
        read_floats(file, head->b2, b2_count) != 0) {
        fclose(file);
        risk_head_free(head);
        return -1;
    }

    fclose(file);
    if (hash_file(path, head->measurement) != 0) {
        risk_head_free(head);
        return -1;
    }
    head->loaded = 1;
    return 0;
}

void risk_head_free(RiskHead *head) {
    /* Zeroize weights before freeing */
    if (head->w1) memset(head->w1, 0, (size_t)head->input_dim * head->hidden_dim * sizeof(float));
    if (head->b1) memset(head->b1, 0, head->hidden_dim * sizeof(float));
    if (head->w2) memset(head->w2, 0, (size_t)head->hidden_dim * head->output_dim * sizeof(float));
    if (head->b2) memset(head->b2, 0, head->output_dim * sizeof(float));
    free(head->w1);
    free(head->b1);
    free(head->w2);
    free(head->b2);
    memset(head, 0, sizeof(*head));
}

int risk_head_measurement_hex(const RiskHead *head, char *out, size_t out_len) {
    static const char hex[] = "0123456789abcdef";

    if (!head->loaded || out_len < SHA256_DIGEST_SIZE * 2 + 1) return -1;
    for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
        out[i * 2] = hex[(head->measurement[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[head->measurement[i] & 0x0F];
    }
    out[SHA256_DIGEST_SIZE * 2] = '\0';
    return 0;
}

int risk_head_infer(
    const RiskHead *head,
    const float *features,
    size_t feature_len,
    float threshold,
    uint8_t *risk_level,
    float *sensitive_score
) {
    float *hidden;
    float logits[2];
    float max_logit;
    float exp0;
    float exp1;
    float denom;

    if (!head->loaded || feature_len != head->input_dim) return -1;

    hidden = calloc(head->hidden_dim, sizeof(float));
    if (!hidden) return -1;

    for (uint32_t hidden_idx = 0; hidden_idx < head->hidden_dim; hidden_idx++) {
        float sum = head->b1[hidden_idx];

        for (uint32_t input_idx = 0; input_idx < head->input_dim; input_idx++) {
            size_t offset = (size_t)input_idx * head->hidden_dim + hidden_idx;
            sum += features[input_idx] * head->w1[offset];
        }
        hidden[hidden_idx] = sum > 0.0f ? sum : 0.0f;
    }

    for (uint32_t out_idx = 0; out_idx < head->output_dim; out_idx++) {
        float sum = head->b2[out_idx];

        for (uint32_t hidden_idx = 0; hidden_idx < head->hidden_dim; hidden_idx++) {
            size_t offset = (size_t)hidden_idx * head->output_dim + out_idx;
            sum += hidden[hidden_idx] * head->w2[offset];
        }
        logits[out_idx] = sum;
    }

    max_logit = logits[0] > logits[1] ? logits[0] : logits[1];
    exp0 = expf(logits[0] - max_logit);
    exp1 = expf(logits[1] - max_logit);
    denom = exp0 + exp1;

    *sensitive_score = exp1 / denom;
    *risk_level = *sensitive_score >= threshold ? RISK_SENSITIVE : RISK_NORMAL;

    /* Zeroize intermediate hidden layer results before freeing */
    memset(hidden, 0, head->hidden_dim * sizeof(float));
    free(hidden);
    return 0;
}
