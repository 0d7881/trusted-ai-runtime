/**
 * @file risk_encoder.c
 * @brief Protected prompt encoder loader and tokenizer implementation.
 */

#include "risk_encoder.h"

#include "vendor/cJSON.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static int parse_u32(const cJSON *root, const char *field, uint32_t *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, field);

    if (!cJSON_IsNumber(item) || item->valuedouble <= 0.0) return -1;
    *out = (uint32_t)item->valuedouble;
    return 0;
}

static int parse_vector(
    const cJSON *array,
    uint32_t feature_dim,
    float *out_vector
) {
    if (!cJSON_IsArray(array) || cJSON_GetArraySize(array) != (int)feature_dim) return -1;

    for (uint32_t i = 0; i < feature_dim; i++) {
        const cJSON *item = cJSON_GetArrayItem(array, (int)i);

        if (!cJSON_IsNumber(item)) return -1;
        out_vector[i] = (float)item->valuedouble;
    }
    return 0;
}

static int parse_vocab(const cJSON *root, RiskEncoder *encoder) {
    const cJSON *vocab = cJSON_GetObjectItemCaseSensitive(root, "vocab");
    const cJSON *entry;
    uint32_t count = 0;

    if (!cJSON_IsObject(vocab)) return -1;

    cJSON_ArrayForEach(entry, vocab) {
        count++;
    }

    encoder->entries = calloc(count, sizeof(*encoder->entries));
    if (!encoder->entries) return -1;
    encoder->vocab_size = count;

    count = 0;
    cJSON_ArrayForEach(entry, vocab) {
        size_t token_len;

        if (!cJSON_IsArray(entry) || !entry->string) return -1;
        token_len = strlen(entry->string);
        if (token_len == 0 || token_len >= MAX_ENCODER_TOKEN_LEN) return -1;

        encoder->entries[count].token = calloc(token_len + 1, 1);
        encoder->entries[count].vector = calloc(encoder->feature_dim, sizeof(float));
        if (!encoder->entries[count].token || !encoder->entries[count].vector) return -1;
        memcpy(encoder->entries[count].token, entry->string, token_len);
        if (parse_vector(entry, encoder->feature_dim, encoder->entries[count].vector) != 0) return -1;
        count++;
    }

    return 0;
}

static int load_json_text(const char *path, char **out_text) {
    FILE *file = fopen(path, "rb");
    long file_size;
    char *text;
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

    text = calloc((size_t)file_size + 1, 1);
    if (!text) {
        fclose(file);
        return -1;
    }

    read_len = fread(text, 1, (size_t)file_size, file);
    fclose(file);
    if (read_len != (size_t)file_size) {
        free(text);
        return -1;
    }

    *out_text = text;
    return 0;
}

static int utf8_decode(const unsigned char *in, size_t len, uint32_t *codepoint, size_t *consumed) {
    if (len == 0) return -1;
    if (in[0] < 0x80) {
        *codepoint = in[0];
        *consumed = 1;
        return 0;
    }
    if ((in[0] & 0xE0) == 0xC0 && len >= 2) {
        *codepoint = ((uint32_t)(in[0] & 0x1F) << 6) |
                     ((uint32_t)(in[1] & 0x3F));
        *consumed = 2;
        return 0;
    }
    if ((in[0] & 0xF0) == 0xE0 && len >= 3) {
        *codepoint = ((uint32_t)(in[0] & 0x0F) << 12) |
                     ((uint32_t)(in[1] & 0x3F) << 6) |
                     ((uint32_t)(in[2] & 0x3F));
        *consumed = 3;
        return 0;
    }
    if ((in[0] & 0xF8) == 0xF0 && len >= 4) {
        *codepoint = ((uint32_t)(in[0] & 0x07) << 18) |
                     ((uint32_t)(in[1] & 0x3F) << 12) |
                     ((uint32_t)(in[2] & 0x3F) << 6) |
                     ((uint32_t)(in[3] & 0x3F));
        *consumed = 4;
        return 0;
    }
    return -1;
}

static const float *lookup_vector(const RiskEncoder *encoder, const char *token) {
    for (uint32_t i = 0; i < encoder->vocab_size; i++) {
        if (strcmp(encoder->entries[i].token, token) == 0) {
            return encoder->entries[i].vector;
        }
    }
    return encoder->unknown_embedding;
}

int risk_encoder_load(const char *path, RiskEncoder *encoder) {
    char *json_text = NULL;
    cJSON *root = NULL;
    int rc = -1;

    if (!path || !encoder) return -1;
    memset(encoder, 0, sizeof(*encoder));

    if (load_json_text(path, &json_text) != 0) goto cleanup;
    root = cJSON_Parse(json_text);
    if (!root) goto cleanup;

    if (parse_u32(root, "feature_dim", &encoder->feature_dim) != 0) goto cleanup;
    if (parse_u32(root, "max_tokens", &encoder->max_tokens) != 0) goto cleanup;

    encoder->unknown_embedding = calloc(encoder->feature_dim, sizeof(float));
    encoder->bias = calloc(encoder->feature_dim, sizeof(float));
    if (!encoder->unknown_embedding || !encoder->bias) goto cleanup;

    if (parse_vector(cJSON_GetObjectItemCaseSensitive(root, "unknown_embedding"),
                     encoder->feature_dim,
                     encoder->unknown_embedding) != 0) {
        goto cleanup;
    }
    if (parse_vector(cJSON_GetObjectItemCaseSensitive(root, "bias"),
                     encoder->feature_dim,
                     encoder->bias) != 0) {
        goto cleanup;
    }
    if (parse_vocab(root, encoder) != 0) goto cleanup;
    if (hash_file(path, encoder->measurement) != 0) goto cleanup;

    encoder->loaded = 1;
    rc = 0;

cleanup:
    if (rc != 0) {
        risk_encoder_free(encoder);
    }
    cJSON_Delete(root);
    free(json_text);
    return rc;
}

void risk_encoder_free(RiskEncoder *encoder) {
    if (!encoder) return;

    if (encoder->entries) {
        for (uint32_t i = 0; i < encoder->vocab_size; i++) {
            if (encoder->entries[i].vector) {
                memset(encoder->entries[i].vector, 0, encoder->feature_dim * sizeof(float));
            }
            free(encoder->entries[i].vector);
            free(encoder->entries[i].token);
        }
    }
    if (encoder->unknown_embedding) {
        memset(encoder->unknown_embedding, 0, encoder->feature_dim * sizeof(float));
    }
    if (encoder->bias) {
        memset(encoder->bias, 0, encoder->feature_dim * sizeof(float));
    }
    free(encoder->entries);
    free(encoder->unknown_embedding);
    free(encoder->bias);
    memset(encoder, 0, sizeof(*encoder));
}

int risk_encoder_measurement_hex(const RiskEncoder *encoder, char *out, size_t out_len) {
    static const char hex[] = "0123456789abcdef";

    if (!encoder || !encoder->loaded || out_len < SHA256_DIGEST_SIZE * 2 + 1) return -1;
    for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
        out[i * 2] = hex[(encoder->measurement[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[encoder->measurement[i] & 0x0F];
    }
    out[SHA256_DIGEST_SIZE * 2] = '\0';
    return 0;
}

int risk_encoder_encode_prompt(
    const RiskEncoder *encoder,
    const char *text,
    float *out_features,
    size_t out_len
) {
    const unsigned char *cursor;
    size_t token_count = 0;
    size_t bigram_count = 0;
    char tokens[128][MAX_ENCODER_TOKEN_LEN];
    float scale;

    if (!encoder || !encoder->loaded || !text || !out_features) return -1;
    if (out_len < encoder->feature_dim) return -1;

    for (uint32_t i = 0; i < encoder->feature_dim; i++) {
        out_features[i] = encoder->bias[i];
    }

    memset(tokens, 0, sizeof(tokens));
    cursor = (const unsigned char *)text;
    while (*cursor && token_count < encoder->max_tokens && token_count < 128) {
        if ((*cursor & 0x80) == 0 && (isalnum(*cursor) || *cursor == '_')) {
            size_t token_len = 0;

            while (*cursor && (*cursor & 0x80) == 0 && (isalnum(*cursor) || *cursor == '_')) {
                if (token_len + 1 < MAX_ENCODER_TOKEN_LEN) {
                    tokens[token_count][token_len++] = (char)tolower(*cursor);
                }
                cursor++;
            }
            if (token_len > 0) {
                tokens[token_count][token_len] = '\0';
                token_count++;
            }
            continue;
        }

        if (*cursor & 0x80) {
            uint32_t codepoint = 0;
            size_t consumed = 0;

            if (utf8_decode(cursor, strlen((const char *)cursor), &codepoint, &consumed) == 0) {
                if (codepoint >= 0x4E00 && codepoint <= 0x9FFF &&
                    consumed < MAX_ENCODER_TOKEN_LEN) {
                    memcpy(tokens[token_count], cursor, consumed);
                    tokens[token_count][consumed] = '\0';
                    token_count++;
                }
                cursor += consumed;
                continue;
            }
        }

        cursor++;
    }

    if (token_count == 0) return 0;

    for (size_t token_idx = 0; token_idx + 1 < token_count; token_idx++) {
        size_t pair_len = strlen(tokens[token_idx]) + strlen(tokens[token_idx + 1]) + 2;

        if (pair_len < MAX_ENCODER_TOKEN_LEN) {
            bigram_count++;
        }
    }

    scale = 1.0f / (float)(token_count + bigram_count);
    for (size_t token_idx = 0; token_idx < token_count; token_idx++) {
        const float *vector = lookup_vector(encoder, tokens[token_idx]);

        for (uint32_t dim = 0; dim < encoder->feature_dim; dim++) {
            out_features[dim] += vector[dim] * scale;
        }
    }
    for (size_t token_idx = 0; token_idx + 1 < token_count; token_idx++) {
        char pair[MAX_ENCODER_TOKEN_LEN];
        int written = snprintf(
            pair,
            sizeof(pair),
            "%s__%s",
            tokens[token_idx],
            tokens[token_idx + 1]
        );

        if (written < 0 || written >= (int)sizeof(pair)) {
            continue;
        }
        const float *vector = lookup_vector(encoder, pair);

        for (uint32_t dim = 0; dim < encoder->feature_dim; dim++) {
            out_features[dim] += vector[dim] * scale;
        }
    }

    return 0;
}
