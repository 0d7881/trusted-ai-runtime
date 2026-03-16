/**
 * @file test_risk_head.c
 * @brief Unit tests for protected risk-head loading and inference.
 */

#include "risk_head.h"
#include "types.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void write_u32_le(uint32_t value, FILE *file) {
    uint8_t raw[4];

    raw[0] = (uint8_t)(value & 0xFF);
    raw[1] = (uint8_t)((value >> 8) & 0xFF);
    raw[2] = (uint8_t)((value >> 16) & 0xFF);
    raw[3] = (uint8_t)((value >> 24) & 0xFF);
    assert(fwrite(raw, 1, sizeof(raw), file) == sizeof(raw));
}

static void write_f32(float value, FILE *file) {
    assert(fwrite(&value, sizeof(value), 1, file) == 1);
}

static void write_valid_artifact(const char *path) {
    static const float w1[] = {
        1.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f,
        0.0f, 0.0f, 1.0f,
        0.0f, 0.0f, 1.0f,
    };
    static const float b1[] = {0.0f, 0.0f, 0.0f};
    static const float w2[] = {
        -1.0f, 1.0f,
        -1.0f, 1.0f,
        -1.0f, 1.0f,
    };
    static const float b2[] = {0.0f, 0.0f};
    FILE *file = fopen(path, "wb");

    assert(file != NULL);
    assert(fwrite(RISK_HEAD_MAGIC, 1, 4, file) == 4);
    write_u32_le(RISK_HEAD_VERSION, file);
    write_u32_le(4, file);
    write_u32_le(3, file);
    write_u32_le(2, file);

    for (size_t i = 0; i < sizeof(w1) / sizeof(w1[0]); i++) write_f32(w1[i], file);
    for (size_t i = 0; i < sizeof(b1) / sizeof(b1[0]); i++) write_f32(b1[i], file);
    for (size_t i = 0; i < sizeof(w2) / sizeof(w2[0]); i++) write_f32(w2[i], file);
    for (size_t i = 0; i < sizeof(b2) / sizeof(b2[0]); i++) write_f32(b2[i], file);

    fclose(file);
}

static void write_invalid_magic_artifact(const char *path) {
    FILE *file = fopen(path, "wb");

    assert(file != NULL);
    assert(fwrite("BIRH", 1, 4, file) == 4);
    write_u32_le(RISK_HEAD_VERSION, file);
    write_u32_le(4, file);
    write_u32_le(3, file);
    write_u32_le(2, file);
    fclose(file);
}

static void write_invalid_shape_artifact(const char *path) {
    FILE *file = fopen(path, "wb");

    assert(file != NULL);
    assert(fwrite(RISK_HEAD_MAGIC, 1, 4, file) == 4);
    write_u32_le(RISK_HEAD_VERSION, file);
    write_u32_le(4, file);
    write_u32_le(3, file);
    write_u32_le(3, file);
    fclose(file);
}

static void test_load_and_infer(void) {
    const char *path = "/tmp/tagw_test_risk_head_valid.bin";
    RiskHead head = {0};
    float sensitive_score = 0.0f;
    uint8_t risk_level = RISK_NORMAL;
    const float sensitive_features[] = {1.0f, 0.5f, 0.0f, 0.0f};
    const float normal_features[] = {0.0f, 0.0f, 0.0f, 0.0f};
    char measurement_hex[SHA256_DIGEST_SIZE * 2 + 1];

    write_valid_artifact(path);
    assert(risk_head_load(path, &head) == 0);
    assert(head.loaded == 1);
    assert(head.input_dim == 4);
    assert(head.hidden_dim == 3);
    assert(head.output_dim == 2);
    assert(risk_head_measurement_hex(&head, measurement_hex, sizeof(measurement_hex)) == 0);
    assert(strlen(measurement_hex) == SHA256_DIGEST_SIZE * 2);

    assert(risk_head_infer(
        &head,
        sensitive_features,
        4,
        0.7f,
        &risk_level,
        &sensitive_score
    ) == 0);
    assert(risk_level == RISK_SENSITIVE);
    assert(sensitive_score > 0.7f);

    assert(risk_head_infer(
        &head,
        normal_features,
        4,
        0.7f,
        &risk_level,
        &sensitive_score
    ) == 0);
    assert(risk_level == RISK_NORMAL);
    assert(sensitive_score > 0.49f && sensitive_score < 0.51f);

    risk_head_free(&head);
    unlink(path);
}

static void test_rejects_bad_artifacts(void) {
    const char *bad_magic = "/tmp/tagw_test_risk_head_bad_magic.bin";
    const char *bad_shape = "/tmp/tagw_test_risk_head_bad_shape.bin";
    RiskHead head = {0};

    write_invalid_magic_artifact(bad_magic);
    assert(risk_head_load(bad_magic, &head) != 0);

    write_invalid_shape_artifact(bad_shape);
    assert(risk_head_load(bad_shape, &head) != 0);

    unlink(bad_magic);
    unlink(bad_shape);
}

int main(void) {
    test_load_and_infer();
    test_rejects_bad_artifacts();
    puts("PASS: risk head tests");
    return 0;
}
