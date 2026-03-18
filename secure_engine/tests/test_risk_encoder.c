/**
 * @file test_risk_encoder.c
 * @brief Tests for protected prompt encoder loading and tokenization.
 */

#include "risk_encoder.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT(cond, msg)                                                    \
    do {                                                                     \
        tests_run++;                                                         \
        if (!(cond)) {                                                       \
            fprintf(stderr, "  FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__);\
        } else {                                                             \
            tests_passed++;                                                  \
        }                                                                    \
    } while (0)

static const char *TEST_JSON =
    "{"
    "\"feature_dim\":4,"
    "\"max_tokens\":8,"
    "\"vocab\":{"
    "\"salary\":[0.8,0.1,0.0,0.0],"
    "\"salary__salary\":[0.4,0.0,0.0,0.0],"
    "\"salary__review\":[0.3,0.0,0.0,0.0],"
    "\"review\":[0.2,0.0,0.0,0.0],"
    "\"客\":[0.7,0.0,0.0,0.0],"
    "\"户\":[0.5,0.0,0.0,0.0],"
    "\"客__户\":[0.3,0.0,0.0,0.0]"
    "},"
    "\"unknown_embedding\":[0.0,0.0,0.0,0.0],"
    "\"bias\":[0.1,0.0,0.0,0.0]"
    "}";

static int write_fixture(const char *path) {
    FILE *file = fopen(path, "wb");

    if (!file) return -1;
    if (fwrite(TEST_JSON, 1, strlen(TEST_JSON), file) != strlen(TEST_JSON)) {
        fclose(file);
        return -1;
    }
    fclose(file);
    return 0;
}

static void test_load_and_measurement(void) {
    const char *path = "/tmp/tagw_test_risk_encoder.json";
    RiskEncoder encoder = {0};
    char measurement_hex[SHA256_DIGEST_SIZE * 2 + 1];

    printf("test_load_and_measurement\n");
    ASSERT(write_fixture(path) == 0, "fixture written");
    ASSERT(risk_encoder_load(path, &encoder) == 0, "encoder loads");
    ASSERT(encoder.loaded == 1, "encoder marked loaded");
    ASSERT(encoder.feature_dim == 4, "feature_dim parsed");
    ASSERT(encoder.max_tokens == 8, "max_tokens parsed");
    ASSERT(encoder.vocab_size == 7, "vocab parsed");
    ASSERT(risk_encoder_measurement_hex(&encoder, measurement_hex, sizeof(measurement_hex)) == 0,
           "measurement hex available");
    ASSERT(strlen(measurement_hex) == 64, "measurement length correct");
    risk_encoder_free(&encoder);
    remove(path);
}

static void test_ascii_encoding(void) {
    const char *path = "/tmp/tagw_test_risk_encoder.json";
    RiskEncoder encoder = {0};
    float features[4] = {0};

    printf("test_ascii_encoding\n");
    ASSERT(write_fixture(path) == 0, "fixture written");
    ASSERT(risk_encoder_load(path, &encoder) == 0, "encoder loads");
    ASSERT(risk_encoder_encode_prompt(&encoder, "salary review salary", features, 4) == 0,
           "prompt encoded");
    ASSERT(features[0] > 0.1f, "signal promoted above bias");
    ASSERT(features[1] > 0.0f, "secondary feature populated");
    risk_encoder_free(&encoder);
    remove(path);
}

static void test_bigram_encoding(void) {
    const char *path = "/tmp/tagw_test_risk_encoder.json";
    RiskEncoder encoder = {0};
    float repeated[4] = {0};
    float mixed[4] = {0};

    printf("test_bigram_encoding\n");
    ASSERT(write_fixture(path) == 0, "fixture written");
    ASSERT(risk_encoder_load(path, &encoder) == 0, "encoder loads");
    ASSERT(risk_encoder_encode_prompt(&encoder, "salary salary", repeated, 4) == 0,
           "repeated prompt encoded");
    ASSERT(risk_encoder_encode_prompt(&encoder, "salary review", mixed, 4) == 0,
           "mixed prompt encoded");
    ASSERT(repeated[0] > mixed[0], "bigram token changes the score");
    risk_encoder_free(&encoder);
    remove(path);
}

static void test_cjk_tokenization(void) {
    const char *path = "/tmp/tagw_test_risk_encoder.json";
    RiskEncoder encoder = {0};
    float features[4] = {0};

    printf("test_cjk_tokenization\n");
    ASSERT(write_fixture(path) == 0, "fixture written");
    ASSERT(risk_encoder_load(path, &encoder) == 0, "encoder loads");
    ASSERT(risk_encoder_encode_prompt(&encoder, "客户", features, 4) == 0, "cjk prompt encoded");
    ASSERT(features[0] > 0.5f, "cjk tokens contribute to score");
    risk_encoder_free(&encoder);
    remove(path);
}

int main(void) {
    printf("=== risk_encoder tests ===\n\n");
    test_load_and_measurement();
    test_ascii_encoding();
    test_bigram_encoding();
    test_cjk_tokenization();
    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return tests_run == tests_passed ? 0 : 1;
}
