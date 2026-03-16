/**
 * @file test_measurement_log.c
 * @brief Unit tests for PCR-extend measurement chain.
 */

#include "measurement_log.h"
#include "hmac_sha256.h"

#include <stdio.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT(cond, msg) do { \
    tests_run++; \
    if (!(cond)) { \
        fprintf(stderr, "  FAIL: %s (line %d)\n", msg, __LINE__); \
    } else { \
        tests_passed++; \
    } \
} while (0)

static int is_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0) return 0;
    }
    return 1;
}

static void test_init_produces_zero_pcr(void) {
    MeasurementLog log;

    printf("  test_init_produces_zero_pcr\n");
    measurement_log_init(&log);

    ASSERT(is_all_zero(measurement_log_pcr(&log), SHA256_DIGEST_SIZE),
           "PCR should be all zeros after init");
    ASSERT(measurement_log_count(&log) == 0, "event count should be 0");
}

static void test_single_extend(void) {
    MeasurementLog log;
    uint8_t digest[SHA256_DIGEST_SIZE];
    uint8_t expected_pcr[SHA256_DIGEST_SIZE];
    uint8_t concat[SHA256_DIGEST_SIZE * 2];
    const MeasurementEvent *evt;

    printf("  test_single_extend\n");
    measurement_log_init(&log);

    /* Create a test digest */
    memset(digest, 0xAB, SHA256_DIGEST_SIZE);

    /* Compute expected: SHA256(zeros || digest) */
    memset(concat, 0, SHA256_DIGEST_SIZE);
    memcpy(concat + SHA256_DIGEST_SIZE, digest, SHA256_DIGEST_SIZE);
    sha256(concat, sizeof(concat), expected_pcr);

    ASSERT(measurement_log_extend(&log, MEVT_RUNTIME_BINARY, digest, "test_binary") == 0,
           "extend should succeed");
    ASSERT(measurement_log_count(&log) == 1, "event count should be 1");
    ASSERT(memcmp(measurement_log_pcr(&log), expected_pcr, SHA256_DIGEST_SIZE) == 0,
           "PCR should match expected value");

    evt = measurement_log_event(&log, 0);
    ASSERT(evt != NULL, "event 0 should exist");
    ASSERT(evt->index == 0, "event index should be 0");
    ASSERT(evt->event_type == MEVT_RUNTIME_BINARY, "event type should match");
    ASSERT(memcmp(evt->digest, digest, SHA256_DIGEST_SIZE) == 0, "event digest should match");
    ASSERT(strcmp(evt->label, "test_binary") == 0, "event label should match");
    ASSERT(evt->runtime_generation == 0, "default runtime_generation should be 0");
    ASSERT(evt->component_load_epoch == 0, "default component_load_epoch should be 0");
    ASSERT(evt->buffer_epoch == 0, "default buffer_epoch should be 0");
    ASSERT(evt->execution_input_origin == EXECUTION_INPUT_ORIGIN_NONE,
           "default execution_input_origin should be NONE");
}

static void test_chain_extend(void) {
    MeasurementLog log;
    uint8_t digest1[SHA256_DIGEST_SIZE];
    uint8_t digest2[SHA256_DIGEST_SIZE];
    uint8_t pcr_after_1[SHA256_DIGEST_SIZE];
    uint8_t expected_pcr[SHA256_DIGEST_SIZE];
    uint8_t concat[SHA256_DIGEST_SIZE * 2];

    printf("  test_chain_extend\n");
    measurement_log_init(&log);

    memset(digest1, 0x11, SHA256_DIGEST_SIZE);
    memset(digest2, 0x22, SHA256_DIGEST_SIZE);

    /* First extend */
    measurement_log_extend(&log, MEVT_POLICY_RULES, digest1, "rules");
    memcpy(pcr_after_1, measurement_log_pcr(&log), SHA256_DIGEST_SIZE);

    /* Second extend: SHA256(pcr_after_1 || digest2) */
    memcpy(concat, pcr_after_1, SHA256_DIGEST_SIZE);
    memcpy(concat + SHA256_DIGEST_SIZE, digest2, SHA256_DIGEST_SIZE);
    sha256(concat, sizeof(concat), expected_pcr);

    measurement_log_extend(&log, MEVT_RISK_HEAD_LOAD, digest2, "risk_head");

    ASSERT(measurement_log_count(&log) == 2, "event count should be 2");
    ASSERT(memcmp(measurement_log_pcr(&log), expected_pcr, SHA256_DIGEST_SIZE) == 0,
           "chained PCR should match expected");
}

static void test_event_recording(void) {
    MeasurementLog log;
    uint8_t digest[SHA256_DIGEST_SIZE];
    const MeasurementEvent *evt;

    printf("  test_event_recording\n");
    measurement_log_init(&log);

    memset(digest, 0x33, SHA256_DIGEST_SIZE);
    measurement_log_extend(&log, MEVT_BUFFER_REGISTER, digest, "buf_42");

    evt = measurement_log_event(&log, 0);
    ASSERT(evt != NULL, "event should exist");
    ASSERT(evt->event_type == MEVT_BUFFER_REGISTER, "type should be BUFFER_REGISTER");
    ASSERT(evt->label_len == 6, "label_len should be 6");
    ASSERT(strcmp(evt->label, "buf_42") == 0, "label should match");

    ASSERT(measurement_log_event(&log, 1) == NULL, "event 1 should not exist");
}

static void test_full_log_rejected(void) {
    MeasurementLog log;
    uint8_t digest[SHA256_DIGEST_SIZE];
    int rc;

    printf("  test_full_log_rejected\n");
    measurement_log_init(&log);
    memset(digest, 0x44, SHA256_DIGEST_SIZE);

    for (uint32_t i = 0; i < MAX_MEASUREMENT_EVENTS; i++) {
        rc = measurement_log_extend(&log, MEVT_BUFFER_REGISTER, digest, "fill");
        ASSERT(rc == 0, "extend within capacity should succeed");
    }

    rc = measurement_log_extend(&log, MEVT_BUFFER_REGISTER, digest, "overflow");
    ASSERT(rc == -1, "extend beyond capacity should fail");
    ASSERT(measurement_log_count(&log) == MAX_MEASUREMENT_EVENTS,
           "count should remain at max");
}

static void test_deterministic_pcr(void) {
    MeasurementLog log1, log2;
    uint8_t d1[SHA256_DIGEST_SIZE], d2[SHA256_DIGEST_SIZE], d3[SHA256_DIGEST_SIZE];

    printf("  test_deterministic_pcr\n");

    memset(d1, 0xAA, SHA256_DIGEST_SIZE);
    memset(d2, 0xBB, SHA256_DIGEST_SIZE);
    memset(d3, 0xCC, SHA256_DIGEST_SIZE);

    measurement_log_init(&log1);
    measurement_log_extend(&log1, MEVT_RUNTIME_BINARY, d1, "bin");
    measurement_log_extend(&log1, MEVT_POLICY_RULES, d2, "rules");
    measurement_log_extend(&log1, MEVT_RISK_HEAD_LOAD, d3, "head");

    measurement_log_init(&log2);
    measurement_log_extend(&log2, MEVT_RUNTIME_BINARY, d1, "bin");
    measurement_log_extend(&log2, MEVT_POLICY_RULES, d2, "rules");
    measurement_log_extend(&log2, MEVT_RISK_HEAD_LOAD, d3, "head");

    ASSERT(memcmp(measurement_log_pcr(&log1), measurement_log_pcr(&log2), SHA256_DIGEST_SIZE) == 0,
           "same sequence should produce same PCR");
}

static void test_new_event_types(void) {
    MeasurementLog log;
    uint8_t digest[SHA256_DIGEST_SIZE];
    const MeasurementEvent *evt;

    printf("  test_new_event_types\n");
    measurement_log_init(&log);
    memset(digest, 0x55, SHA256_DIGEST_SIZE);

    measurement_log_extend(&log, MEVT_SEAL_OP, digest, "seal_data");
    evt = measurement_log_event(&log, 0);
    ASSERT(evt != NULL && evt->event_type == MEVT_SEAL_OP, "SEAL_OP event type");
    ASSERT(strcmp(evt->label, "seal_data") == 0, "SEAL_OP label");

    measurement_log_extend(&log, MEVT_UNSEAL_OP, digest, "unseal_data");
    evt = measurement_log_event(&log, 1);
    ASSERT(evt != NULL && evt->event_type == MEVT_UNSEAL_OP, "UNSEAL_OP event type");

    measurement_log_extend(&log, MEVT_ARTIFACT_PROVISION, digest, "model_v2");
    evt = measurement_log_event(&log, 2);
    ASSERT(evt != NULL && evt->event_type == MEVT_ARTIFACT_PROVISION, "ARTIFACT_PROVISION type");

    measurement_log_extend(&log, MEVT_ARTIFACT_REVOKE, digest, "model_v1");
    evt = measurement_log_event(&log, 3);
    ASSERT(evt != NULL && evt->event_type == MEVT_ARTIFACT_REVOKE, "ARTIFACT_REVOKE type");

    measurement_log_extend(&log, MEVT_BUFFER_BIND, digest, "bind_buf_1");
    evt = measurement_log_event(&log, 4);
    ASSERT(evt != NULL && evt->event_type == MEVT_BUFFER_BIND, "BUFFER_BIND type");

    measurement_log_extend(&log, MEVT_BUFFER_CONSUME, digest, "consume_buf_1");
    evt = measurement_log_event(&log, 5);
    ASSERT(evt != NULL && evt->event_type == MEVT_BUFFER_CONSUME, "BUFFER_CONSUME type");

    measurement_log_extend(&log, MEVT_RISK_ENCODER_LOAD, digest, "risk_encoder");
    evt = measurement_log_event(&log, 6);
    ASSERT(evt != NULL && evt->event_type == MEVT_RISK_ENCODER_LOAD, "RISK_ENCODER_LOAD type");

    measurement_log_extend(&log, MEVT_RUNTIME_STATE_DEGRADED, digest, "runtime_degraded");
    evt = measurement_log_event(&log, 7);
    ASSERT(evt != NULL && evt->event_type == MEVT_RUNTIME_STATE_DEGRADED,
           "RUNTIME_STATE_DEGRADED type");

    ASSERT(measurement_log_count(&log) == 8, "should have 8 events");
}

static void test_extend_with_metadata(void) {
    MeasurementLog log;
    uint8_t digest[SHA256_DIGEST_SIZE];
    const MeasurementEvent *evt;

    printf("  test_extend_with_metadata\n");
    measurement_log_init(&log);
    memset(digest, 0x66, SHA256_DIGEST_SIZE);

    ASSERT(
        measurement_log_extend_with_metadata(
            &log,
            MEVT_BUFFER_ZEROIZE,
            digest,
            "zeroize_buf_9",
            7,
            0,
            2,
            EXECUTION_INPUT_ORIGIN_SHARED_BUFFER) == 0,
        "extend_with_metadata should succeed"
    );

    evt = measurement_log_event(&log, 0);
    ASSERT(evt != NULL, "metadata event should exist");
    ASSERT(evt->runtime_generation == 7, "runtime_generation should match");
    ASSERT(evt->component_load_epoch == 0, "component_load_epoch should remain 0");
    ASSERT(evt->buffer_epoch == 2, "buffer_epoch should match");
    ASSERT(evt->execution_input_origin == EXECUTION_INPUT_ORIGIN_SHARED_BUFFER,
           "execution_input_origin should match");
}

int main(void) {
    printf("--- measurement_log tests ---\n");
    test_init_produces_zero_pcr();
    test_single_extend();
    test_chain_extend();
    test_event_recording();
    test_full_log_rejected();
    test_deterministic_pcr();
    test_new_event_types();
    test_extend_with_metadata();
    printf("measurement_log: %d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
