/**
 * @file test_sealed_storage.c
 * @brief Tests for measurement-bound sealed storage.
 */

#include "sealed_storage.h"
#include "hmac_sha256.h"
#include "measurement_log.h"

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

static const uint8_t TEST_KEY[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
};

static void test_seal_unseal_roundtrip(void) {
    printf("test_seal_unseal_roundtrip\n");

    uint8_t pcr[32];
    uint8_t plaintext[] = "hello sealed world";
    uint8_t blob[256];
    size_t blob_len = sizeof(blob);
    uint8_t recovered[256];
    size_t recovered_len = sizeof(recovered);

    memset(pcr, 0xAA, sizeof(pcr));

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr,
                               plaintext, sizeof(plaintext),
                               blob, &blob_len);
    ASSERT(rc == 0, "seal should succeed");
    ASSERT(blob_len == sizeof(plaintext) + SEALED_OVERHEAD, "blob length correct");

    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY), pcr,
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == 0, "unseal should succeed");
    ASSERT(recovered_len == sizeof(plaintext), "recovered length matches");
    ASSERT(memcmp(recovered, plaintext, sizeof(plaintext)) == 0, "data matches");
}

static void test_pcr_mismatch_fails(void) {
    printf("test_pcr_mismatch_fails\n");

    uint8_t pcr_at_seal[32];
    uint8_t pcr_after[32];
    uint8_t plaintext[] = "sensitive data";
    uint8_t blob[256];
    size_t blob_len = sizeof(blob);
    uint8_t recovered[256];
    size_t recovered_len = sizeof(recovered);

    memset(pcr_at_seal, 0xBB, sizeof(pcr_at_seal));
    memset(pcr_after, 0xCC, sizeof(pcr_after));

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr_at_seal,
                               plaintext, sizeof(plaintext),
                               blob, &blob_len);
    ASSERT(rc == 0, "seal should succeed");

    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY), pcr_after,
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == -1, "unseal should fail with different PCR");
}

static void test_tampered_blob_fails(void) {
    printf("test_tampered_blob_fails\n");

    uint8_t pcr[32];
    uint8_t plaintext[] = "untampered data";
    uint8_t blob[256];
    size_t blob_len = sizeof(blob);
    uint8_t recovered[256];
    size_t recovered_len = sizeof(recovered);

    memset(pcr, 0xDD, sizeof(pcr));

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr,
                               plaintext, sizeof(plaintext),
                               blob, &blob_len);
    ASSERT(rc == 0, "seal should succeed");

    /* Tamper with data portion */
    blob[SEALED_PCR_LEN] ^= 0xFF;

    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY), pcr,
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == -1, "unseal should fail with tampered data");
}

static void test_tampered_tag_fails(void) {
    printf("test_tampered_tag_fails\n");

    uint8_t pcr[32];
    uint8_t plaintext[] = "tag test";
    uint8_t blob[256];
    size_t blob_len = sizeof(blob);
    uint8_t recovered[256];
    size_t recovered_len = sizeof(recovered);

    memset(pcr, 0xEE, sizeof(pcr));

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr,
                               plaintext, sizeof(plaintext),
                               blob, &blob_len);
    ASSERT(rc == 0, "seal should succeed");

    /* Tamper with HMAC tag (last 32 bytes) */
    blob[blob_len - 1] ^= 0xFF;

    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY), pcr,
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == -1, "unseal should fail with tampered tag");
}

static void test_empty_data(void) {
    printf("test_empty_data\n");

    uint8_t pcr[32];
    uint8_t blob[256];
    size_t blob_len = sizeof(blob);
    uint8_t recovered[256];
    size_t recovered_len = sizeof(recovered);

    memset(pcr, 0x11, sizeof(pcr));

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr,
                               NULL, 0,
                               blob, &blob_len);
    ASSERT(rc == 0, "seal empty data should succeed");
    ASSERT(blob_len == SEALED_OVERHEAD, "blob is just overhead for empty data");

    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY), pcr,
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == 0, "unseal empty data should succeed");
    ASSERT(recovered_len == 0, "recovered length is zero");
}

static void test_buffer_too_small(void) {
    printf("test_buffer_too_small\n");

    uint8_t pcr[32];
    uint8_t plaintext[] = "test";
    uint8_t small_blob[4];  /* Way too small */
    size_t small_len = sizeof(small_blob);

    memset(pcr, 0x22, sizeof(pcr));

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr,
                               plaintext, sizeof(plaintext),
                               small_blob, &small_len);
    ASSERT(rc == -1, "seal should fail with undersized output buffer");
}

static void test_null_key_fails(void) {
    printf("test_null_key_fails\n");

    uint8_t pcr[32];
    uint8_t plaintext[] = "test";
    uint8_t blob[256];
    size_t blob_len = sizeof(blob);

    memset(pcr, 0x33, sizeof(pcr));

    int rc = sealed_store_seal(NULL, 0, pcr, plaintext, sizeof(plaintext), blob, &blob_len);
    ASSERT(rc == -1, "seal should fail with null key");
}

static void test_measurement_integration(void) {
    printf("test_measurement_integration\n");

    MeasurementLog log;
    uint8_t pcr_at_seal[32];
    uint8_t plaintext[] = "measurement test";
    uint8_t blob[256];
    size_t blob_len = sizeof(blob);
    uint8_t recovered[256];
    size_t recovered_len = sizeof(recovered);
    uint8_t digest[SHA256_DIGEST_SIZE];

    measurement_log_init(&log);

    /* Extend to get a non-zero PCR */
    sha256((const uint8_t *)"binary", 6, digest);
    measurement_log_extend(&log, MEVT_RUNTIME_BINARY, digest, "binary");
    memcpy(pcr_at_seal, measurement_log_pcr(&log), 32);

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr_at_seal,
                               plaintext, sizeof(plaintext),
                               blob, &blob_len);
    ASSERT(rc == 0, "seal at current PCR should succeed");

    /* Unseal with same PCR should work */
    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY), pcr_at_seal,
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == 0, "unseal with same PCR should succeed");

    /* Now extend the log — PCR changes */
    sha256((const uint8_t *)"new_component", 13, digest);
    measurement_log_extend(&log, MEVT_COMPONENT_LOAD, digest, "new_component");

    /* Unseal with new PCR should fail */
    recovered_len = sizeof(recovered);
    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY),
                             measurement_log_pcr(&log),
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == -1, "unseal should fail after PCR change");
}

static void test_large_data(void) {
    printf("test_large_data\n");

    uint8_t pcr[32];
    uint8_t plaintext[4096];
    uint8_t blob[4096 + SEALED_OVERHEAD + 16];
    size_t blob_len = sizeof(blob);
    uint8_t recovered[4096];
    size_t recovered_len = sizeof(recovered);

    memset(pcr, 0x44, sizeof(pcr));
    for (int i = 0; i < 4096; i++) plaintext[i] = (uint8_t)(i & 0xFF);

    int rc = sealed_store_seal(TEST_KEY, sizeof(TEST_KEY), pcr,
                               plaintext, sizeof(plaintext),
                               blob, &blob_len);
    ASSERT(rc == 0, "seal large data should succeed");

    rc = sealed_store_unseal(TEST_KEY, sizeof(TEST_KEY), pcr,
                             blob, blob_len,
                             recovered, &recovered_len);
    ASSERT(rc == 0, "unseal large data should succeed");
    ASSERT(recovered_len == sizeof(plaintext), "large data length matches");
    ASSERT(memcmp(recovered, plaintext, sizeof(plaintext)) == 0, "large data matches");
}

int main(void) {
    printf("=== sealed_storage tests ===\n\n");

    test_seal_unseal_roundtrip();
    test_pcr_mismatch_fails();
    test_tampered_blob_fails();
    test_tampered_tag_fails();
    test_empty_data();
    test_buffer_too_small();
    test_null_key_fails();
    test_measurement_integration();
    test_large_data();

    printf("\n%d/%d tests passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
