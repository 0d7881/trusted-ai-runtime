/**
 * @file test_shmem_registry.c
 * @brief Unit tests for shared memory buffer registration.
 */

#include "shmem_registry.h"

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

static void test_register_lookup_release(void) {
    ShmemRegistry reg;
    uint8_t data[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    SharedBuffer *buf;

    printf("  test_register_lookup_release\n");
    shmem_registry_init(&reg);

    ASSERT(shmem_register(&reg, 42, data, 16, SHMEM_INPUT) == 0,
           "register should succeed");

    buf = shmem_lookup(&reg, 42);
    ASSERT(buf != NULL, "lookup should find registered buffer");
    ASSERT(buf->buffer_id == 42, "buffer_id should match");
    ASSERT(buf->size == 16, "size should match");
    ASSERT(buf->flags == SHMEM_INPUT, "flags should match");
    ASSERT(buf->state == SHMEM_ACTIVE, "state should be ACTIVE");
    ASSERT(memcmp(buf->data, data, 16) == 0, "data should match");

    ASSERT(shmem_release(&reg, 42) == 0, "release should succeed");
    ASSERT(shmem_lookup(&reg, 42) == NULL, "lookup after release should return NULL");
}

static void test_duplicate_id_rejected(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {0};

    printf("  test_duplicate_id_rejected\n");
    shmem_registry_init(&reg);

    ASSERT(shmem_register(&reg, 1, data, 4, SHMEM_INPUT) == 0,
           "first register should succeed");
    ASSERT(shmem_register(&reg, 1, data, 4, SHMEM_INPUT) == -1,
           "duplicate id should be rejected");
}

static void test_full_registry_rejected(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {0};

    printf("  test_full_registry_rejected\n");
    shmem_registry_init(&reg);

    for (uint32_t i = 0; i < MAX_SHARED_BUFFERS; i++) {
        ASSERT(shmem_register(&reg, i + 100, data, 4, SHMEM_INPUT) == 0,
               "register within capacity should succeed");
    }
    ASSERT(shmem_register(&reg, 999, data, 4, SHMEM_INPUT) == -1,
           "9th buffer should be rejected");
}

static void test_oversize_buffer_rejected(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {0};

    printf("  test_oversize_buffer_rejected\n");
    shmem_registry_init(&reg);

    ASSERT(shmem_register(&reg, 1, data, MAX_SHMEM_SIZE + 1, SHMEM_INPUT) == -1,
           "oversize buffer should be rejected");
    ASSERT(shmem_register(&reg, 2, data, 0, SHMEM_INPUT) == -1,
           "zero-size buffer should be rejected");
}

static void test_release_unknown_id(void) {
    ShmemRegistry reg;

    printf("  test_release_unknown_id\n");
    shmem_registry_init(&reg);

    ASSERT(shmem_release(&reg, 999) == -1,
           "releasing unknown id should fail");
}

static void test_zeroize(void) {
    ShmemRegistry reg;
    uint8_t data[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44};
    SharedBuffer *buf;
    int all_zero;

    printf("  test_zeroize\n");
    shmem_registry_init(&reg);

    shmem_register(&reg, 10, data, 8, SHMEM_INPUT);
    ASSERT(shmem_zeroize(&reg, 10) == 0, "zeroize should succeed");

    /* After zeroize, lookup (ACTIVE only) should return NULL */
    buf = shmem_lookup(&reg, 10);
    ASSERT(buf == NULL, "lookup after zeroize should return NULL (not ACTIVE)");

    /* Check data is zeroed via direct slot inspection */
    all_zero = 1;
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg.slots[i].buffer_id == 10) {
            ASSERT(reg.slots[i].state == SHMEM_ZEROIZED, "state should be ZEROIZED");
            ASSERT(reg.slots[i].epoch == 1, "epoch should be 1 after zeroize");
            for (uint32_t j = 0; j < 8; j++) {
                if (reg.slots[i].data[j] != 0) all_zero = 0;
            }
            ASSERT(all_zero, "data should be all zeros");
            break;
        }
    }
}

static void test_epoch_check(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {1, 2, 3, 4};

    printf("  test_epoch_check\n");
    shmem_registry_init(&reg);

    shmem_register(&reg, 20, data, 4, SHMEM_INPUT);
    ASSERT(shmem_check_epoch(&reg, 20, 0) == 0, "epoch 0 should match initially");
    shmem_zeroize(&reg, 20);
    ASSERT(shmem_check_epoch(&reg, 20, 0) == -1, "epoch 0 should not match after zeroize");
    ASSERT(shmem_check_epoch(&reg, 20, 1) == 0, "epoch 1 should match after zeroize");
}

static void test_release_zeroized(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {1, 2, 3, 4};

    printf("  test_release_zeroized\n");
    shmem_registry_init(&reg);

    shmem_register(&reg, 30, data, 4, SHMEM_INPUT);
    shmem_zeroize(&reg, 30);
    ASSERT(shmem_release(&reg, 30) == 0, "release of zeroized buffer should succeed");
}

static void test_bind_consume_lifecycle(void) {
    ShmemRegistry reg;
    uint8_t data[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
    SharedBuffer *consumed;

    printf("  test_bind_consume_lifecycle\n");
    shmem_registry_init(&reg);

    shmem_register(&reg, 50, data, 8, SHMEM_INPUT);

    /* Bind transitions ACTIVE → BOUND and increments epoch */
    ASSERT(shmem_bind(&reg, 50) == 0, "bind should succeed for ACTIVE buffer");
    ASSERT(reg.slots[0].state == SHMEM_BOUND, "state should be BOUND after bind");
    ASSERT(reg.slots[0].epoch == 1, "epoch should be 1 after bind");

    /* Lookup should not find BOUND buffers (only ACTIVE) */
    ASSERT(shmem_lookup(&reg, 50) == NULL, "lookup should not find BOUND buffer");

    /* Consume transitions BOUND → CONSUMED and returns data pointer */
    consumed = shmem_consume(&reg, 50);
    ASSERT(consumed != NULL, "consume should return buffer pointer");
    ASSERT(consumed->state == SHMEM_CONSUMED, "state should be CONSUMED");
    ASSERT(memcmp(consumed->data, data, 8) == 0, "data should be intact after consume");

    /* Zeroize from CONSUMED state */
    ASSERT(shmem_zeroize(&reg, 50) == 0, "zeroize should succeed for CONSUMED buffer");
    ASSERT(reg.slots[0].state == SHMEM_ZEROIZED, "state should be ZEROIZED");
    ASSERT(reg.slots[0].epoch == 2, "epoch should be 2 after zeroize");
}

static void test_bind_non_active_fails(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {1, 2, 3, 4};

    printf("  test_bind_non_active_fails\n");
    shmem_registry_init(&reg);

    /* Bind on non-existent buffer */
    ASSERT(shmem_bind(&reg, 99) == -1, "bind on unknown buffer should fail");

    /* Bind on already bound buffer */
    shmem_register(&reg, 60, data, 4, SHMEM_INPUT);
    shmem_bind(&reg, 60);
    ASSERT(shmem_bind(&reg, 60) == -1, "double bind should fail");
}

static void test_consume_non_bound_fails(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {1, 2, 3, 4};

    printf("  test_consume_non_bound_fails\n");
    shmem_registry_init(&reg);

    shmem_register(&reg, 70, data, 4, SHMEM_INPUT);

    /* Consume on ACTIVE buffer should fail (must bind first) */
    ASSERT(shmem_consume(&reg, 70) == NULL, "consume on ACTIVE should return NULL");

    /* Consume on non-existent buffer */
    ASSERT(shmem_consume(&reg, 999) == NULL, "consume on unknown should return NULL");
}

static void test_release_from_any_non_free_state(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {1, 2, 3, 4};

    printf("  test_release_from_any_non_free_state\n");
    shmem_registry_init(&reg);

    /* Release from BOUND state */
    shmem_register(&reg, 80, data, 4, SHMEM_INPUT);
    shmem_bind(&reg, 80);
    ASSERT(shmem_release(&reg, 80) == 0, "release from BOUND should succeed");

    /* Release from CONSUMED state */
    shmem_register(&reg, 81, data, 4, SHMEM_INPUT);
    shmem_bind(&reg, 81);
    shmem_consume(&reg, 81);
    ASSERT(shmem_release(&reg, 81) == 0, "release from CONSUMED should succeed");
}

static void test_zeroize_from_bound(void) {
    ShmemRegistry reg;
    uint8_t data[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    int all_zero;

    printf("  test_zeroize_from_bound\n");
    shmem_registry_init(&reg);

    shmem_register(&reg, 90, data, 4, SHMEM_INPUT);
    shmem_bind(&reg, 90);
    ASSERT(shmem_zeroize(&reg, 90) == 0, "zeroize from BOUND should succeed");
    ASSERT(reg.slots[0].state == SHMEM_ZEROIZED, "state should be ZEROIZED");

    all_zero = 1;
    for (uint32_t j = 0; j < 4; j++) {
        if (reg.slots[0].data[j] != 0) all_zero = 0;
    }
    ASSERT(all_zero, "data should be zeroed");
}

int main(void) {
    printf("--- shmem_registry tests ---\n");
    test_register_lookup_release();
    test_duplicate_id_rejected();
    test_full_registry_rejected();
    test_oversize_buffer_rejected();
    test_release_unknown_id();
    test_zeroize();
    test_epoch_check();
    test_release_zeroized();
    test_bind_consume_lifecycle();
    test_bind_non_active_fails();
    test_consume_non_bound_fails();
    test_release_from_any_non_free_state();
    test_zeroize_from_bound();
    printf("shmem_registry: %d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
