/**
 * @file test_component_registry.c
 * @brief Unit tests for component lifecycle management.
 */

#include "component_registry.h"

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

static void test_load_lookup_unload(void) {
    ComponentRegistry reg;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    uint32_t id = 0;
    ComponentEntry *entry;

    printf("  test_load_lookup_unload\n");
    component_registry_init(&reg);
    memset(measurement, 0xAA, SHA256_DIGEST_SIZE);

    ASSERT(component_load(&reg, "risk_head", measurement, &id) == 0,
           "load should succeed");
    ASSERT(id > 0, "id should be assigned");

    entry = component_lookup(&reg, id);
    ASSERT(entry != NULL, "lookup should find component");
    ASSERT(strcmp(entry->name, "risk_head") == 0, "name should match");
    ASSERT(entry->state == COMP_READY, "state should be READY");
    ASSERT(memcmp(entry->measurement, measurement, SHA256_DIGEST_SIZE) == 0,
           "measurement should match");
    ASSERT(entry->load_epoch == 1, "load_epoch should be 1");

    ASSERT(component_unload(&reg, id) == 0, "unload should succeed");
    ASSERT(component_lookup(&reg, id) == NULL, "lookup after unload should return NULL");
}

static void test_lookup_by_name(void) {
    ComponentRegistry reg;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    uint32_t id;
    ComponentEntry *entry;

    printf("  test_lookup_by_name\n");
    component_registry_init(&reg);
    memset(measurement, 0xBB, SHA256_DIGEST_SIZE);

    component_load(&reg, "test_comp", measurement, &id);
    entry = component_lookup_by_name(&reg, "test_comp");
    ASSERT(entry != NULL, "lookup by name should find component");
    ASSERT(entry->id == id, "id should match");

    ASSERT(component_lookup_by_name(&reg, "nonexistent") == NULL,
           "lookup nonexistent name should return NULL");
}

static void test_duplicate_name_rejected(void) {
    ComponentRegistry reg;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    uint32_t id;

    printf("  test_duplicate_name_rejected\n");
    component_registry_init(&reg);
    memset(measurement, 0xCC, SHA256_DIGEST_SIZE);

    ASSERT(component_load(&reg, "dup_test", measurement, &id) == 0,
           "first load should succeed");
    ASSERT(component_load(&reg, "dup_test", measurement, &id) == -1,
           "duplicate name should be rejected");
}

static void test_full_registry_rejected(void) {
    ComponentRegistry reg;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    uint32_t id;
    char name[32];

    printf("  test_full_registry_rejected\n");
    component_registry_init(&reg);
    memset(measurement, 0xDD, SHA256_DIGEST_SIZE);

    for (int i = 0; i < MAX_COMPONENTS; i++) {
        snprintf(name, sizeof(name), "comp_%d", i);
        ASSERT(component_load(&reg, name, measurement, &id) == 0,
               "load within capacity should succeed");
    }

    ASSERT(component_load(&reg, "overflow", measurement, &id) == -1,
           "load beyond capacity should fail");
}

static void test_unload_state(void) {
    ComponentRegistry reg;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    uint32_t id;

    printf("  test_unload_state\n");
    component_registry_init(&reg);
    memset(measurement, 0xEE, SHA256_DIGEST_SIZE);

    component_load(&reg, "to_unload", measurement, &id);
    component_unload(&reg, id);

    /* After unload, slot should be reusable */
    ASSERT(component_load(&reg, "reuse", measurement, &id) == 0,
           "slot should be reusable after unload");
}

static void test_set_state(void) {
    ComponentRegistry reg;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    uint32_t id;
    ComponentEntry *entry;

    printf("  test_set_state\n");
    component_registry_init(&reg);
    memset(measurement, 0xFF, SHA256_DIGEST_SIZE);

    component_load(&reg, "state_test", measurement, &id);
    ASSERT(component_set_state(&reg, id, COMP_ERROR) == 0,
           "set_state should succeed");

    entry = component_lookup(&reg, id);
    ASSERT(entry != NULL && entry->state == COMP_ERROR,
           "state should be ERROR");

    ASSERT(component_set_state(&reg, 999, COMP_READY) == -1,
           "set_state on unknown id should fail");
}

static void test_epoch_increments(void) {
    ComponentRegistry reg;
    uint8_t measurement[SHA256_DIGEST_SIZE];
    uint32_t id1, id2;
    ComponentEntry *e1, *e2;

    printf("  test_epoch_increments\n");
    component_registry_init(&reg);
    memset(measurement, 0x11, SHA256_DIGEST_SIZE);

    component_load(&reg, "first", measurement, &id1);
    component_load(&reg, "second", measurement, &id2);

    e1 = component_lookup(&reg, id1);
    e2 = component_lookup(&reg, id2);

    ASSERT(e1 != NULL && e2 != NULL, "both should exist");
    ASSERT(e1->load_epoch == 1, "first epoch should be 1");
    ASSERT(e2->load_epoch == 2, "second epoch should be 2");
}

int main(void) {
    printf("--- component_registry tests ---\n");
    test_load_lookup_unload();
    test_lookup_by_name();
    test_duplicate_name_rejected();
    test_full_registry_rejected();
    test_unload_state();
    test_set_state();
    test_epoch_increments();
    printf("component_registry: %d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
