/**
 * @file component_registry.c
 * @brief Protected compute component lifecycle implementation.
 */

#include "component_registry.h"

#include <string.h>

void component_registry_init(ComponentRegistry *reg) {
    memset(reg, 0, sizeof(*reg));
}

int component_load(ComponentRegistry *reg, const char *name,
                   const uint8_t *measurement, uint32_t *out_id) {
    size_t name_len;
    int free_slot = -1;

    if (!name || !measurement) return -1;
    name_len = strlen(name);
    if (name_len == 0 || name_len >= MAX_COMPONENT_NAME) return -1;

    /* Check for duplicate name and find free slot */
    for (int i = 0; i < MAX_COMPONENTS; i++) {
        if (reg->entries[i].state != COMP_UNLOADED) {
            if (strcmp(reg->entries[i].name, name) == 0) {
                return -1;  /* Duplicate name */
            }
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }

    if (free_slot < 0) return -1;  /* Registry full */

    reg->epoch_counter++;
    reg->entries[free_slot].id = (uint32_t)free_slot + 1;  /* 1-based IDs */
    strncpy(reg->entries[free_slot].name, name, MAX_COMPONENT_NAME - 1);
    reg->entries[free_slot].name[MAX_COMPONENT_NAME - 1] = '\0';
    reg->entries[free_slot].state = COMP_READY;
    memcpy(reg->entries[free_slot].measurement, measurement, SHA256_DIGEST_SIZE);
    reg->entries[free_slot].load_epoch = reg->epoch_counter;

    if (out_id) *out_id = reg->entries[free_slot].id;
    return 0;
}

int component_unload(ComponentRegistry *reg, uint32_t id) {
    for (int i = 0; i < MAX_COMPONENTS; i++) {
        if (reg->entries[i].id == id && reg->entries[i].state != COMP_UNLOADED) {
            memset(&reg->entries[i], 0, sizeof(reg->entries[i]));
            return 0;
        }
    }
    return -1;
}

ComponentEntry *component_lookup(ComponentRegistry *reg, uint32_t id) {
    for (int i = 0; i < MAX_COMPONENTS; i++) {
        if (reg->entries[i].id == id && reg->entries[i].state != COMP_UNLOADED) {
            return &reg->entries[i];
        }
    }
    return NULL;
}

ComponentEntry *component_lookup_by_name(ComponentRegistry *reg, const char *name) {
    if (!name) return NULL;
    for (int i = 0; i < MAX_COMPONENTS; i++) {
        if (reg->entries[i].state != COMP_UNLOADED &&
            strcmp(reg->entries[i].name, name) == 0) {
            return &reg->entries[i];
        }
    }
    return NULL;
}

int component_set_state(ComponentRegistry *reg, uint32_t id, ComponentState state) {
    ComponentEntry *entry = component_lookup(reg, id);
    if (!entry) return -1;
    entry->state = (uint8_t)state;
    return 0;
}
