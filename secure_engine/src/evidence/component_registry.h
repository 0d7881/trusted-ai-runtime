/**
 * @file component_registry.h
 * @brief Protected compute component lifecycle management.
 *
 * Tracks loaded components (e.g., risk_head) with their state and measurement.
 */

#ifndef TAGW_COMPONENT_REGISTRY_H
#define TAGW_COMPONENT_REGISTRY_H

#include <stdint.h>

#define MAX_COMPONENTS       4
#define MAX_COMPONENT_NAME  32
#define SHA256_DIGEST_SIZE  32

typedef enum {
    COMP_UNLOADED = 0,
    COMP_LOADING  = 1,
    COMP_READY    = 2,
    COMP_ERROR    = 3,
} ComponentState;

typedef struct {
    uint32_t id;
    char     name[MAX_COMPONENT_NAME];
    uint8_t  state;
    uint8_t  measurement[SHA256_DIGEST_SIZE];
    uint32_t load_epoch;
} ComponentEntry;

typedef struct {
    ComponentEntry entries[MAX_COMPONENTS];
    uint32_t epoch_counter;
} ComponentRegistry;

/**
 * Initialize component registry.
 */
void component_registry_init(ComponentRegistry *reg);

/**
 * Load a component into the registry.
 * @param name Component name (must be unique).
 * @param measurement SHA256 measurement of the component.
 * @param out_id Output: assigned component ID.
 * @return 0 on success, -1 on error (full or duplicate name).
 */
int component_load(ComponentRegistry *reg, const char *name,
                   const uint8_t *measurement, uint32_t *out_id);

/**
 * Unload a component by ID.
 * @return 0 on success, -1 if not found.
 */
int component_unload(ComponentRegistry *reg, uint32_t id);

/**
 * Lookup component by ID.
 * @return Pointer to entry or NULL if not found.
 */
ComponentEntry *component_lookup(ComponentRegistry *reg, uint32_t id);

/**
 * Lookup component by name.
 * @return Pointer to entry or NULL if not found.
 */
ComponentEntry *component_lookup_by_name(ComponentRegistry *reg, const char *name);

/**
 * Update component state.
 * @return 0 on success, -1 if not found.
 */
int component_set_state(ComponentRegistry *reg, uint32_t id, ComponentState state);

#endif /* TAGW_COMPONENT_REGISTRY_H */
