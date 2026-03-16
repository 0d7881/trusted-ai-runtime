/**
 * @file shmem_registry.c
 * @brief Fixed-slot shared memory registry — no heap allocation.
 *
 * Buffer lifecycle: FREE → ACTIVE → BOUND → CONSUMED → ZEROIZED → (release) → FREE
 */

#include "shmem_registry.h"

#include <string.h>

void shmem_registry_init(ShmemRegistry *reg) {
    memset(reg, 0, sizeof(*reg));
}

int shmem_register(ShmemRegistry *reg, uint32_t buffer_id,
                   const uint8_t *data, uint32_t size, uint8_t flags) {
    if (size == 0 || size > MAX_SHMEM_SIZE) return -1;
    if (flags == 0 || (flags & ~(uint8_t)SHMEM_INOUT) != 0) return -1;

    /* Reject duplicate buffer_id among non-FREE slots */
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg->slots[i].state != SHMEM_FREE &&
            reg->slots[i].buffer_id == buffer_id) {
            return -1;
        }
    }

    /* Find free slot */
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg->slots[i].state == SHMEM_FREE) {
            reg->slots[i].buffer_id = buffer_id;
            reg->slots[i].size = size;
            reg->slots[i].flags = flags;
            reg->slots[i].state = SHMEM_ACTIVE;
            reg->slots[i].epoch = 0;
            memcpy(reg->slots[i].data, data, size);
            return 0;
        }
    }

    return -1;  /* All slots occupied */
}

int shmem_release(ShmemRegistry *reg, uint32_t buffer_id) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg->slots[i].state != SHMEM_FREE &&
            reg->slots[i].buffer_id == buffer_id) {
            memset(&reg->slots[i], 0, sizeof(reg->slots[i]));
            return 0;
        }
    }
    return -1;
}

SharedBuffer *shmem_lookup(ShmemRegistry *reg, uint32_t buffer_id) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg->slots[i].state == SHMEM_ACTIVE &&
            reg->slots[i].buffer_id == buffer_id) {
            return &reg->slots[i];
        }
    }
    return NULL;
}

void shmem_registry_reset(ShmemRegistry *reg) {
    memset(reg, 0, sizeof(*reg));
}

int shmem_bind(ShmemRegistry *reg, uint32_t buffer_id) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg->slots[i].state == SHMEM_ACTIVE &&
            reg->slots[i].buffer_id == buffer_id) {
            reg->slots[i].state = SHMEM_BOUND;
            reg->slots[i].epoch++;
            return 0;
        }
    }
    return -1;
}

SharedBuffer *shmem_consume(ShmemRegistry *reg, uint32_t buffer_id) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg->slots[i].state == SHMEM_BOUND &&
            reg->slots[i].buffer_id == buffer_id) {
            reg->slots[i].state = SHMEM_CONSUMED;
            return &reg->slots[i];
        }
    }
    return NULL;
}

int shmem_zeroize(ShmemRegistry *reg, uint32_t buffer_id) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if ((reg->slots[i].state == SHMEM_ACTIVE ||
             reg->slots[i].state == SHMEM_BOUND ||
             reg->slots[i].state == SHMEM_CONSUMED) &&
            reg->slots[i].buffer_id == buffer_id) {
            /* Use volatile to prevent compiler from optimizing away the memset */
            volatile uint8_t *p = reg->slots[i].data;
            for (uint32_t j = 0; j < reg->slots[i].size; j++) {
                p[j] = 0;
            }
            reg->slots[i].state = SHMEM_ZEROIZED;
            reg->slots[i].epoch++;
            return 0;
        }
    }
    return -1;
}

int shmem_check_epoch(ShmemRegistry *reg, uint32_t buffer_id,
                      uint32_t expected_epoch) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        if (reg->slots[i].buffer_id == buffer_id &&
            reg->slots[i].state != SHMEM_FREE) {
            return reg->slots[i].epoch == expected_epoch ? 0 : -1;
        }
    }
    return -1;
}
