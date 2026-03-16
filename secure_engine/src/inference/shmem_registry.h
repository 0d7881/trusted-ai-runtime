/**
 * @file shmem_registry.h
 * @brief Shared memory buffer registration for Normal World ↔ Secure World transfers.
 *
 * Mirrors GlobalPlatform TEEC_RegisterSharedMemory semantics:
 * Normal World must register a buffer before the TA can use it for inference.
 * Fixed-size slot array, no heap allocation.
 */

#ifndef TAGW_SHMEM_REGISTRY_H
#define TAGW_SHMEM_REGISTRY_H

#include <stddef.h>
#include <stdint.h>

#define MAX_SHARED_BUFFERS 8
#define MAX_SHMEM_SIZE     32768  /* 32 KiB */

/* Direction flags */
#define SHMEM_INPUT  0x01
#define SHMEM_OUTPUT 0x02
#define SHMEM_INOUT  0x03

typedef enum {
    SHMEM_FREE     = 0,
    SHMEM_ACTIVE   = 1,
    SHMEM_BOUND    = 2,  /* accepted by secure side for a specific op */
    SHMEM_CONSUMED = 3,  /* inference complete, data read */
    SHMEM_ZEROIZED = 4,  /* content zeroed */
} ShmemState;

typedef struct {
    uint32_t   buffer_id;
    uint32_t   size;
    uint8_t    flags;
    ShmemState state;
    uint32_t   epoch;
    uint8_t    data[MAX_SHMEM_SIZE];
} SharedBuffer;

typedef struct {
    SharedBuffer slots[MAX_SHARED_BUFFERS];
} ShmemRegistry;

void          shmem_registry_init(ShmemRegistry *reg);
int           shmem_register(ShmemRegistry *reg, uint32_t buffer_id,
                             const uint8_t *data, uint32_t size, uint8_t flags);
int           shmem_release(ShmemRegistry *reg, uint32_t buffer_id);
SharedBuffer *shmem_lookup(ShmemRegistry *reg, uint32_t buffer_id);
void          shmem_registry_reset(ShmemRegistry *reg);
int           shmem_zeroize(ShmemRegistry *reg, uint32_t buffer_id);
int           shmem_check_epoch(ShmemRegistry *reg, uint32_t buffer_id,
                                uint32_t expected_epoch);
int           shmem_bind(ShmemRegistry *reg, uint32_t buffer_id);
SharedBuffer *shmem_consume(ShmemRegistry *reg, uint32_t buffer_id);

#endif /* TAGW_SHMEM_REGISTRY_H */
