/**
 * @file ta_boundary_lifecycle.h
 * @brief Internal Secure World lifecycle helpers shared across handlers.
 */

#ifndef TAGW_TA_BOUNDARY_LIFECYCLE_H
#define TAGW_TA_BOUNDARY_LIFECYCLE_H

#include "component_registry.h"
#include "measurement_log.h"
#include "risk_encoder.h"
#include "risk_head.h"
#include "runtime_state.h"

#include <stdint.h>

typedef struct {
    MeasurementLog measurement_log;
    ComponentRegistry component_registry;
    uint8_t runtime_measurement[SHA256_DIGEST_SIZE];
    uint32_t secure_inference_generation;
    RuntimeStorageState runtime_storage_state;
    RuntimeStorageReason runtime_storage_reason;
    uint32_t runtime_persisted_generation;
    uint32_t runtime_witness_generation;
    RiskEncoder risk_encoder;
    RiskHead risk_head;
} RuntimeSnapshot;

_Static_assert(
    sizeof(RuntimeSnapshot) < 32768,
    "RuntimeSnapshot must not capture shared-buffer payloads"
);

void ta_refresh_runtime_measurement(void);
void ta_capture_runtime_snapshot(RuntimeSnapshot *snapshot);
void ta_restore_runtime_snapshot(const RuntimeSnapshot *snapshot);
void ta_release_runtime_snapshot(RuntimeSnapshot *snapshot);
int ta_extend_runtime_event_with_metadata(
    MeasurementEventType event_type,
    const uint8_t digest[SHA256_DIGEST_SIZE],
    const char *label,
    uint32_t component_load_epoch,
    uint32_t buffer_epoch,
    ExecutionInputOrigin execution_input_origin
);
int ta_extend_runtime_event(
    MeasurementEventType event_type,
    const uint8_t digest[SHA256_DIGEST_SIZE],
    const char *label
);
int ta_unload_component_if_present(const char *name);
int ta_register_component_if_loaded(
    const char *name,
    const uint8_t measurement[SHA256_DIGEST_SIZE],
    uint32_t *component_id
);
int ta_commit_secure_world_update(void);
int ta_append_buffer_lifecycle_event_with_epoch(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id,
    uint32_t buffer_epoch
);
int ta_append_buffer_lifecycle_event_with_epoch_and_index(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id,
    uint32_t buffer_epoch,
    uint32_t *event_index
);
int ta_append_buffer_lifecycle_event(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id
);
int ta_append_buffer_lifecycle_event_and_index(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id,
    uint32_t *event_index
);
uint32_t ta_current_buffer_epoch(uint32_t buffer_id);

#endif /* TAGW_TA_BOUNDARY_LIFECYCLE_H */
