/**
 * @file ta_boundary_lifecycle.c
 * @brief Internal Secure World lifecycle helpers shared across handlers.
 */

#include "ta_boundary_lifecycle.h"

#include "execution_proof_store.h"
#include "session_mgr.h"
#include "shmem_registry.h"
#include "ta_runtime.h"

#include <stdio.h>
#include <string.h>

void ta_refresh_runtime_measurement(void) {
    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);
}

void ta_capture_runtime_snapshot(RuntimeSnapshot *snapshot) {
    snapshot->measurement_log = g_measurement_log;
    snapshot->component_registry = g_component_registry;
    memcpy(snapshot->runtime_measurement, g_runtime_measurement, sizeof(snapshot->runtime_measurement));
    snapshot->secure_inference_generation = g_secure_inference_generation;
    snapshot->runtime_storage_state = g_runtime_storage_state;
    snapshot->runtime_storage_reason = g_runtime_storage_reason;
    snapshot->runtime_persisted_generation = g_runtime_persisted_generation;
    snapshot->runtime_witness_generation = g_runtime_witness_generation;
    snapshot->risk_encoder = g_risk_encoder;
    snapshot->risk_head = g_risk_head;
}

void ta_restore_runtime_snapshot(const RuntimeSnapshot *snapshot) {
    g_measurement_log = snapshot->measurement_log;
    g_component_registry = snapshot->component_registry;
    memcpy(g_runtime_measurement, snapshot->runtime_measurement, sizeof(snapshot->runtime_measurement));
    g_secure_inference_generation = snapshot->secure_inference_generation;
    g_runtime_storage_state = snapshot->runtime_storage_state;
    g_runtime_storage_reason = snapshot->runtime_storage_reason;
    g_runtime_persisted_generation = snapshot->runtime_persisted_generation;
    g_runtime_witness_generation = snapshot->runtime_witness_generation;
    g_risk_encoder = snapshot->risk_encoder;
    g_risk_head = snapshot->risk_head;
}

void ta_release_runtime_snapshot(RuntimeSnapshot *snapshot) {
    risk_encoder_free(&snapshot->risk_encoder);
    risk_head_free(&snapshot->risk_head);
}

int ta_extend_runtime_event_with_metadata(
    MeasurementEventType event_type,
    const uint8_t digest[SHA256_DIGEST_SIZE],
    const char *label,
    uint32_t component_load_epoch,
    uint32_t buffer_epoch,
    ExecutionInputOrigin execution_input_origin
) {
    if (measurement_log_extend_with_metadata(
            &g_measurement_log,
            event_type,
            digest,
            label,
            g_secure_inference_generation,
            component_load_epoch,
            buffer_epoch,
            execution_input_origin) != 0) {
        return -1;
    }
    ta_refresh_runtime_measurement();
    return 0;
}

int ta_extend_runtime_event(
    MeasurementEventType event_type,
    const uint8_t digest[SHA256_DIGEST_SIZE],
    const char *label
) {
    return ta_extend_runtime_event_with_metadata(
        event_type,
        digest,
        label,
        0,
        0,
        EXECUTION_INPUT_ORIGIN_NONE
    );
}

int ta_unload_component_if_present(const char *name) {
    ComponentEntry *existing = component_lookup_by_name(&g_component_registry, name);
    uint8_t unload_digest[SHA256_DIGEST_SIZE];
    uint32_t load_epoch;

    if (!existing) return 0;
    load_epoch = existing->load_epoch;
    sha256((const uint8_t *)name, strlen(name), unload_digest);
    if (ta_extend_runtime_event_with_metadata(
            MEVT_COMPONENT_UNLOAD,
            unload_digest,
            name,
            load_epoch,
            0,
            EXECUTION_INPUT_ORIGIN_NONE) != 0) {
        return -1;
    }
    return component_unload(&g_component_registry, existing->id);
}

int ta_register_component_if_loaded(
    const char *name,
    const uint8_t measurement[SHA256_DIGEST_SIZE],
    uint32_t *component_id
) {
    uint32_t assigned_id = 0;

    if (component_load(&g_component_registry, name, measurement, &assigned_id) != 0) return -1;
    if (component_id) *component_id = assigned_id;
    if (ta_extend_runtime_event_with_metadata(
            MEVT_COMPONENT_LOAD,
            measurement,
            name,
            ta_component_load_epoch(name),
            0,
            EXECUTION_INPUT_ORIGIN_NONE) != 0) {
        component_unload(&g_component_registry, assigned_id);
        return -1;
    }
    return 0;
}

int ta_commit_secure_world_update(void) {
    g_secure_inference_generation++;
    if (ta_persist_runtime_state_and_refresh_measurement("runtime_state_sync") != 0) return -1;
    session_invalidate_all();
    execution_proof_store_invalidate_all();
    return 0;
}

int ta_append_buffer_lifecycle_event_with_epoch(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id,
    uint32_t buffer_epoch
) {
    return ta_append_buffer_lifecycle_event_with_epoch_and_index(
        event_type,
        prefix,
        buffer_id,
        buffer_epoch,
        NULL
    );
}

int ta_append_buffer_lifecycle_event_with_epoch_and_index(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id,
    uint32_t buffer_epoch,
    uint32_t *event_index
) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    char label[64];

    snprintf(label, sizeof(label), "%s_%u", prefix, buffer_id);
    sha256((const uint8_t *)label, strlen(label), digest);
    if (ta_extend_runtime_event_with_metadata(
        event_type,
        digest,
        label,
        0,
        buffer_epoch,
        EXECUTION_INPUT_ORIGIN_SHARED_BUFFER
    ) != 0) {
        return -1;
    }
    if (event_index) *event_index = measurement_log_count(&g_measurement_log) - 1;
    return 0;
}

int ta_append_buffer_lifecycle_event(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id
) {
    return ta_append_buffer_lifecycle_event_and_index(
        event_type,
        prefix,
        buffer_id,
        NULL
    );
}

int ta_append_buffer_lifecycle_event_and_index(
    MeasurementEventType event_type,
    const char *prefix,
    uint32_t buffer_id,
    uint32_t *event_index
) {
    return ta_append_buffer_lifecycle_event_with_epoch_and_index(
        event_type,
        prefix,
        buffer_id,
        ta_current_buffer_epoch(buffer_id),
        event_index
    );
}

uint32_t ta_current_buffer_epoch(uint32_t buffer_id) {
    for (int i = 0; i < MAX_SHARED_BUFFERS; i++) {
        SharedBuffer *buf = &g_shmem_registry.slots[i];

        if (buf->buffer_id == buffer_id && buf->state != SHMEM_FREE) return buf->epoch;
    }
    return 0;
}
