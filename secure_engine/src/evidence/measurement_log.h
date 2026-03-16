/**
 * @file measurement_log.h
 * @brief PCR-extend style measurement chain for runtime events.
 *
 * Provides an ordered, tamper-evident event log where each extend operation
 * updates the PCR: new_pcr = SHA256(old_pcr || new_digest).
 */

#ifndef TAGW_MEASUREMENT_LOG_H
#define TAGW_MEASUREMENT_LOG_H

#include "execution_binding.h"

#include <stdint.h>

#define MAX_MEASUREMENT_EVENTS 64
#define MAX_EVENT_LABEL_LEN    48
#define SHA256_DIGEST_SIZE     32

/* Measurement event types */
typedef enum {
    MEVT_RUNTIME_BINARY   = 0x01,
    MEVT_POLICY_RULES     = 0x02,
    MEVT_RISK_HEAD_LOAD   = 0x03,
    MEVT_RISK_HEAD_UNLOAD = 0x04,
    MEVT_BUFFER_REGISTER  = 0x05,
    MEVT_BUFFER_RELEASE   = 0x06,
    MEVT_COMPONENT_LOAD   = 0x07,
    MEVT_COMPONENT_UNLOAD = 0x08,
    MEVT_BUFFER_ZEROIZE   = 0x09,
    MEVT_SEAL_OP          = 0x0A,
    MEVT_UNSEAL_OP        = 0x0B,
    MEVT_ARTIFACT_PROVISION = 0x0C,
    MEVT_ARTIFACT_REVOKE    = 0x0D,
    MEVT_BUFFER_BIND        = 0x0E,
    MEVT_BUFFER_CONSUME     = 0x0F,
    MEVT_RISK_ENCODER_LOAD      = 0x10,
    MEVT_RUNTIME_STATE_SYNC     = 0x11,
    MEVT_RUNTIME_STATE_RESTORE  = 0x12,
    MEVT_RUNTIME_STATE_DEGRADED = 0x13,
} MeasurementEventType;

typedef struct {
    uint32_t index;
    uint8_t  event_type;
    uint8_t  digest[SHA256_DIGEST_SIZE];
    uint32_t runtime_generation;
    uint32_t component_load_epoch;
    uint32_t buffer_epoch;
    uint8_t  execution_input_origin;
    uint8_t  label_len;
    char     label[MAX_EVENT_LABEL_LEN];
} MeasurementEvent;

typedef struct {
    uint8_t pcr[SHA256_DIGEST_SIZE];
    MeasurementEvent events[MAX_MEASUREMENT_EVENTS];
    uint32_t event_count;
} MeasurementLog;

/**
 * Initialize measurement log with zero PCR.
 */
void measurement_log_init(MeasurementLog *log);

/**
 * Extend PCR with a new digest and record the event.
 * @return 0 on success, -1 if log is full.
 */
int measurement_log_extend(MeasurementLog *log, MeasurementEventType type,
                           const uint8_t *digest, const char *label);
int measurement_log_extend_with_metadata(
    MeasurementLog *log,
    MeasurementEventType type,
    const uint8_t *digest,
    const char *label,
    uint32_t runtime_generation,
    uint32_t component_load_epoch,
    uint32_t buffer_epoch,
    ExecutionInputOrigin execution_input_origin
);

/**
 * Get current PCR value (32 bytes).
 */
const uint8_t *measurement_log_pcr(const MeasurementLog *log);

/**
 * Get number of recorded events.
 */
uint32_t measurement_log_count(const MeasurementLog *log);

/**
 * Get event at index (0-based). Returns NULL if out of range.
 */
const MeasurementEvent *measurement_log_event(const MeasurementLog *log, uint32_t index);

#endif /* TAGW_MEASUREMENT_LOG_H */
