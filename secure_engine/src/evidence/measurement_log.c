/**
 * @file measurement_log.c
 * @brief PCR-extend measurement chain implementation.
 */

#include "measurement_log.h"
#include "hmac_sha256.h"

#include <string.h>

static int measurement_log_extend_full(
    MeasurementLog *log,
    MeasurementEventType type,
    const uint8_t *digest,
    const char *label,
    uint32_t runtime_generation,
    uint32_t component_load_epoch,
    uint32_t buffer_epoch,
    ExecutionInputOrigin execution_input_origin
) {
    uint8_t concat[SHA256_DIGEST_SIZE * 2];
    MeasurementEvent *evt;
    size_t label_len;

    if (!log || !digest) return -1;
    if (log->event_count >= MAX_MEASUREMENT_EVENTS) return -1;

    memcpy(concat, log->pcr, SHA256_DIGEST_SIZE);
    memcpy(concat + SHA256_DIGEST_SIZE, digest, SHA256_DIGEST_SIZE);
    sha256(concat, sizeof(concat), log->pcr);

    evt = &log->events[log->event_count];
    memset(evt, 0, sizeof(*evt));
    evt->index = log->event_count;
    evt->event_type = (uint8_t)type;
    memcpy(evt->digest, digest, SHA256_DIGEST_SIZE);
    evt->runtime_generation = runtime_generation;
    evt->component_load_epoch = component_load_epoch;
    evt->buffer_epoch = buffer_epoch;
    evt->execution_input_origin = (uint8_t)execution_input_origin;

    label_len = label ? strlen(label) : 0;
    if (label_len > MAX_EVENT_LABEL_LEN - 1) label_len = MAX_EVENT_LABEL_LEN - 1;
    evt->label_len = (uint8_t)label_len;
    if (label_len > 0) memcpy(evt->label, label, label_len);
    evt->label[label_len] = '\0';

    log->event_count++;
    return 0;
}

void measurement_log_init(MeasurementLog *log) {
    memset(log, 0, sizeof(*log));
}

int measurement_log_extend_with_metadata(
    MeasurementLog *log,
    MeasurementEventType type,
    const uint8_t *digest,
    const char *label,
    uint32_t runtime_generation,
    uint32_t component_load_epoch,
    uint32_t buffer_epoch,
    ExecutionInputOrigin execution_input_origin
) {
    return measurement_log_extend_full(
        log,
        type,
        digest,
        label,
        runtime_generation,
        component_load_epoch,
        buffer_epoch,
        execution_input_origin
    );
}

int measurement_log_extend(MeasurementLog *log, MeasurementEventType type,
                           const uint8_t *digest, const char *label) {
    return measurement_log_extend_with_metadata(
        log,
        type,
        digest,
        label,
        0,
        0,
        0,
        EXECUTION_INPUT_ORIGIN_NONE
    );
}

const uint8_t *measurement_log_pcr(const MeasurementLog *log) {
    return log->pcr;
}

uint32_t measurement_log_count(const MeasurementLog *log) {
    return log->event_count;
}

const MeasurementEvent *measurement_log_event(const MeasurementLog *log, uint32_t index) {
    if (index >= log->event_count) return NULL;
    return &log->events[index];
}
