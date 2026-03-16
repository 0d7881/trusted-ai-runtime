/**
 * @file ta_handlers_evidence.c
 * @brief Measurement and component lifecycle handlers for mock_ta.
 */

#include "ta_handlers.h"

#include "ta_boundary_lifecycle.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <stdio.h>
#include <string.h>

#define MEASUREMENT_EVENT_WIRE_SIZE_MAX \
    (4 + 1 + SHA256_DIGEST_SIZE + 4 + 4 + 4 + 1 + 1 + MAX_EVENT_LABEL_LEN)

static int write_measurement_event(
    uint8_t *response,
    size_t response_cap,
    size_t *pos,
    const MeasurementEvent *event
) {
    if (!event) return 0;
    if (
        *pos + 4 + 1 + SHA256_DIGEST_SIZE + 4 + 4 + 4 + 1 + 1 + event->label_len > response_cap
    ) {
        return -1;
    }

    ta_write_u32_le(response + *pos, event->index);
    *pos += 4;
    response[(*pos)++] = event->event_type;
    memcpy(response + *pos, event->digest, SHA256_DIGEST_SIZE);
    *pos += SHA256_DIGEST_SIZE;
    ta_write_u32_le(response + *pos, event->runtime_generation);
    *pos += 4;
    ta_write_u32_le(response + *pos, event->component_load_epoch);
    *pos += 4;
    ta_write_u32_le(response + *pos, event->buffer_epoch);
    *pos += 4;
    response[(*pos)++] = event->execution_input_origin;
    response[(*pos)++] = event->label_len;
    if (event->label_len > 0) {
        memcpy(response + *pos, event->label, event->label_len);
        *pos += event->label_len;
    }
    return 0;
}

int handle_measurement_log(int fd) {
    uint32_t count = measurement_log_count(&g_measurement_log);
    uint8_t response[1 + SHA256_DIGEST_SIZE + 4 + MAX_MEASUREMENT_EVENTS * MEASUREMENT_EVENT_WIRE_SIZE_MAX];
    size_t pos = 0;

    response[pos++] = STATUS_OK;
    memcpy(response + pos, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);
    pos += SHA256_DIGEST_SIZE;
    ta_write_u32_le(response + pos, count);
    pos += 4;

    for (uint32_t i = 0; i < count; i++) {
        const MeasurementEvent *event = measurement_log_event(&g_measurement_log, i);

        if (write_measurement_event(response, sizeof(response), &pos, event) != 0) break;
    }

    return ta_send_response(fd, CMD_MEASUREMENT_LOG, response, (uint32_t)pos);
}

int handle_load_component(int fd, const uint8_t *payload, uint32_t len) {
    char name[MAX_COMPONENT_NAME];
    uint8_t name_len;
    uint32_t component_id;
    uint8_t response[5];

    if (len < 1) return ta_send_error(fd, CMD_LOAD_COMPONENT);
    name_len = payload[0];
    if (name_len == 0 || name_len >= MAX_COMPONENT_NAME) return ta_send_error(fd, CMD_LOAD_COMPONENT);
    if (len < (uint32_t)(1 + name_len)) return ta_send_error(fd, CMD_LOAD_COMPONENT);

    memcpy(name, payload + 1, name_len);
    name[name_len] = '\0';

    if (g_sandbox_locked) return ta_send_error(fd, CMD_LOAD_COMPONENT);
    if (strcmp(name, "risk_head") != 0) return ta_send_error(fd, CMD_LOAD_COMPONENT);
    if (ta_unload_component_if_present(name) != 0) return ta_send_error(fd, CMD_LOAD_COMPONENT);
    if (ta_register_component_if_loaded(name, g_risk_head.measurement, &component_id) != 0) {
        return ta_send_error(fd, CMD_LOAD_COMPONENT);
    }

    response[0] = STATUS_OK;
    ta_write_u32_le(response + 1, component_id);
    return ta_send_response(fd, CMD_LOAD_COMPONENT, response, sizeof(response));
}

int handle_unload_component(int fd, const uint8_t *payload, uint32_t len) {
    uint32_t component_id;
    ComponentEntry *entry;
    char name[MAX_COMPONENT_NAME];
    uint8_t response = STATUS_OK;

    if (len < 4) return ta_send_error(fd, CMD_UNLOAD_COMPONENT);
    component_id = ta_read_u32_le(payload);
    entry = component_lookup(&g_component_registry, component_id);
    if (!entry) return ta_send_error(fd, CMD_UNLOAD_COMPONENT);
    memcpy(name, entry->name, strlen(entry->name) + 1);
    if (strcmp(name, "risk_head") == 0) {
        risk_head_free(&g_risk_head);
    }
    if (ta_unload_component_if_present(name) != 0) return ta_send_error(fd, CMD_UNLOAD_COMPONENT);
    return ta_send_response(fd, CMD_UNLOAD_COMPONENT, &response, 1);
}

int handle_component_status(int fd, const uint8_t *payload, uint32_t len) {
    uint8_t response[2048];
    size_t pos = 0;

    response[pos++] = STATUS_OK;

    if (len >= 4) {
        uint32_t component_id = ta_read_u32_le(payload);
        ComponentEntry *entry = component_lookup(&g_component_registry, component_id);
        uint8_t name_len;

        if (!entry) return ta_send_error(fd, CMD_COMPONENT_STATUS);
        ta_write_u32_le(response + pos, entry->id);
        pos += 4;
        name_len = (uint8_t)strlen(entry->name);
        response[pos++] = name_len;
        memcpy(response + pos, entry->name, name_len);
        pos += name_len;
        response[pos++] = entry->state;
        memcpy(response + pos, entry->measurement, SHA256_DIGEST_SIZE);
        pos += SHA256_DIGEST_SIZE;
        ta_write_u32_le(response + pos, entry->load_epoch);
        pos += 4;
    } else {
        uint8_t count = 0;
        size_t count_pos = pos;

        pos++;
        for (int i = 0; i < MAX_COMPONENTS; i++) {
            ComponentEntry *entry = &g_component_registry.entries[i];
            uint8_t name_len;

            if (entry->state == COMP_UNLOADED) continue;
            count++;
            ta_write_u32_le(response + pos, entry->id);
            pos += 4;
            name_len = (uint8_t)strlen(entry->name);
            response[pos++] = name_len;
            memcpy(response + pos, entry->name, name_len);
            pos += name_len;
            response[pos++] = entry->state;
            memcpy(response + pos, entry->measurement, SHA256_DIGEST_SIZE);
            pos += SHA256_DIGEST_SIZE;
            ta_write_u32_le(response + pos, entry->load_epoch);
            pos += 4;
        }
        response[count_pos] = count;
    }

    return ta_send_response(fd, CMD_COMPONENT_STATUS, response, (uint32_t)pos);
}
