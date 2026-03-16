/**
 * @file ta_protocol_io.c
 * @brief Low-level protocol I/O helpers for mock_ta.
 */

#include "ta_protocol_io.h"

#include "securec_shim.h"
#include "ta_protocol.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int ta_read_exact(int fd, uint8_t *buf, size_t len) {
    size_t total = 0;

    while (total < len) {
        ssize_t read_len = read(fd, buf + total, len - total);
        if (read_len <= 0) return -1;
        total += (size_t)read_len;
    }
    return 0;
}

int ta_write_exact(int fd, const uint8_t *buf, size_t len) {
    size_t total = 0;

    while (total < len) {
        ssize_t write_len = write(fd, buf + total, len - total);
        if (write_len <= 0) return -1;
        total += (size_t)write_len;
    }
    return 0;
}

int ta_send_response(int fd, uint8_t cmd, const uint8_t *payload, uint32_t len) {
    uint8_t header[TA_HEADER_LEN];

    ta_write_header(header, cmd, len);
    if (ta_write_exact(fd, header, TA_HEADER_LEN) < 0) return -1;
    if (len > 0 && ta_write_exact(fd, payload, len) < 0) return -1;
    return 0;
}

int ta_send_error(int fd, uint8_t cmd) {
    uint8_t payload = STATUS_ERROR;

    return ta_send_response(fd, cmd, &payload, 1);
}

int ta_send_json_response(int fd, uint8_t cmd, const cJSON *payload) {
    char *json_str = cJSON_PrintUnformatted(payload);
    uint8_t *response;
    size_t json_len;
    int rc;

    if (!json_str) return ta_send_error(fd, cmd);
    json_len = strlen(json_str);
    response = malloc(json_len + 1);
    if (!response) {
        free(json_str);
        return ta_send_error(fd, cmd);
    }

    response[0] = STATUS_OK;
    memcpy(response + 1, json_str, json_len);
    rc = ta_send_response(fd, cmd, response, (uint32_t)(json_len + 1));

    free(response);
    free(json_str);
    return rc;
}

int ta_json_get_string(const cJSON *root, const char *field, char *out, size_t out_size) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, field);
    size_t input_len;

    if (!cJSON_IsString(item) || !item->valuestring || out_size == 0) return -1;
    input_len = strlen(item->valuestring);
    if (input_len + 1 > out_size) return -1;
    return strcpy_s(out, out_size, item->valuestring) == EOK ? 0 : -1;
}

int ta_json_get_optional_string(const cJSON *root, const char *field, char *out, size_t out_size) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, field);
    size_t input_len;

    if (!out || out_size == 0) return -1;
    out[0] = '\0';
    if (item == NULL) return 0;
    if (!cJSON_IsString(item) || !item->valuestring) return -1;
    input_len = strlen(item->valuestring);
    if (input_len + 1 > out_size) return -1;
    return strcpy_s(out, out_size, item->valuestring) == EOK ? 1 : -1;
}

int ta_json_get_u32(const cJSON *root, const char *field, uint32_t *out) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, field);

    if (!cJSON_IsNumber(item) || !out) return -1;
    if (item->valuedouble < 0.0 || item->valuedouble > 4294967295.0) return -1;
    *out = (uint32_t)item->valuedouble;
    return 0;
}

int ta_join_rights(const cJSON *rights, char *out, size_t out_size) {
    size_t used = 0;
    const cJSON *item = NULL;

    if (out_size == 0) return -1;
    out[0] = '\0';
    if (!cJSON_IsArray(rights)) return -1;

    cJSON_ArrayForEach(item, rights) {
        size_t item_len;

        if (!cJSON_IsString(item) || !item->valuestring) return -1;
        item_len = strlen(item->valuestring);
        if (used > 0) {
            if (used + 1 >= out_size) return -1;
            out[used++] = ',';
            out[used] = '\0';
        }
        if (used + item_len >= out_size) return -1;
        if (memcpy_s(out + used, out_size - used, item->valuestring, item_len) != EOK) return -1;
        used += item_len;
        out[used] = '\0';
    }
    return used > 0 ? 0 : -1;
}
