/**
 * @file ta_protocol_io.h
 * @brief Low-level protocol I/O helpers for mock_ta.
 */

#ifndef TAGW_TA_PROTOCOL_IO_H
#define TAGW_TA_PROTOCOL_IO_H

#include "vendor/cJSON.h"

#include <stddef.h>
#include <stdint.h>

int ta_read_exact(int fd, uint8_t *buf, size_t len);
int ta_write_exact(int fd, const uint8_t *buf, size_t len);
int ta_send_response(int fd, uint8_t cmd, const uint8_t *payload, uint32_t len);
int ta_send_error(int fd, uint8_t cmd);
int ta_send_json_response(int fd, uint8_t cmd, const cJSON *payload);
int ta_json_get_string(const cJSON *root, const char *field, char *out, size_t out_size);
int ta_json_get_optional_string(const cJSON *root, const char *field, char *out, size_t out_size);
int ta_json_get_u32(const cJSON *root, const char *field, uint32_t *out);
int ta_join_rights(const cJSON *rights, char *out, size_t out_size);

#endif /* TAGW_TA_PROTOCOL_IO_H */
