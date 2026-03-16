/**
 * @file ta_handlers_storage.c
 * @brief Sealed storage IPC handlers for mock_ta.
 *
 * CMD_SEAL_DATA:   [data_len:u32 LE][data: N bytes] → [status:u8][blob: M bytes]
 * CMD_UNSEAL_DATA: [blob: M bytes]                  → [status:u8][data: N bytes]
 */

#include "ta_handlers.h"

#include "sealed_storage.h"
#include "ta_protocol.h"
#include "ta_protocol_io.h"
#include "ta_runtime.h"

#include <string.h>

int handle_seal_data(int fd, const uint8_t *payload, uint32_t len) {
    uint32_t data_len;
    uint8_t response[1 + TA_MAX_PAYLOAD];
    uint8_t blob[TA_MAX_PAYLOAD];
    size_t blob_len;
    uint8_t seal_digest[SHA256_DIGEST_SIZE];

    if (len < 4) return ta_send_error(fd, CMD_SEAL_DATA);
    data_len = ta_read_u32_le(payload);
    if (len != 4 + data_len) return ta_send_error(fd, CMD_SEAL_DATA);
    if (data_len + SEALED_OVERHEAD > sizeof(blob)) return ta_send_error(fd, CMD_SEAL_DATA);

    blob_len = sizeof(blob);
    if (sealed_store_seal(
            g_attest_key, sizeof(g_attest_key),
            measurement_log_pcr(&g_measurement_log),
            payload + 4, data_len,
            blob, &blob_len) != 0) {
        return ta_send_error(fd, CMD_SEAL_DATA);
    }

    /* Record measurement event */
    sha256(blob, blob_len, seal_digest);
    measurement_log_extend(&g_measurement_log, MEVT_SEAL_OP, seal_digest, "seal_data");
    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);

    response[0] = STATUS_OK;
    memcpy(response + 1, blob, blob_len);
    return ta_send_response(fd, CMD_SEAL_DATA, response, (uint32_t)(1 + blob_len));
}

int handle_unseal_data(int fd, const uint8_t *payload, uint32_t len) {
    uint8_t response[1 + TA_MAX_PAYLOAD];
    uint8_t plaintext[TA_MAX_PAYLOAD];
    size_t plain_len;
    uint8_t unseal_digest[SHA256_DIGEST_SIZE];

    if (len < SEALED_OVERHEAD) return ta_send_error(fd, CMD_UNSEAL_DATA);

    plain_len = sizeof(plaintext);
    if (sealed_store_unseal(
            g_attest_key, sizeof(g_attest_key),
            measurement_log_pcr(&g_measurement_log),
            payload, len,
            plaintext, &plain_len) != 0) {
        return ta_send_error(fd, CMD_UNSEAL_DATA);
    }

    /* Record measurement event */
    sha256(payload, len, unseal_digest);
    measurement_log_extend(&g_measurement_log, MEVT_UNSEAL_OP, unseal_digest, "unseal_data");
    memcpy(g_runtime_measurement, measurement_log_pcr(&g_measurement_log), SHA256_DIGEST_SIZE);

    response[0] = STATUS_OK;
    if (plain_len > 0) {
        memcpy(response + 1, plaintext, plain_len);
    }
    return ta_send_response(fd, CMD_UNSEAL_DATA, response, (uint32_t)(1 + plain_len));
}
