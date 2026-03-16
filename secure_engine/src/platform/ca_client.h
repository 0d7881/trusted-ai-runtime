/**
 * @file ca_client.h
 * @brief Client Application (CA) side IPC library.
 *
 * API modeled on GlobalPlatform TEE Client API:
 *   - TEEC_OpenSession  → connect to TA Unix socket
 *   - TEEC_InvokeCommand → send binary command, receive response
 *   - TEEC_CloseSession  → close connection
 *
 * The CA runs in Normal World; the TA (mock_ta) runs in Secure World
 * (simulated as an isolated process with seccomp sandbox).
 */

#ifndef TAGW_CA_CLIENT_H
#define TAGW_CA_CLIENT_H

#include <stddef.h>
#include <stdint.h>

/** Opaque session handle. */
typedef struct {
    int     sock_fd;
    uint8_t session_open;
} TEEC_Session;

/**
 * Open a session to the Trusted Application.
 *
 * @param session   Output: session handle (caller-allocated).
 * @param sock_path Path to the TA Unix domain socket.
 * @return 0 on success, -1 on error.
 */
int TEEC_OpenSession(TEEC_Session *session, const char *sock_path);

/**
 * Invoke a command on the Trusted Application.
 *
 * @param session    Open session handle.
 * @param cmd_id     Command ID (CMD_CLASSIFY, CMD_REDACT, etc.).
 * @param in_buf     Input payload buffer.
 * @param in_len     Input payload length.
 * @param out_buf    Output buffer for response payload (caller-allocated).
 * @param out_size   Size of output buffer.
 * @param out_len    Output: actual response payload length.
 * @return 0 on success, -1 on error.
 */
int TEEC_InvokeCommand(TEEC_Session *session, uint8_t cmd_id,
                       const uint8_t *in_buf, size_t in_len,
                       uint8_t *out_buf, size_t out_size, size_t *out_len);

/**
 * Close the session to the Trusted Application.
 *
 * @param session  Session to close.
 */
void TEEC_CloseSession(TEEC_Session *session);

#endif /* TAGW_CA_CLIENT_H */
