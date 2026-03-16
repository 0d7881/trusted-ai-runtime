/**
 * @file ca_client.c
 * @brief CA-side IPC library implementation.
 *
 * Connects to the mock TA via Unix domain socket and exchanges
 * binary protocol messages (see ta_protocol.h).
 */

#include "ca_client.h"
#include "securec_shim.h"
#include "ta_protocol.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/**
 * Read exactly len bytes from fd. Returns 0 on success, -1 on error/EOF.
 */
static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t total = 0;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n <= 0) return -1;
        total += (size_t)n;
    }
    return 0;
}

/**
 * Write exactly len bytes to fd. Returns 0 on success, -1 on error.
 */
static int write_exact(int fd, const uint8_t *buf, size_t len) {
    size_t total = 0;
    while (total < len) {
        ssize_t n = write(fd, buf + total, len - total);
        if (n <= 0) return -1;
        total += (size_t)n;
    }
    return 0;
}

int TEEC_OpenSession(TEEC_Session *session, const char *sock_path) {
    if (!session || !sock_path) return -1;

    memset(session, 0, sizeof(*session));

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("ca_client: socket");
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strcpy_s(addr.sun_path, sizeof(addr.sun_path), sock_path) != EOK) {
        close(fd);
        return -1;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("ca_client: connect");
        close(fd);
        return -1;
    }

    session->sock_fd = fd;
    session->session_open = 1;
    return 0;
}

int TEEC_InvokeCommand(TEEC_Session *session, uint8_t cmd_id,
                       const uint8_t *in_buf, size_t in_len,
                       uint8_t *out_buf, size_t out_size, size_t *out_len) {
    if (!session || !session->session_open) return -1;
    if (in_len > TA_MAX_PAYLOAD) return -1;

    /* Send request: header + payload */
    uint8_t header[TA_HEADER_LEN];
    ta_write_header(header, cmd_id, (uint32_t)in_len);

    if (write_exact(session->sock_fd, header, TA_HEADER_LEN) < 0) return -1;
    if (in_len > 0 && write_exact(session->sock_fd, in_buf, in_len) < 0) return -1;

    /* Read response header */
    uint8_t resp_header[TA_HEADER_LEN];
    if (read_exact(session->sock_fd, resp_header, TA_HEADER_LEN) < 0) return -1;

    uint8_t resp_cmd;
    uint32_t resp_len;
    if (ta_parse_header(resp_header, &resp_cmd, &resp_len) < 0) {
        fprintf(stderr, "ca_client: bad response magic\n");
        return -1;
    }

    if (resp_len > out_size || resp_len > TA_MAX_PAYLOAD) {
        fprintf(stderr, "ca_client: response too large (%u > %zu)\n",
                resp_len, out_size);
        return -1;
    }

    /* Read response payload */
    if (resp_len > 0 && read_exact(session->sock_fd, out_buf, resp_len) < 0) return -1;

    if (out_len) *out_len = resp_len;
    return 0;
}

void TEEC_CloseSession(TEEC_Session *session) {
    if (!session) return;
    if (session->session_open && session->sock_fd >= 0) {
        close(session->sock_fd);
    }
    memset(session, 0, sizeof(*session));
}
