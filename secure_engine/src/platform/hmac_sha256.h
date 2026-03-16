/**
 * @file hmac_sha256.h
 * @brief Self-contained HMAC-SHA256 (no OpenSSL dependency).
 *
 * Suitable for TEE Trusted Applications where external libraries
 * are unavailable. Uses a minimal SHA-256 implementation.
 */

#ifndef TAGW_HMAC_SHA256_H
#define TAGW_HMAC_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_BLOCK_SIZE  64
#define SHA256_DIGEST_SIZE 32

/** SHA-256 context. */
typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buffer[SHA256_BLOCK_SIZE];
} sha256_ctx;

void sha256_init(sha256_ctx *ctx);
void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx *ctx, uint8_t digest[SHA256_DIGEST_SIZE]);

/**
 * Compute SHA-256 of data.
 */
void sha256(const uint8_t *data, size_t len, uint8_t digest[SHA256_DIGEST_SIZE]);

/**
 * Compute HMAC-SHA256.
 *
 * @param key     Secret key.
 * @param key_len Key length in bytes.
 * @param data    Message to authenticate.
 * @param data_len Message length in bytes.
 * @param out     Output buffer (32 bytes).
 */
void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t out[SHA256_DIGEST_SIZE]);

#endif /* TAGW_HMAC_SHA256_H */
