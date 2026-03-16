/**
 * @file crypto_openssl.h
 * @brief Minimal crypto helpers backed by libcrypto.
 */

#ifndef TAGW_CRYPTO_OPENSSL_H
#define TAGW_CRYPTO_OPENSSL_H

#include <stddef.h>
#include <stdint.h>

#define CRYPTO_ED25519_SIG_LEN 64
#define CRYPTO_AES_GCM_NONCE_LEN 12
#define CRYPTO_AES_GCM_TAG_LEN 16

int crypto_random_bytes(uint8_t *out, size_t out_len);
int crypto_constant_time_eq(const void *lhs, const void *rhs, size_t len);
void crypto_secure_clear(void *buf, size_t len);

int crypto_ed25519_sign_pem(
    const char *private_key_path,
    const uint8_t *message,
    size_t message_len,
    uint8_t signature[CRYPTO_ED25519_SIG_LEN]
);

int crypto_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t nonce[CRYPTO_AES_GCM_NONCE_LEN],
    uint8_t *ciphertext,
    uint8_t tag[CRYPTO_AES_GCM_TAG_LEN]
);

int crypto_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[CRYPTO_AES_GCM_NONCE_LEN],
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t tag[CRYPTO_AES_GCM_TAG_LEN],
    uint8_t *plaintext
);

#endif /* TAGW_CRYPTO_OPENSSL_H */
