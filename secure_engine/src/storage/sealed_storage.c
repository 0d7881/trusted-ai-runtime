/**
 * @file sealed_storage.c
 * @brief Measurement-bound encrypted sealed storage implementation.
 */

#include "sealed_storage.h"

#include "crypto_openssl.h"
#include "hmac_sha256.h"
#include "securec_shim.h"

#include <string.h>

#define SEAL_LABEL "seal-v2"
#define SEAL_LABEL_LEN 7

static void derive_seal_key(
    const uint8_t *root_key,
    size_t key_len,
    const uint8_t pcr[32],
    uint8_t out_seal_key[SHA256_DIGEST_SIZE]
) {
    uint8_t material[SEAL_LABEL_LEN + 32];

    memcpy(material, SEAL_LABEL, SEAL_LABEL_LEN);
    memcpy(material + SEAL_LABEL_LEN, pcr, 32);
    hmac_sha256(root_key, key_len, material, sizeof(material), out_seal_key);
}

int sealed_store_seal(
    const uint8_t *root_key,
    size_t key_len,
    const uint8_t pcr[32],
    const uint8_t *plaintext,
    size_t plain_len,
    uint8_t *out_blob,
    size_t *out_blob_len
) {
    uint8_t seal_key[SHA256_DIGEST_SIZE];
    uint8_t *nonce;
    uint8_t *ciphertext;
    uint8_t *tag;
    uint8_t aad[SEALED_VERSION_LEN + SEALED_PCR_LEN];
    size_t needed = plain_len + SEALED_OVERHEAD;
    int result = -1;

    if (!root_key || key_len == 0 || !pcr || !out_blob || !out_blob_len) return -1;
    if (!plaintext && plain_len > 0) return -1;
    if (*out_blob_len < needed) return -1;

    derive_seal_key(root_key, key_len, pcr, seal_key);
    out_blob[0] = SEALED_VERSION;
    if (memcpy_s(out_blob + SEALED_VERSION_LEN, SEALED_PCR_LEN, pcr, SEALED_PCR_LEN) != EOK) goto cleanup;
    nonce = out_blob + SEALED_VERSION_LEN + SEALED_PCR_LEN;
    ciphertext = nonce + SEALED_NONCE_LEN;
    tag = ciphertext + plain_len;
    aad[0] = SEALED_VERSION;
    if (memcpy_s(aad + 1, sizeof(aad) - 1, pcr, SEALED_PCR_LEN) != EOK) goto cleanup;
    if (crypto_aes256_gcm_encrypt(seal_key, plaintext, plain_len, aad, sizeof(aad), nonce, ciphertext, tag) != 0) {
        goto cleanup;
    }
    *out_blob_len = needed;
    result = 0;

cleanup:
    crypto_secure_clear(seal_key, sizeof(seal_key));
    return result;
}

int sealed_store_unseal(
    const uint8_t *root_key,
    size_t key_len,
    const uint8_t current_pcr[32],
    const uint8_t *blob,
    size_t blob_len,
    uint8_t *out_plaintext,
    size_t *out_plain_len
) {
    uint8_t seal_key[SHA256_DIGEST_SIZE];
    uint8_t aad[SEALED_VERSION_LEN + SEALED_PCR_LEN];
    const uint8_t *stored_pcr;
    const uint8_t *nonce;
    const uint8_t *ciphertext;
    const uint8_t *tag;
    size_t ciphertext_len;
    int result = -1;

    if (!root_key || key_len == 0 || !current_pcr || !blob || !out_plain_len) return -1;
    if (blob_len < SEALED_OVERHEAD) return -1;
    if (blob[0] != SEALED_VERSION) return -1;

    ciphertext_len = blob_len - SEALED_OVERHEAD;
    if (*out_plain_len < ciphertext_len) return -1;
    if (!out_plaintext && ciphertext_len > 0) return -1;

    stored_pcr = blob + SEALED_VERSION_LEN;
    nonce = stored_pcr + SEALED_PCR_LEN;
    ciphertext = nonce + SEALED_NONCE_LEN;
    tag = ciphertext + ciphertext_len;
    if (!crypto_constant_time_eq(current_pcr, stored_pcr, SEALED_PCR_LEN)) goto cleanup;

    derive_seal_key(root_key, key_len, current_pcr, seal_key);
    aad[0] = SEALED_VERSION;
    if (memcpy_s(aad + 1, sizeof(aad) - 1, stored_pcr, SEALED_PCR_LEN) != EOK) goto cleanup;
    if (crypto_aes256_gcm_decrypt(
            seal_key,
            nonce,
            ciphertext,
            ciphertext_len,
            aad,
            sizeof(aad),
            tag,
            out_plaintext) != 0) {
        goto cleanup;
    }
    *out_plain_len = ciphertext_len;
    result = 0;

cleanup:
    crypto_secure_clear(seal_key, sizeof(seal_key));
    if (result != 0 && ciphertext_len > 0 && out_plaintext) {
        crypto_secure_clear(out_plaintext, ciphertext_len);
    }
    return result;
}
