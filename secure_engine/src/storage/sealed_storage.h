/**
 * @file sealed_storage.h
 * @brief Measurement-bound sealed storage for the Secure World runtime.
 *
 * Provides encrypt-then-authenticate seal/unseal operations where data is
 * cryptographically bound to the current PCR state. Unseal succeeds only
 * when the current PCR matches the PCR snapshot captured at seal time.
 *
 * Sealed blob layout:
 *   [version:1][pcr_at_seal:32][nonce:12][ciphertext:N][tag:16]
 *
 * Key derivation:
 *   seal_key = HMAC(root_key, "seal-v2" || pcr)
 */

#ifndef TAGW_SEALED_STORAGE_H
#define TAGW_SEALED_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#define SEALED_VERSION       2u
#define SEALED_VERSION_LEN   1
#define SEALED_PCR_LEN       32
#define SEALED_NONCE_LEN     12
#define SEALED_TAG_LEN       16
#define SEALED_OVERHEAD      (SEALED_VERSION_LEN + SEALED_PCR_LEN + SEALED_NONCE_LEN + SEALED_TAG_LEN)

/**
 * Seal plaintext data bound to the current PCR value.
 *
 * @param root_key    Root sealing key.
 * @param key_len     Length of root_key.
 * @param pcr         Current PCR value (32 bytes).
 * @param plaintext   Data to seal.
 * @param plain_len   Length of plaintext.
 * @param out_blob    Output buffer (must be >= plain_len + SEALED_OVERHEAD).
 * @param out_blob_len In: buffer capacity. Out: actual sealed blob length.
 * @return 0 on success, -1 on error.
 */
int sealed_store_seal(
    const uint8_t *root_key, size_t key_len,
    const uint8_t pcr[32],
    const uint8_t *plaintext, size_t plain_len,
    uint8_t *out_blob, size_t *out_blob_len
);

/**
 * Unseal a blob, verifying that the current PCR matches the seal-time snapshot.
 *
 * @param root_key      Root sealing key.
 * @param key_len       Length of root_key.
 * @param current_pcr   Current PCR value (32 bytes).
 * @param blob          Sealed blob to unseal.
 * @param blob_len      Length of the sealed blob.
 * @param out_plaintext Output buffer for recovered plaintext.
 * @param out_plain_len In: buffer capacity. Out: actual plaintext length.
 * @return 0 on success, -1 on error (PCR mismatch, tampered blob, etc.).
 */
int sealed_store_unseal(
    const uint8_t *root_key, size_t key_len,
    const uint8_t current_pcr[32],
    const uint8_t *blob, size_t blob_len,
    uint8_t *out_plaintext, size_t *out_plain_len
);

#endif /* TAGW_SEALED_STORAGE_H */
