/**
 * @file crypto_openssl.c
 * @brief Minimal crypto helpers backed by libcrypto.
 */

#include "crypto_openssl.h"

#include "securec_shim.h"

#include <stdio.h>
#include <string.h>

typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;

extern EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
extern void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *ctx);
extern const EVP_CIPHER *EVP_aes_256_gcm(void);
extern int EVP_EncryptInit_ex(
    EVP_CIPHER_CTX *ctx,
    const EVP_CIPHER *cipher,
    void *impl,
    const unsigned char *key,
    const unsigned char *iv
);
extern int EVP_EncryptUpdate(
    EVP_CIPHER_CTX *ctx,
    unsigned char *out,
    int *out_len,
    const unsigned char *in,
    int in_len
);
extern int EVP_EncryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *out, int *out_len);
extern int EVP_DecryptInit_ex(
    EVP_CIPHER_CTX *ctx,
    const EVP_CIPHER *cipher,
    void *impl,
    const unsigned char *key,
    const unsigned char *iv
);
extern int EVP_DecryptUpdate(
    EVP_CIPHER_CTX *ctx,
    unsigned char *out,
    int *out_len,
    const unsigned char *in,
    int in_len
);
extern int EVP_DecryptFinal_ex(EVP_CIPHER_CTX *ctx, unsigned char *outm, int *out_len);
extern int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *ctx, int type, int arg, void *ptr);

extern EVP_MD_CTX *EVP_MD_CTX_new(void);
extern void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
extern EVP_PKEY *PEM_read_PrivateKey(FILE *fp, EVP_PKEY **x, void *cb, void *u);
extern void EVP_PKEY_free(EVP_PKEY *pkey);
extern int EVP_DigestSignInit(
    EVP_MD_CTX *ctx,
    EVP_PKEY_CTX **pctx,
    const void *type,
    void *impl,
    EVP_PKEY *pkey
);
extern int EVP_DigestSign(
    EVP_MD_CTX *ctx,
    unsigned char *sigret,
    size_t *siglen,
    const unsigned char *tbs,
    size_t tbslen
);

extern int RAND_bytes(unsigned char *buf, int num);
extern int CRYPTO_memcmp(const void *a, const void *b, size_t len);
extern void OPENSSL_cleanse(void *ptr, size_t len);

#define EVP_CTRL_AEAD_SET_IVLEN 0x9
#define EVP_CTRL_AEAD_GET_TAG   0x10
#define EVP_CTRL_AEAD_SET_TAG   0x11

int crypto_random_bytes(uint8_t *out, size_t out_len) {
    if (!out) return -1;
    if (out_len > 2147483647u) return -1;
    return RAND_bytes(out, (int)out_len) == 1 ? 0 : -1;
}

int crypto_constant_time_eq(const void *lhs, const void *rhs, size_t len) {
    if (!lhs || !rhs) return 0;
    return CRYPTO_memcmp(lhs, rhs, len) == 0;
}

void crypto_secure_clear(void *buf, size_t len) {
    if (!buf || len == 0) return;
    OPENSSL_cleanse(buf, len);
}

int crypto_ed25519_sign_pem(
    const char *private_key_path,
    const uint8_t *message,
    size_t message_len,
    uint8_t signature[CRYPTO_ED25519_SIG_LEN]
) {
    FILE *key_file = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *md_ctx = NULL;
    size_t sig_len = CRYPTO_ED25519_SIG_LEN;
    int result = -1;

    if (!private_key_path || !message || !signature) return -1;

    key_file = fopen(private_key_path, "rb");
    if (!key_file) goto cleanup;
    pkey = PEM_read_PrivateKey(key_file, NULL, NULL, NULL);
    if (!pkey) goto cleanup;

    md_ctx = EVP_MD_CTX_new();
    if (!md_ctx) goto cleanup;
    if (EVP_DigestSignInit(md_ctx, NULL, NULL, NULL, pkey) != 1) goto cleanup;
    if (EVP_DigestSign(md_ctx, signature, &sig_len, message, message_len) != 1) goto cleanup;
    if (sig_len != CRYPTO_ED25519_SIG_LEN) goto cleanup;
    result = 0;

cleanup:
    if (key_file) fclose(key_file);
    if (md_ctx) EVP_MD_CTX_free(md_ctx);
    if (pkey) EVP_PKEY_free(pkey);
    if (result != 0) crypto_secure_clear(signature, CRYPTO_ED25519_SIG_LEN);
    return result;
}

int crypto_aes256_gcm_encrypt(
    const uint8_t key[32],
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t nonce[CRYPTO_AES_GCM_NONCE_LEN],
    uint8_t *ciphertext,
    uint8_t tag[CRYPTO_AES_GCM_TAG_LEN]
) {
    EVP_CIPHER_CTX *ctx = NULL;
    int out_len = 0;
    int tail_len = 0;
    int result = -1;

    if (!key || !nonce || !ciphertext || !tag) return -1;
    if (!plaintext && plaintext_len > 0) return -1;
    if (!aad && aad_len > 0) return -1;

    if (crypto_random_bytes(nonce, CRYPTO_AES_GCM_NONCE_LEN) != 0) goto cleanup;
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) goto cleanup;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, CRYPTO_AES_GCM_NONCE_LEN, NULL) != 1) {
        goto cleanup;
    }
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto cleanup;
    if (aad_len > 0 && EVP_EncryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) != 1) goto cleanup;
    if (plaintext_len > 0 &&
        EVP_EncryptUpdate(ctx, ciphertext, &out_len, plaintext, (int)plaintext_len) != 1) {
        goto cleanup;
    }
    if (EVP_EncryptFinal_ex(ctx, ciphertext + out_len, &tail_len) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, CRYPTO_AES_GCM_TAG_LEN, tag) != 1) {
        goto cleanup;
    }
    result = 0;

cleanup:
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (result != 0) {
        crypto_secure_clear(nonce, CRYPTO_AES_GCM_NONCE_LEN);
        crypto_secure_clear(tag, CRYPTO_AES_GCM_TAG_LEN);
        if (plaintext_len > 0) crypto_secure_clear(ciphertext, plaintext_len);
    }
    return result;
}

int crypto_aes256_gcm_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[CRYPTO_AES_GCM_NONCE_LEN],
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t tag[CRYPTO_AES_GCM_TAG_LEN],
    uint8_t *plaintext
) {
    EVP_CIPHER_CTX *ctx = NULL;
    int out_len = 0;
    int tail_len = 0;
    int result = -1;

    if (!key || !nonce || !tag || !plaintext) return -1;
    if (!ciphertext && ciphertext_len > 0) return -1;
    if (!aad && aad_len > 0) return -1;

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) goto cleanup;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, CRYPTO_AES_GCM_NONCE_LEN, NULL) != 1) {
        goto cleanup;
    }
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto cleanup;
    if (aad_len > 0 && EVP_DecryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) != 1) goto cleanup;
    if (ciphertext_len > 0 &&
        EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext, (int)ciphertext_len) != 1) {
        goto cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(
            ctx,
            EVP_CTRL_AEAD_SET_TAG,
            CRYPTO_AES_GCM_TAG_LEN,
            (void *)tag) != 1) {
        goto cleanup;
    }
    if (EVP_DecryptFinal_ex(ctx, plaintext + out_len, &tail_len) != 1) goto cleanup;
    result = 0;

cleanup:
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (result != 0 && ciphertext_len > 0) crypto_secure_clear(plaintext, ciphertext_len);
    return result;
}
