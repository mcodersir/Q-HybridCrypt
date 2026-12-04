#ifndef QHYBRIDCRYPT_H
#define QHYBRIDCRYPT_H

#include <stddef.h>
#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QHC_VERSION "3.1.0"
#define QHC_MAX_INPUT (64u * 1024u * 1024u)
#define QHC_MAX_AAD (64u * 1024u)
#define QHC_OVERHEAD 1156u
#define QHC_HYBRID_PUBLIC_SIZE 1216u
#define QHC_HYBRID_PRIVATE_SIZE 32u
#define QHC_HYBRID_OVERHEAD 1188u
#define QHC_PASSWORD_RECORD_SIZE 52u
#define QHC_MAX_PASSWORD 1024u

typedef enum {
    QHC_OK = 0, QHC_INVALID, QHC_CRYPTO, QHC_AUTH, QHC_MEMORY
} qhc_status;

/* Caller owns the returned key and frees it with EVP_PKEY_free(). */
qhc_status qhc_keygen(EVP_PKEY **key);

/* Output parameters must be distinct from inputs. On any failure no output
 * is published; if both output parameters are provided they are reset.
 * NULL input/AAD is valid only for a zero corresponding length.
 * Caller releases output with qhc_free(); empty output is valid. */
qhc_status qhc_seal(EVP_PKEY *recipient, const void *input, size_t len,
                    const void *aad, size_t aad_len, unsigned char **out, size_t *out_len);
qhc_status qhc_open(EVP_PKEY *recipient, const void *input, size_t len,
                    const void *aad, size_t aad_len, unsigned char **out, size_t *out_len);
void qhc_free(void *buf, size_t len);

/* Suite 2, X-Wing. These functions use byte buffers and no OpenSSL types.
 * Key outputs must have exactly the declared sizes and must not overlap.
 * The private key is a secret seed; erase copies when finished.
 * The seal/open output ownership and null/length rules are the same as above. */
qhc_status qhc_hybrid_keygen(void *private_key, size_t private_len,
                            void *public_key, size_t public_len);
qhc_status qhc_hybrid_public(const void *private_key, size_t private_len,
                             void *public_key, size_t public_len);
qhc_status qhc_hybrid_seal(const void *key, size_t key_len,
                          const void *input, size_t len, const void *aad, size_t aad_len,
                          unsigned char **out, size_t *out_len);
qhc_status qhc_hybrid_open(const void *key, size_t key_len,
                          const void *input, size_t len, const void *aad, size_t aad_len,
                          unsigned char **out, size_t *out_len);

/* Fixed-size versioned Argon2id record. Hash clears the output on failure.
 * Verify returns QHC_AUTH for a mismatch or unsupported record header.
 * Passwords are binary-safe; caller should erase password storage afterward. */
qhc_status qhc_password_hash(const void *pw, size_t len,
                              unsigned char *record);
qhc_status qhc_password_verify(const void *pw, size_t len,
                                const unsigned char *record, size_t record_len);
const char *qhc_error(qhc_status status);

#ifdef __cplusplus
}
#endif
#endif
