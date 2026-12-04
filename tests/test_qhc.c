#include "qhybridcrypt.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static void rejected(EVP_PKEY *k, const void *in, size_t n, const void *aad, size_t an)
{
    unsigned char sentinel = 0;
    unsigned char *p = &sentinel;
    size_t z = 99;
    CHECK(qhc_open(k, in, n, aad, an, &p, &z) == QHC_AUTH);
    CHECK(!p && !z);
}

int main(void)
{
    const unsigned char message[] = {0xff, 0x00, 0x71, 0x00, 33};
    const unsigned char aad[] = {7, 0, 3};
    EVP_PKEY *key = NULL, *wrong = NULL, *pub = NULL;
    BIO *bio = BIO_new(BIO_s_mem());
    unsigned char *enc = NULL, *alt = NULL, *out = NULL;
    size_t n = 0, m = 0, z = 0;
    unsigned char pw1[QHC_PASSWORD_RECORD_SIZE], pw2[QHC_PASSWORD_RECORD_SIZE];
    const unsigned char pw[] = {'p',0,'w'};
    CHECK(qhc_keygen(NULL) == QHC_INVALID);
    CHECK(bio && qhc_keygen(&key) == QHC_OK && qhc_keygen(&wrong) == QHC_OK);
    CHECK(PEM_write_bio_PUBKEY(bio, key) == 1);
    pub = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    CHECK(pub);
    BIO_free(bio);
    CHECK(qhc_seal(pub, message, sizeof(message), aad, sizeof(aad), &enc, &n) == QHC_OK);
    CHECK(n == QHC_OVERHEAD + sizeof(message));
    CHECK(qhc_seal(pub, message, sizeof(message), aad, sizeof(aad), &alt, &m) == QHC_OK);
    CHECK(n == m && memcmp(enc, alt, n));
    CHECK(qhc_open(key, enc, n, aad, sizeof(aad), &out, &z) == QHC_OK);
    CHECK(z == sizeof(message) && !memcmp(out, message, z));
    qhc_free(out, z);
    rejected(wrong, enc, n, aad, sizeof(aad));
    rejected(pub, enc, n, aad, sizeof(aad));
    rejected(key, enc, n, "bad", 3);
    rejected(key, enc, n, NULL, 0);
    for (size_t i = 0; i < n; ++i) {
        enc[i] ^= 0x80;
        rejected(key, enc, n, aad, sizeof(aad));
        enc[i] ^= 0x80;
    }
    for (size_t i = 0; i < n; ++i) rejected(key, enc, i, aad, sizeof(aad));
    unsigned char *longer = calloc(n + 1, 1);
    CHECK(longer);
    memcpy(longer, enc, n);
    rejected(key, longer, n + 1, aad, sizeof(aad));
    free(longer);
    qhc_free(enc, n);
    qhc_free(alt, m);
    CHECK(qhc_seal(pub, NULL, 0, NULL, 0, &enc, &n) == QHC_OK);
    CHECK(qhc_open(key, enc, n, NULL, 0, &out, &z) == QHC_OK && z == 0);
    qhc_free(enc, n);
    qhc_free(out, z);
    CHECK(qhc_seal(pub, message, QHC_MAX_INPUT + 1u, NULL, 0, &enc, &n) == QHC_INVALID && !enc && !n);
    CHECK(qhc_seal(pub, message, 1, aad, QHC_MAX_AAD + 1u, &enc, &n) == QHC_INVALID && !enc && !n);
    CHECK(qhc_seal(pub, NULL, 1, NULL, 0, &enc, &n) == QHC_INVALID && !enc && !n);
    EVP_PKEY *x = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    CHECK(x && qhc_seal(x, message, 1, NULL, 0, &enc, &n) == QHC_INVALID);
    EVP_PKEY_free(x);
    CHECK(qhc_password_hash(pw, sizeof(pw), pw1) == QHC_OK);
    CHECK(qhc_password_hash(pw, sizeof(pw), pw2) == QHC_OK);
    CHECK(memcmp(pw1, pw2, sizeof(pw1)));
    CHECK(qhc_password_verify(pw, sizeof(pw), pw1, sizeof(pw1)) == QHC_OK);
    CHECK(qhc_password_verify("p", 1, pw1, sizeof(pw1)) == QHC_AUTH);
    CHECK(qhc_password_verify(pw, sizeof(pw), pw1, sizeof(pw1)-1u) == QHC_AUTH);
    pw1[0] ^= 1;
    CHECK(qhc_password_verify(pw, sizeof(pw), pw1, sizeof(pw1)) == QHC_AUTH);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(wrong);
    EVP_PKEY_free(key);
    puts("C API: round-trip, all-byte tampering, truncation, appended byte, wrong key/AAD, empty input, bounds, and Argon2id passed");
}
