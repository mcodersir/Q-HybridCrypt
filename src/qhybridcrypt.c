#include "xwing.h"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/opensslv.h>
#include <stdint.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "Q-HybridCrypt requires OpenSSL 3.5 or newer"
#endif

enum { SALT = 8, KEM = 40, KEM_LEN = 1088, NONCE_LEN = 12,
       TAG = 16, SECRET = 32, KEY = 32 };
typedef struct {
    unsigned char magic[8];
    size_t kem_len;
    size_t id_len;
    const char *info;
} envelope_suite;

static const envelope_suite ml_suite = {
    {'Q','H','C',3,1,0,0,0}, KEM_LEN, 0, "Q-HybridCrypt v3 suite 1 / AEAD key"
};
static const envelope_suite hybrid_suite = {
    {'Q','H','C',3,2,0,0,0}, XWING_CT, 0, "Q-HybridCrypt v3 suite 2 / AEAD key"
};
static const envelope_suite qkd_suite = {
    {'Q','H','C',3,3,0,0,0}, XWING_CT, QHC_QKD_ID_SIZE, "Q-HybridCrypt v3 suite 3 / QKD AEAD key"
};
static const unsigned char pw_magic[4] = {'Q','P',3,1};
static const char algorithm[] = "ML-KEM-768";
_Static_assert(KEM + KEM_LEN + NONCE_LEN + TAG == QHC_OVERHEAD, "incorrect legacy overhead");
_Static_assert(KEM + XWING_CT + NONCE_LEN + TAG == QHC_HYBRID_OVERHEAD, "incorrect hybrid overhead");

_Static_assert(QHC_HYBRID_OVERHEAD + QHC_QKD_ID_SIZE == QHC_QKD_OVERHEAD, "incorrect QKD overhead");

void qhc_free(void *buf, size_t len) { OPENSSL_clear_free(buf, len); }

qhc_status qhc_keygen(EVP_PKEY **key)
{
    if (!key) return QHC_INVALID;
    *key = EVP_PKEY_Q_keygen(NULL, NULL, algorithm);
    return *key ? QHC_OK : QHC_CRYPTO;
}

static int derive(unsigned char key[KEY], unsigned char *secret, size_t secret_len,
                  const unsigned char *header, const envelope_suite *suite)
{
    char digest[] = "SHA256";
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    OSSL_PARAM p[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret, secret_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)(header + SALT), 32),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)suite->info, strlen(suite->info)),
        OSSL_PARAM_construct_end()
    };
    int ok = ctx && EVP_KDF_derive(ctx, key, KEY, p) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

static int kem(EVP_PKEY *recipient, unsigned char *enc,
               const unsigned char *dec, unsigned char secret[SECRET])
{
    size_t ct_len = KEM_LEN, ss_len = SECRET;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, recipient, NULL);
    int ok = 0;
    if (ctx && enc) {
        ok = EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
             EVP_PKEY_encapsulate(ctx, enc, &ct_len, secret, &ss_len) == 1 &&
             ct_len == KEM_LEN && ss_len == SECRET;
    } else if (ctx) {
        ok = EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
             EVP_PKEY_decapsulate(ctx, secret, &ss_len, dec, ct_len) == 1 &&
             ss_len == SECRET;
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

/* Return 1 for success, 0 for an authentication failure, -1 for setup error. */
static int aead(int seal, const unsigned char *key, const unsigned char *head, size_t head_len,
                const unsigned char *in, size_t len, const void *aad,
                size_t aad_len, unsigned char *out, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char final[EVP_MAX_BLOCK_LENGTH] = {0};
    int n = 0, tail = 0, r = -1;
    if (!ctx || EVP_CipherInit_ex2(ctx, EVP_aes_256_gcm(), key,
                                   head + head_len - NONCE_LEN, seal, NULL) != 1 ||
        EVP_CipherUpdate(ctx, NULL, &n, head, (int)head_len) != 1 ||
        (aad_len && EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aad_len) != 1))
        goto done;
    n = 0;
    if ((len && EVP_CipherUpdate(ctx, out, &n, in, (int)len) != 1) ||
        n != (int)len ||
        (!seal && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG, tag) != 1))
        goto done;
    if (EVP_CipherFinal_ex(ctx, final, &tail) != 1) {
        if (!seal) r = 0;
        goto done;
    }
    if (tail || (seal && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG, tag) != 1))
        goto done;
    r = 1;
done:
    OPENSSL_cleanse(final, sizeof(final));
    EVP_CIPHER_CTX_free(ctx);
    return r;
}

static int args(const void *in, size_t len, const void *aad, size_t aad_len,
                unsigned char **out, size_t *out_len)
{
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    return out && out_len && (in || !len) && (aad || !aad_len) && aad_len <= QHC_MAX_AAD;
}

static qhc_status seal(const envelope_suite *suite, EVP_PKEY *recipient,
                       const unsigned char *hybrid_key, const void *qkd_key, const void *id,
                       const void *input, size_t len, const void *aad, size_t aad_len, unsigned char **out, size_t *out_len)
{
    unsigned char secret[SECRET + QHC_QKD_KEY_SIZE] = {0}, key[KEY] = {0};
    size_t head = KEM + suite->kem_len + suite->id_len + NONCE_LEN;
    size_t total = len + head + TAG;
    unsigned char *buf = OPENSSL_malloc(total);
    qhc_status result = QHC_CRYPTO;
    if (!buf) return QHC_MEMORY;
    memcpy(buf, suite->magic, sizeof(suite->magic));
    if (qkd_key) {
        memcpy(secret + SECRET, qkd_key, QHC_QKD_KEY_SIZE);
        memcpy(buf + KEM + suite->kem_len, id, suite->id_len);
    }
    if (RAND_bytes(buf + SALT, 32) == 1 &&
        RAND_bytes(buf + head - NONCE_LEN, NONCE_LEN) == 1 &&
        (hybrid_key ? qhc_xwing_encap(hybrid_key, buf + KEM, secret)
                    : kem(recipient, buf + KEM, NULL, secret)) &&
        derive(key, secret, qkd_key ? sizeof(secret) : SECRET, buf, suite) &&
        aead(1, key, buf, head, input, len, aad, aad_len, buf + head, buf + head + len) == 1) {
        *out = buf;
        *out_len = total;
        buf = NULL;
        result = QHC_OK;
    }
    qhc_free(buf, total);
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(key, sizeof(key));
    return result;
}

static qhc_status open_envelope(const envelope_suite *suite, EVP_PKEY *recipient,
                                const unsigned char *hybrid_key, const void *qkd_key,
                                const void *input, size_t len, const void *aad, size_t aad_len, unsigned char **out, size_t *out_len)
{
    unsigned char secret[SECRET + QHC_QKD_KEY_SIZE] = {0}, key[KEY] = {0}, tag[TAG];
    const unsigned char *header = input;
    size_t head = KEM + suite->kem_len + suite->id_len + NONCE_LEN;
    size_t overhead = head + TAG;
    unsigned char *buf;
    size_t n, cap;
    qhc_status result = QHC_AUTH;
    int r;
    if (len < overhead || len > QHC_MAX_INPUT + overhead ||
        memcmp(header, suite->magic, sizeof(suite->magic))) return QHC_AUTH;
    n = len - overhead;
    cap = n ? n : 1;
    buf = OPENSSL_zalloc(cap);
    if (!buf) return QHC_MEMORY;
    memcpy(tag, header + head + n, TAG);
    if (!(hybrid_key ? qhc_xwing_decap(hybrid_key, header + KEM, secret)
                     : kem(recipient, NULL, header + KEM, secret))) goto done;
    if (qkd_key) memcpy(secret + SECRET, qkd_key, QHC_QKD_KEY_SIZE);
    if (!derive(key, secret, qkd_key ? sizeof(secret) : SECRET, header, suite)) {
        result = QHC_CRYPTO;
        goto done;
    }
    r = aead(0, key, header, head, header + head, n, aad, aad_len, buf, tag);
    if (r == 1) {
        *out = buf;
        *out_len = n;
        buf = NULL;
        result = QHC_OK;
    } else if (r < 0) result = QHC_CRYPTO;
done:
    qhc_free(buf, cap);
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(key, sizeof(key));
    return result;
}

qhc_status qhc_seal(EVP_PKEY *recipient, const void *input, size_t len,
                    const void *aad, size_t aad_len, unsigned char **out, size_t *out_len)
{
    if (!args(input, len, aad, aad_len, out, out_len) ||
        len > QHC_MAX_INPUT || !recipient || !EVP_PKEY_is_a(recipient, algorithm))
        return QHC_INVALID;
    return seal(&ml_suite, recipient, NULL, NULL, NULL, input, len, aad, aad_len, out, out_len);
}

qhc_status qhc_open(EVP_PKEY *recipient, const void *input, size_t len,
                    const void *aad, size_t aad_len, unsigned char **out, size_t *out_len)
{
    if (!args(input, len, aad, aad_len, out, out_len) ||
        !recipient || !EVP_PKEY_is_a(recipient, algorithm))
        return QHC_INVALID;
    return open_envelope(&ml_suite, recipient, NULL, NULL, input, len, aad, aad_len, out, out_len);
}

qhc_status qhc_hybrid_public(const void *private_key, size_t private_len,
                             void *public_key, size_t public_len)
{
    if (!private_key || private_len != QHC_HYBRID_PRIVATE_SIZE ||
        !public_key || public_len != QHC_HYBRID_PUBLIC_SIZE)
        return QHC_INVALID;
    if (qhc_xwing_public(private_key, public_key)) return QHC_OK;
    OPENSSL_cleanse(public_key, public_len);
    return QHC_CRYPTO;
}

qhc_status qhc_hybrid_keygen(void *private_key, size_t private_len,
                            void *public_key, size_t public_len)
{
    if (!private_key || private_len != QHC_HYBRID_PRIVATE_SIZE ||
        !public_key || public_len != QHC_HYBRID_PUBLIC_SIZE)
        return QHC_INVALID;
    if (RAND_priv_bytes(private_key, QHC_HYBRID_PRIVATE_SIZE) == 1 &&
        qhc_hybrid_public(private_key, private_len, public_key, public_len) == QHC_OK)
        return QHC_OK;
    OPENSSL_cleanse(private_key, private_len);
    OPENSSL_cleanse(public_key, public_len);
    return QHC_CRYPTO;
}

qhc_status qhc_hybrid_seal(const void *key, size_t key_len,
                          const void *input, size_t len, const void *aad, size_t aad_len,
                          unsigned char **out, size_t *out_len)
{
    if (!args(input, len, aad, aad_len, out, out_len) ||
        !key || key_len != QHC_HYBRID_PUBLIC_SIZE || len > QHC_MAX_INPUT)
        return QHC_INVALID;
    return seal(&hybrid_suite, NULL, key, NULL, NULL, input, len, aad, aad_len, out, out_len);
}

qhc_status qhc_hybrid_open(const void *key, size_t key_len,
                          const void *input, size_t len, const void *aad, size_t aad_len,
                          unsigned char **out, size_t *out_len)
{
    if (!args(input, len, aad, aad_len, out, out_len) || !key || key_len != QHC_HYBRID_PRIVATE_SIZE)
        return QHC_INVALID;
    return open_envelope(&hybrid_suite, NULL, key, NULL, input, len, aad, aad_len, out, out_len);
}

qhc_status qhc_qkd_seal(const void *recipient, size_t recipient_len,
                       const void *qkd_key, size_t qkd_len, const void *id, size_t id_len,
                       const void *input, size_t len, const void *aad, size_t aad_len,
                       unsigned char **out, size_t *out_len)
{
    if (!args(input, len, aad, aad_len, out, out_len) ||
        !recipient || recipient_len != QHC_HYBRID_PUBLIC_SIZE ||
        !qkd_key || qkd_len != QHC_QKD_KEY_SIZE || !id || id_len != QHC_QKD_ID_SIZE ||
        len > QHC_MAX_INPUT)
        return QHC_INVALID;
    return seal(&qkd_suite, NULL, recipient, qkd_key, id, input, len, aad, aad_len, out, out_len);
}

qhc_status qhc_qkd_open(const void *recipient, size_t recipient_len,
                       const void *qkd_key, size_t qkd_len,
                       const void *input, size_t len, const void *aad, size_t aad_len,
                       unsigned char **out, size_t *out_len)
{
    if (!args(input, len, aad, aad_len, out, out_len) ||
        !recipient || recipient_len != QHC_HYBRID_PRIVATE_SIZE ||
        !qkd_key || qkd_len != QHC_QKD_KEY_SIZE)
        return QHC_INVALID;
    return open_envelope(&qkd_suite, NULL, recipient, qkd_key, input, len, aad, aad_len, out, out_len);
}

qhc_status qhc_qkd_id(const void *input, size_t len, void *id, size_t id_len)
{
    if (!input || !id || id_len != QHC_QKD_ID_SIZE) return QHC_INVALID;
    if (len < QHC_QKD_OVERHEAD || len > QHC_MAX_INPUT + QHC_QKD_OVERHEAD ||
        memcmp(input, qkd_suite.magic, sizeof(qkd_suite.magic))) return QHC_AUTH;
    memcpy(id, (const unsigned char *)input + KEM + qkd_suite.kem_len, id_len);
    return QHC_OK;
}

static int password_kdf(const void *pw, size_t len, const unsigned char *salt,
                        unsigned char *hash)
{
    unsigned int mem = 65536, iter = 3, lanes = 1, threads = 1, version = 0x13;
    unsigned char empty = 0;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    OSSL_PARAM p[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, pw ? (void *)pw : &empty, len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, 16),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_THREADS, &threads),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ARGON2_VERSION, &version),
        OSSL_PARAM_construct_end()
    };
    int ok = ctx && EVP_KDF_derive(ctx, hash, 32, p) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

qhc_status qhc_password_hash(const void *pw, size_t len, unsigned char *record)
{
    if (!record) return QHC_INVALID;
    memset(record, 0, QHC_PASSWORD_RECORD_SIZE);
    if ((!pw && len) || len > QHC_MAX_PASSWORD) return QHC_INVALID;
    memcpy(record, pw_magic, sizeof(pw_magic));
    if (RAND_bytes(record + 4, 16) != 1 || !password_kdf(pw, len, record + 4, record + 20)) {
        OPENSSL_cleanse(record, QHC_PASSWORD_RECORD_SIZE);
        return QHC_CRYPTO;
    }
    return QHC_OK;
}

qhc_status qhc_password_verify(const void *pw, size_t len,
                                const unsigned char *record, size_t record_len)
{
    unsigned char hash[32] = {0};
    qhc_status r = QHC_CRYPTO;
    if ((!pw && len) || len > QHC_MAX_PASSWORD || !record) return QHC_INVALID;
    if (record_len != QHC_PASSWORD_RECORD_SIZE || memcmp(record, pw_magic, 4))
        return QHC_AUTH;
    if (password_kdf(pw, len, record + 4, hash))
        r = CRYPTO_memcmp(hash, record + 20, sizeof(hash)) == 0 ? QHC_OK : QHC_AUTH;
    OPENSSL_cleanse(hash, sizeof(hash));
    return r;
}

const char *qhc_error(qhc_status status)
{
    switch (status) {
    case QHC_OK: return "success";
    case QHC_INVALID: return "invalid argument, key type, or size";
    case QHC_CRYPTO: return "cryptographic operation failed";
    case QHC_AUTH: return "authentication failed or unsupported format";
    case QHC_MEMORY: return "out of memory";
    default: return "unknown error";
    }
}
