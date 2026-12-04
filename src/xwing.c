#include "xwing.h"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <string.h>

enum { ML_PUBLIC = 1184, ML_CT = 1088, ML_SEED = 64, X_BYTES = 32 };
static const char mlkem[] = "ML-KEM-768";
static const char x25519[] = "X25519";
_Static_assert(ML_CT + X_BYTES == XWING_CT, "invalid X-Wing ciphertext size");
_Static_assert(ML_PUBLIC + X_BYTES == QHC_HYBRID_PUBLIC_SIZE, "invalid public key size");

static EVP_PKEY *ml_key(const unsigned char *bytes, int private_key)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, mlkem, NULL);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(
            private_key ? OSSL_PKEY_PARAM_ML_KEM_SEED : OSSL_PKEY_PARAM_PUB_KEY,
            (void *)bytes, private_key ? ML_SEED : ML_PUBLIC),
        OSSL_PARAM_construct_end()
    };
    if (ctx && EVP_PKEY_fromdata_init(ctx) == 1) {
        if (EVP_PKEY_fromdata(ctx, &key, private_key ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                              params) != 1) {
            EVP_PKEY_free(key);
            key = NULL;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int expand(const unsigned char *seed, EVP_PKEY **ml, EVP_PKEY **x)
{
    unsigned char expanded[ML_SEED + X_BYTES];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, seed, QHC_HYBRID_PRIVATE_SIZE) == 1 &&
        EVP_DigestFinalXOF(ctx, expanded, sizeof(expanded)) == 1) {
        *ml = ml_key(expanded, 1);
        *x = EVP_PKEY_new_raw_private_key_ex(NULL, x25519, NULL, expanded + ML_SEED, X_BYTES);
    }
    EVP_MD_CTX_free(ctx);
    OPENSSL_cleanse(expanded, sizeof(expanded));
    return *ml && *x;
}

static int export_x(EVP_PKEY *key, unsigned char *out)
{
    size_t n = X_BYTES;
    return EVP_PKEY_get_raw_public_key(key, out, &n) == 1 && n == X_BYTES;
}

int qhc_xwing_public(const unsigned char *seed, unsigned char *public_key)
{
    EVP_PKEY *ml = NULL, *x = NULL;
    size_t n = 0;
    int ok = expand(seed, &ml, &x) &&
             EVP_PKEY_get_octet_string_param(ml, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                           public_key, ML_PUBLIC, &n) == 1 &&
             n == ML_PUBLIC && export_x(x, public_key + ML_PUBLIC);
    EVP_PKEY_free(ml);
    EVP_PKEY_free(x);
    return ok;
}

/* X-Wing draft -11, section 5.3. OpenSSL rejects all-zero X25519 secrets. */
static int combine(EVP_PKEY *x, const unsigned char *peer_x,
                   const unsigned char *ct_x, const unsigned char *pub_x,
                   unsigned char *ss_ml, unsigned char *secret)
{
    static const unsigned char label[] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key_ex(NULL, x25519, NULL, peer_x, X_BYTES);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, x, NULL);
    EVP_MD_CTX *digest = EVP_MD_CTX_new();
    unsigned char ss_x[X_BYTES];
    size_t n = sizeof(ss_x);
    unsigned int nn = 0;
    int ok = ctx && peer && digest &&
             EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
             EVP_PKEY_derive(ctx, ss_x, &n) == 1 && n == sizeof(ss_x) &&
             EVP_DigestInit_ex(digest, EVP_sha3_256(), NULL) == 1 &&
             EVP_DigestUpdate(digest, ss_ml, XWING_SECRET) == 1 &&
             EVP_DigestUpdate(digest, ss_x, sizeof(ss_x)) == 1 &&
             EVP_DigestUpdate(digest, ct_x, X_BYTES) == 1 &&
             EVP_DigestUpdate(digest, pub_x, X_BYTES) == 1 &&
             EVP_DigestUpdate(digest, label, sizeof(label)) == 1 &&
             EVP_DigestFinal_ex(digest, secret, &nn) == 1 && nn == XWING_SECRET;
    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    EVP_MD_CTX_free(digest);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return ok;
}

int qhc_xwing_encap(const unsigned char *public_key, unsigned char *ct, unsigned char *secret)
{
    EVP_PKEY *ml = ml_key(public_key, 0);
    EVP_PKEY *x = EVP_PKEY_Q_keygen(NULL, NULL, x25519);
    EVP_PKEY_CTX *ctx = ml ? EVP_PKEY_CTX_new_from_pkey(NULL, ml, NULL) : NULL;
    unsigned char ss_ml[XWING_SECRET];
    size_t cn = ML_CT, sn = sizeof(ss_ml);
    int ok = ctx && x && EVP_PKEY_public_check(ctx) == 1 &&
             EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
             EVP_PKEY_encapsulate(ctx, ct, &cn, ss_ml, &sn) == 1 &&
             cn == ML_CT && sn == sizeof(ss_ml) && export_x(x, ct + ML_CT) &&
             combine(x, public_key + ML_PUBLIC, ct + ML_CT, public_key + ML_PUBLIC,
                     ss_ml, secret);
    OPENSSL_cleanse(ss_ml, sizeof(ss_ml));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(ml);
    EVP_PKEY_free(x);
    return ok;
}

int qhc_xwing_decap(const unsigned char *seed, const unsigned char *ct, unsigned char *secret)
{
    EVP_PKEY *ml = NULL, *x = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char ss_ml[XWING_SECRET], pub_x[X_BYTES];
    size_t sn = sizeof(ss_ml);
    int ok = expand(seed, &ml, &x) && export_x(x, pub_x) &&
             (ctx = EVP_PKEY_CTX_new_from_pkey(NULL, ml, NULL)) &&
             EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
             EVP_PKEY_decapsulate(ctx, ss_ml, &sn, ct, ML_CT) == 1 && sn == sizeof(ss_ml) &&
             combine(x, ct + ML_CT, ct + ML_CT, pub_x, ss_ml, secret);
    OPENSSL_cleanse(ss_ml, sizeof(ss_ml));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(ml);
    EVP_PKEY_free(x);
    return ok;
}
