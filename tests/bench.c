#define _POSIX_C_SOURCE 200809L
#include "qhybridcrypt.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#ifdef BENCH_SODIUM
#include <sodium.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

typedef struct {
    const char *name;
    int (*seal)(const void *, const unsigned char *, size_t, unsigned char **, size_t *);
    int (*open)(const void *, const unsigned char *, size_t, unsigned char **, size_t *);
    const void *pk;
    const void *sk;
} mode;

static int ml_seal(const void *pk, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    return qhc_seal((EVP_PKEY *)pk, in, n, NULL, 0, out, len) == QHC_OK;
}
static int ml_open(const void *sk, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    return qhc_open((EVP_PKEY *)sk, in, n, NULL, 0, out, len) == QHC_OK;
}
static int hybrid_seal(const void *pk, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    return qhc_hybrid_seal(pk, QHC_HYBRID_PUBLIC_SIZE, in, n, NULL, 0, out, len) == QHC_OK;
}
static int hybrid_open(const void *sk, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    return qhc_hybrid_open(sk, QHC_HYBRID_PRIVATE_SIZE, in, n, NULL, 0, out, len) == QHC_OK;
}

typedef struct {
    unsigned char priv[QHC_HYBRID_PRIVATE_SIZE], pub[QHC_HYBRID_PUBLIC_SIZE];
    unsigned char qkd[QHC_QKD_KEY_SIZE], id[QHC_QKD_ID_SIZE];
} qkd_keys;

static int qkd_seal(const void *key, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    const qkd_keys *k = key;
    return qhc_qkd_seal(k->pub, sizeof(k->pub), k->qkd, sizeof(k->qkd),
                        k->id, sizeof(k->id), in, n, NULL, 0, out, len) == QHC_OK;
}
static int qkd_open(const void *key, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    const qkd_keys *k = key;
    return qhc_qkd_open(k->priv, sizeof(k->priv), k->qkd, sizeof(k->qkd),
                        in, n, NULL, 0, out, len) == QHC_OK;
}

#ifdef BENCH_SODIUM
typedef struct {
    unsigned char pk[crypto_box_PUBLICKEYBYTES], sk[crypto_box_SECRETKEYBYTES];
} sodium_keys;

static int sodium_seal(const void *key, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    const sodium_keys *keys = key;
    *len = n + crypto_box_SEALBYTES;
    *out = OPENSSL_malloc(*len);
    return *out && crypto_box_seal(*out, in, n, keys->pk) == 0;
}
static int sodium_open(const void *key, const unsigned char *in, size_t n, unsigned char **out, size_t *len)
{
    const sodium_keys *keys = key;
    if (n < crypto_box_SEALBYTES) return 0;
    *len = n - crypto_box_SEALBYTES;
    *out = OPENSSL_malloc(*len);
    return *out && crypto_box_seal_open(*out, in, n, keys->pk, keys->sk) == 0;
}
#endif

static double now(void)
{
#ifdef _WIN32
    LARGE_INTEGER ticks, frequency;
    if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&ticks)) exit(2);
    return (double)ticks.QuadPart / (double)frequency.QuadPart;
#else
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(2);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
#endif
}

static int run(const mode *m, size_t n, size_t count, int raw)
{
    const size_t warmup = 20;
    unsigned char *data = malloc(n);
    double seal_s = 0, open_s = 0;
    size_t overhead = 0;
    if (!data) return 1;
    memset(data, 0x5a, n);
    for (size_t i = 0; i < warmup + count; ++i) {
        unsigned char *c = NULL, *p = NULL;
        size_t cn = 0, pn = 0;
        double a = now();
        int ok = m->seal(m->pk, data, n, &c, &cn);
        double b = now();
        if (ok) ok = m->open(m->sk, c, cn, &p, &pn);
        double d = now();
        ok = ok && cn >= n && pn == n && memcmp(data, p, n) == 0;
        qhc_free(p, pn);
        qhc_free(c, cn);
        if (!ok) {
            free(data);
            fprintf(stderr, "%s round trip failed\n", m->name);
            return 1;
        }
        overhead = cn - n;
        if (i >= warmup) {
            if (raw)
                printf("%s,%zu,%zu,%.3f,%.3f,%zu\n", m->name, n, i - warmup + 1,
                       1e6 * (b - a), 1e6 * (d - b), overhead);
            seal_s += b - a;
            open_s += d - b;
        }
    }
    free(data);
    if (!raw)
        printf("%s,%zu,%zu,%.2f,%.2f,%zu\n", m->name, n, count,
               1e6 * seal_s / (double)count, 1e6 * open_s / (double)count, overhead);
    return 0;
}

int main(int argc, char **argv)
{
    int raw = argc == 2 && !strcmp(argv[1], "--raw");
    if (argc != 1 && !raw) {
        fputs("usage: bench [--raw]\n", stderr);
        return 2;
    }
    EVP_PKEY *key = NULL;
    qkd_keys k = {0};
#ifdef BENCH_SODIUM
    sodium_keys keys;
    if (sodium_init() < 0 || crypto_box_keypair(keys.pk, keys.sk) != 0) return 1;
    fprintf(stderr, "libsodium %s\n", sodium_version_string());
#endif
    if (qhc_keygen(&key) != QHC_OK) return 1;
    if (qhc_hybrid_keygen(k.priv, sizeof(k.priv), k.pub, sizeof(k.pub)) != QHC_OK ||
        RAND_priv_bytes(k.qkd, sizeof(k.qkd)) != 1) {
        OPENSSL_cleanse(&k, sizeof(k));
        EVP_PKEY_free(key);
        return 1;
    }
    const mode modes[] = {
        {"QHC X-Wing", hybrid_seal, hybrid_open, k.pub, k.priv},
        {"QHC X-Wing + preloaded key", qkd_seal, qkd_open, &k, &k},
        {"QHC ML-KEM-768", ml_seal, ml_open, key, key},
#ifdef BENCH_SODIUM
        {"libsodium sealed box", sodium_seal, sodium_open, &keys, &keys},
#endif
    };
    puts(raw ? "implementation,payload_bytes,sample,seal_us,open_us,overhead_bytes"
             : "implementation,payload_bytes,samples,seal_us,open_us,overhead_bytes");
    int result = 0;
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes) && !result; ++i) {
        result = run(&modes[i], 1024, 1000, raw) || run(&modes[i], 1048576, 100, raw);
    }
    OPENSSL_cleanse(&k, sizeof(k));
#ifdef BENCH_SODIUM
    sodium_memzero(keys.sk, sizeof(keys.sk));
#endif
    EVP_PKEY_free(key);
    return result;
}
