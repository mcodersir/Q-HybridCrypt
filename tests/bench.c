#define _POSIX_C_SOURCE 200809L
#include "qhybridcrypt.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static double now(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(2);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int run(EVP_PKEY *k, const unsigned char *priv, const unsigned char *pub,
               size_t n, size_t count)
{
    unsigned char *data = calloc(n, 1);
    double seal_s = 0, open_s = 0;
    if (!data) return 1;
    for (size_t i = 0; i <= count; ++i) {
        unsigned char *c = NULL, *p = NULL;
        size_t cn = 0, pn = 0;
        double a = now();
        qhc_status s = k ? qhc_seal(k, data, n, NULL, 0, &c, &cn)
                         : qhc_hybrid_seal(pub, QHC_HYBRID_PUBLIC_SIZE, data, n, NULL, 0, &c, &cn);
        double b = now();
        if (s == QHC_OK)
            s = k ? qhc_open(k, c, cn, NULL, 0, &p, &pn)
                  : qhc_hybrid_open(priv, QHC_HYBRID_PRIVATE_SIZE, c, cn, NULL, 0, &p, &pn);
        double d = now();
        qhc_free(p, pn);
        qhc_free(c, cn);
        if (s != QHC_OK || pn != n) { free(data); return 1; }
        if (i) { seal_s += b-a; open_s += d-b; }
    }
    free(data);
    printf("Suite %d, %zu bytes (%zu iterations): encrypt %.2f us, decrypt %.2f us\n",
           k ? 1 : 2, n, count, 1e6*seal_s/(double)count, 1e6*open_s/(double)count);
    return 0;
}

int main(void)
{
    EVP_PKEY *key = NULL;
    if (qhc_keygen(&key) != QHC_OK) return 1;
    unsigned char priv[QHC_HYBRID_PRIVATE_SIZE], pub[QHC_HYBRID_PUBLIC_SIZE];
    int r = qhc_hybrid_keygen(priv, sizeof(priv), pub, sizeof(pub)) != QHC_OK ||
            run(key, NULL, NULL, 1024, 1000) || run(key, NULL, NULL, 1048576, 100) ||
            run(NULL, priv, pub, 1024, 1000) || run(NULL, priv, pub, 1048576, 100);
    OPENSSL_cleanse(priv, sizeof(priv));
    EVP_PKEY_free(key);
    return r;
}
