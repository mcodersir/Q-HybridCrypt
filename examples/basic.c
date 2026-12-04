#include "qhybridcrypt.h"
#include <openssl/crypto.h>
#include <stdio.h>

int main(void)
{
    static const char message[] = "Hello from Q-HybridCrypt v3";
    static const char context[] = "example/v1";
    unsigned char priv[QHC_HYBRID_PRIVATE_SIZE], pub[QHC_HYBRID_PUBLIC_SIZE];
    unsigned char *cipher = NULL, *plain = NULL;
    size_t cipher_len = 0, plain_len = 0;
    qhc_status s = qhc_hybrid_keygen(priv, sizeof(priv), pub, sizeof(pub));
    if (s == QHC_OK)
        s = qhc_hybrid_seal(pub, sizeof(pub), message, sizeof(message)-1, context, sizeof(context)-1,
                     &cipher, &cipher_len);
    if (s == QHC_OK)
        s = qhc_hybrid_open(priv, sizeof(priv), cipher, cipher_len, context, sizeof(context)-1,
                     &plain, &plain_len);
    if (s == QHC_OK) {
        fwrite(plain, 1, plain_len, stdout);
        putchar('\n');
    } else {
        fprintf(stderr, "%s\n", qhc_error(s));
    }
    qhc_free(plain, plain_len);
    qhc_free(cipher, cipher_len);
    OPENSSL_cleanse(priv, sizeof(priv));
    return s == QHC_OK ? 0 : 1;
}
