#include "qhybridcrypt.h"
#include <openssl/evp.h>
#include <stdio.h>

int main(void)
{
    static const char message[] = "Hello from Q-HybridCrypt v3";
    static const char context[] = "example/v1";
    EVP_PKEY *key = NULL;
    unsigned char *cipher = NULL, *plain = NULL;
    size_t cipher_len = 0, plain_len = 0;
    qhc_status s = qhc_keygen(&key);
    if (s == QHC_OK)
        s = qhc_seal(key, message, sizeof(message)-1, context, sizeof(context)-1,
                     &cipher, &cipher_len);
    if (s == QHC_OK)
        s = qhc_open(key, cipher, cipher_len, context, sizeof(context)-1,
                     &plain, &plain_len);
    if (s == QHC_OK) {
        fwrite(plain, 1, plain_len, stdout);
        putchar('\n');
    } else {
        fprintf(stderr, "%s\n", qhc_error(s));
    }
    qhc_free(plain, plain_len);
    qhc_free(cipher, cipher_len);
    EVP_PKEY_free(key);
    return s == QHC_OK ? 0 : 1;
}
