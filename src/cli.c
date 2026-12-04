#include "cli_file.h"
#include "qhybridcrypt.h"
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <string.h>

static int no_password(char *buf, int size, int rwflag, void *u)
{
    (void)buf; (void)size; (void)rwflag; (void)u;
    return 0;
}

static EVP_PKEY *read_key(const qhc_path *path, int private_key)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    EVP_PKEY *key = NULL;
    if (!qhc_file_load(path, 16384, &buf, &len)) return NULL;
    BIO *bio = BIO_new_mem_buf(buf, (int)len);
    if (bio) {
        key = private_key ? PEM_read_bio_PrivateKey(bio, NULL, no_password, NULL)
                          : PEM_read_bio_PUBKEY(bio, NULL, no_password, NULL);
        BIO_free(bio);
    }
    qhc_free(buf, len);
    return key;
}

static void clear_private_bio(BIO *bio)
{
    char *p = NULL;
    long n;
    if (!bio) return;
    n = BIO_get_mem_data(bio, &p);
    if (n > 0) OPENSSL_cleanse(p, (size_t)n);
    BIO_free(bio);
}

static int keygen(const qhc_path *priv, const qhc_path *pub)
{
    EVP_PKEY *key = NULL;
    BIO *a = NULL, *b = NULL;
    char *p = NULL, *q = NULL;
    long n, m;
    int ok = 0;
    if (!qhc_path_compare(priv, pub)) {
        fprintf(stderr, "qhc: private and public paths must differ\n");
        return 1;
    }
    if (qhc_keygen(&key) != QHC_OK || !(a = BIO_new(BIO_s_secmem())) ||
        !(b = BIO_new(BIO_s_mem())) ||
        !PEM_write_bio_PrivateKey(a, key, NULL, NULL, 0, NULL, NULL) ||
        !PEM_write_bio_PUBKEY(b, key)) {
        fprintf(stderr, "qhc: key generation/serialization failed\n");
        goto done;
    }
    n = BIO_get_mem_data(a, &p);
    m = BIO_get_mem_data(b, &q);
    if (n <= 0 || m <= 0 || !qhc_file_save(priv, p, (size_t)n)) {
        fprintf(stderr, "qhc: could not create private key (existing paths are never replaced)\n");
        goto done;
    }
    if (!qhc_file_save(pub, q, (size_t)m)) {
        fprintf(stderr, "qhc: public key not written; the private key was saved\n");
        goto done;
    }
    ok = 1;
done:
    clear_private_bio(a);
    BIO_free(b);
    EVP_PKEY_free(key);
    return ok ? 0 : 1;
}

static int hybrid_key_file(const qhc_path *priv, const qhc_path *pub, int generate)
{
    unsigned char seed[QHC_HYBRID_PRIVATE_SIZE], key[QHC_HYBRID_PUBLIC_SIZE];
    int ok = 0;
    if (generate) {
        if (!qhc_path_compare(priv, pub)) {
            fprintf(stderr, "qhc: private and public paths must differ\n");
            return 1;
        }
        if (qhc_hybrid_keygen(seed, sizeof(seed), key, sizeof(key)) == QHC_OK &&
            qhc_file_save(priv, seed, sizeof(seed))) {
            ok = qhc_file_save(pub, key, sizeof(key));
            if (!ok) fprintf(stderr, "qhc: private key saved; recover the public key with hybrid-public\n");
        }
        OPENSSL_cleanse(seed, sizeof(seed));
    } else {
        unsigned char *stored = NULL;
        size_t n = 0;
        ok = qhc_file_load(priv, sizeof(seed), &stored, &n) &&
             qhc_hybrid_public(stored, n, key, sizeof(key)) == QHC_OK &&
             qhc_file_save(pub, key, sizeof(key));
        qhc_free(stored, n);
    }
    if (!ok) fprintf(stderr, "qhc: hybrid key operation failed\n");
    return ok ? 0 : 1;
}

static int file_op(int decrypt, int hybrid, qhc_path **argv, const qhc_path *aad_path)
{
    EVP_PKEY *key = NULL;
    unsigned char *raw = NULL, *data = NULL, *aad = NULL, *out = NULL;
    size_t kn = 0, n = 0, a = 0, o = 0;
    size_t overhead = hybrid ? QHC_HYBRID_OVERHEAD : QHC_OVERHEAD;
    size_t key_size = decrypt ? QHC_HYBRID_PRIVATE_SIZE : QHC_HYBRID_PUBLIC_SIZE;
    int error = 1;
    int key_ok = hybrid ? qhc_file_load(argv[0], key_size, &raw, &kn) && kn == key_size
                        : (key = read_key(argv[0], decrypt)) != NULL;
    if (!key_ok || !qhc_file_load(argv[1], QHC_MAX_INPUT + (decrypt ? overhead : 0), &data, &n) ||
        (aad_path && !qhc_file_load(aad_path, QHC_MAX_AAD, &aad, &a))) {
        fprintf(stderr, "qhc: could not read key, input, or AAD; check file types and limits\n");
        goto done;
    }
    qhc_status s;
    if (hybrid) {
        s = decrypt ? qhc_hybrid_open(raw, kn, data, n, aad, a, &out, &o)
                    : qhc_hybrid_seal(raw, kn, data, n, aad, a, &out, &o);
    } else {
        s = decrypt ? qhc_open(key, data, n, aad, a, &out, &o)
                    : qhc_seal(key, data, n, aad, a, &out, &o);
    }
    if (s != QHC_OK) {
        fprintf(stderr, "qhc: %s\n", qhc_error(s));
        goto done;
    }
    if (!qhc_file_save(argv[2], out, o)) {
        fprintf(stderr, "qhc: could not create output (existing paths are never replaced)\n");
        goto done;
    }
    error = 0;
done:
    EVP_PKEY_free(key);
    qhc_free(raw, kn);
    qhc_free(data, n);
    qhc_free(aad, a);
    qhc_free(out, o);
    return error;
}

static void usage(FILE *f)
{
    fputs("qhc " QHC_VERSION "\n"
          "  qhc hybrid-keygen PRIVATE.xsk PUBLIC.xpk\n"
          "  qhc hybrid-public PRIVATE.xsk PUBLIC.xpk\n"
          "  qhc hybrid-encrypt PUBLIC.xpk INPUT OUTPUT [AAD_FILE]\n"
          "  qhc hybrid-decrypt PRIVATE.xsk INPUT OUTPUT [AAD_FILE]\n"
          "  qhc keygen PRIVATE.pem PUBLIC.pem\n"
          "  qhc encrypt PUBLIC.pem INPUT OUTPUT [AAD_FILE]\n"
          "  qhc decrypt PRIVATE.pem INPUT OUTPUT [AAD_FILE]\n"
          "  qhc --version\n", f);
}

int qhc_cli_main(int argc, qhc_path **argv)
{
    if (argc == 2 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("--version"))) {
        puts(QHC_VERSION);
        return 0;
    }
    if (argc == 2 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("--help"))) {
        usage(stdout);
        return 0;
    }
    if (argc == 4 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-keygen"))) return hybrid_key_file(argv[2], argv[3], 1);
    if (argc == 4 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-public"))) return hybrid_key_file(argv[2], argv[3], 0);
    if ((argc == 5 || argc == 6) &&
        (!qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-decrypt")) || !qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-encrypt"))))
        return file_op(!qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-decrypt")), 1, argv + 2, argc == 6 ? argv[5] : NULL);
    if (argc == 4 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("keygen"))) return keygen(argv[2], argv[3]);
    if ((argc == 5 || argc == 6) &&
        (!qhc_path_compare(argv[1], QHC_PATH_TEXT("decrypt")) || !qhc_path_compare(argv[1], QHC_PATH_TEXT("encrypt"))))
        return file_op(!qhc_path_compare(argv[1], QHC_PATH_TEXT("decrypt")), 0, argv + 2, argc == 6 ? argv[5] : NULL);
    usage(stderr);
    return 2;
}
