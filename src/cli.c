#include "cli_file.h"
#include "qhybridcrypt.h"
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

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

static int hex_nibble(qhc_path c)
{
    if (c >= '0' && c <= '9') return (int)c - '0';
    if (c >= 'A' && c <= 'F') return (int)c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return (int)c - 'a' + 10;
    return -1;
}

static int parse_uuid(const qhc_path *uuid, unsigned char id[QHC_QKD_ID_SIZE])
{
    for (size_t i = 0; i < QHC_QKD_ID_SIZE; i++) {
        if ((i == 4 || i == 6 || i == 8 || i == 10) && *uuid++ != '-') return 0;
        int a = hex_nibble(*uuid);
        if (a < 0) return 0;
        ++uuid;
        int b = hex_nibble(*uuid);
        if (b < 0) return 0;
        ++uuid;
        id[i] = (unsigned char)((a << 4) | b);
    }
    return *uuid == 0;
}

static int print_qkd_id(const qhc_path *path)
{
    unsigned char *data = NULL, id[QHC_QKD_ID_SIZE];
    size_t len = 0;
    int ok = qhc_file_load(path, QHC_MAX_INPUT + QHC_QKD_OVERHEAD, &data, &len) &&
             qhc_qkd_id(data, len, id, sizeof(id)) == QHC_OK;
    qhc_free(data, len);
    if (!ok) {
        fputs("qhc: could not read suite 3 key identifier\n", stderr);
        return 1;
    }
    for (size_t i = 0; i < sizeof(id); i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) putchar('-');
        printf("%02x", (unsigned int)id[i]);
    }
    return puts("") < 0 || fflush(stdout) == EOF;
}

static int read_qkd_key(const qhc_path *path, unsigned char **key, size_t *len)
{
    if (qhc_path_compare(path, QHC_PATH_TEXT("-")))
        return qhc_file_load(path, QHC_QKD_KEY_SIZE, key, len) && *len == QHC_QKD_KEY_SIZE;
#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) < 0) return 0;
#endif
    *key = OPENSSL_malloc(QHC_QKD_KEY_SIZE);
    if (!*key) return 0;
    *len = QHC_QKD_KEY_SIZE;
    return fread(*key, 1, *len, stdin) == *len && fgetc(stdin) == EOF && !ferror(stdin);
}

static int file_op(int decrypt, int hybrid, qhc_path **argv, const qhc_path *aad_path,
                   const qhc_path *qkd_path, const qhc_path *uuid)
{
    EVP_PKEY *key = NULL;
    unsigned char *raw = NULL, *qkd = NULL, id[QHC_QKD_ID_SIZE], *data = NULL, *aad = NULL, *out = NULL;
    size_t kn = 0, qn = 0, n = 0, a = 0, o = 0;
    size_t overhead = qkd_path ? QHC_QKD_OVERHEAD : hybrid ? QHC_HYBRID_OVERHEAD : QHC_OVERHEAD;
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
    if (qkd_path) {
        if ((!decrypt && !parse_uuid(uuid, id)) ||
            !read_qkd_key(qkd_path, &qkd, &qn)) {
            fputs("qhc: suite 3 requires a raw 32-byte key and a valid key UUID when sealing\n", stderr);
            goto done;
        }
        s = decrypt ? qhc_qkd_open(raw, kn, qkd, qn, data, n, aad, a, &out, &o)
                    : qhc_qkd_seal(raw, kn, qkd, qn, id, sizeof(id), data, n, aad, a, &out, &o);
    } else if (hybrid) {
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
    qhc_free(qkd, qn);
    qhc_free(raw, kn);
    qhc_free(data, n);
    qhc_free(aad, a);
    qhc_free(out, o);
    return error;
}

static void usage(FILE *f)
{
    fputs("qhc " QHC_VERSION "\n"
          "  qhc qkd-encrypt PUBLIC.xpk INPUT OUTPUT KEYFILE UUID [AAD_FILE]\n"
          "  qhc qkd-decrypt PRIVATE.xsk INPUT OUTPUT KEYFILE [AAD_FILE]\n"
          "  qhc qkd-keyid INPUT\n"
          "  qhc hybrid-keygen PRIVATE.xsk PUBLIC.xpk\n"
          "  qhc hybrid-public PRIVATE.xsk PUBLIC.xpk\n"
          "  qhc hybrid-encrypt PUBLIC.xpk INPUT OUTPUT [AAD_FILE]\n"
          "  qhc hybrid-decrypt PRIVATE.xsk INPUT OUTPUT [AAD_FILE]\n"
          "  qhc keygen PRIVATE.pem PUBLIC.pem\n"
          "  qhc encrypt PUBLIC.pem INPUT OUTPUT [AAD_FILE]\n"
          "  qhc decrypt PRIVATE.pem INPUT OUTPUT [AAD_FILE]\n"
          "  qhc --version\n"
          "  KEYFILE: raw 32 bytes, or - for standard input.\n", f);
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
    if (argc == 3 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("qkd-keyid")))
        return print_qkd_id(argv[2]);
    if ((argc == 7 || argc == 8) && !qhc_path_compare(argv[1], QHC_PATH_TEXT("qkd-encrypt")))
        return file_op(0, 1, argv + 2, argc == 8 ? argv[7] : NULL, argv[5], argv[6]);
    if ((argc == 6 || argc == 7) && !qhc_path_compare(argv[1], QHC_PATH_TEXT("qkd-decrypt")))
        return file_op(1, 1, argv + 2, argc == 7 ? argv[6] : NULL, argv[5], NULL);
    if (argc == 4 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-keygen"))) return hybrid_key_file(argv[2], argv[3], 1);
    if (argc == 4 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-public"))) return hybrid_key_file(argv[2], argv[3], 0);
    if ((argc == 5 || argc == 6) &&
        (!qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-decrypt")) || !qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-encrypt"))))
        return file_op(!qhc_path_compare(argv[1], QHC_PATH_TEXT("hybrid-decrypt")), 1, argv + 2, argc == 6 ? argv[5] : NULL, NULL, NULL);
    if (argc == 4 && !qhc_path_compare(argv[1], QHC_PATH_TEXT("keygen"))) return keygen(argv[2], argv[3]);
    if ((argc == 5 || argc == 6) &&
        (!qhc_path_compare(argv[1], QHC_PATH_TEXT("decrypt")) || !qhc_path_compare(argv[1], QHC_PATH_TEXT("encrypt"))))
        return file_op(!qhc_path_compare(argv[1], QHC_PATH_TEXT("decrypt")), 0, argv + 2, argc == 6 ? argv[5] : NULL, NULL, NULL);
    usage(stderr);
    return 2;
}
