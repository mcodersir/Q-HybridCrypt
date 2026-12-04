#define _POSIX_C_SOURCE 200809L
#include "qhybridcrypt.h"
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int load(const char *path, size_t max, unsigned char **buf, size_t *len)
{
    FILE *f = fopen(path, "rb");
    struct stat s;
    unsigned char *p;
    size_t n;
    if (!f) return 0;
    if (fstat(fileno(f), &s) || !S_ISREG(s.st_mode) || s.st_size < 0 ||
        (uintmax_t)s.st_size > max) {
        fclose(f);
        return 0;
    }
    n = (size_t)s.st_size;
    p = OPENSSL_malloc(n ? n : 1);
    if (!p) {
        fclose(f);
        return 0;
    }
    int ok = fread(p, 1, n, f) == n && fgetc(f) == EOF && !ferror(f);
    if (fclose(f) != 0) ok = 0;
    if (!ok) {
        qhc_free(p, n);
        return 0;
    }
    *buf = p;
    *len = n;
    return 1;
}

/* Write and sync a mode-0600 file, then publish it without replacing a path. */
static int save(const char *dest, const void *buf, size_t len)
{
    size_t n = strlen(dest);
    const char suffix[] = ".qhc-XXXXXX";
    if (n > SIZE_MAX - sizeof(suffix)) return 0;
    char *tmp = malloc(n + sizeof(suffix));
    if (!tmp) return 0;
    memcpy(tmp, dest, n);
    memcpy(tmp + n, suffix, sizeof(suffix));
    int fd = mkstemp(tmp);
    int ok = fd >= 0;
    size_t done = 0;
    if (ok) {
        while (done < len) {
            ssize_t w = write(fd, (const unsigned char *)buf + done, len - done);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { ok = 0; break; }
            done += (size_t)w;
        }
        if (ok && fsync(fd) != 0) ok = 0;
        if (close(fd) != 0) ok = 0;
        if (ok && link(tmp, dest) != 0) ok = 0;
        if (unlink(tmp) != 0)
            fprintf(stderr, "qhc: could not remove restricted temporary file: %s\n", tmp);
    }
    free(tmp);
    return ok;
}

static int no_password(char *buf, int size, int rwflag, void *u)
{
    (void)buf; (void)size; (void)rwflag; (void)u;
    return 0;
}

static EVP_PKEY *read_key(const char *path, int private_key)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    EVP_PKEY *key = NULL;
    if (!load(path, 16384, &buf, &len)) return NULL;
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

static int keygen(const char *priv, const char *pub)
{
    EVP_PKEY *key = NULL;
    BIO *a = NULL, *b = NULL;
    char *p = NULL, *q = NULL;
    long n, m;
    int ok = 0;
    if (!strcmp(priv, pub)) {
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
    if (n <= 0 || m <= 0 || !save(priv, p, (size_t)n)) {
        fprintf(stderr, "qhc: could not create private key (existing paths are never replaced)\n");
        goto done;
    }
    if (!save(pub, q, (size_t)m)) {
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

static int hybrid_key_file(const char *priv, const char *pub, int generate)
{
    unsigned char seed[QHC_HYBRID_PRIVATE_SIZE], key[QHC_HYBRID_PUBLIC_SIZE];
    int ok = 0;
    if (generate) {
        if (!strcmp(priv, pub)) {
            fprintf(stderr, "qhc: private and public paths must differ\n");
            return 1;
        }
        if (qhc_hybrid_keygen(seed, sizeof(seed), key, sizeof(key)) == QHC_OK &&
            save(priv, seed, sizeof(seed))) {
            ok = save(pub, key, sizeof(key));
            if (!ok) fprintf(stderr, "qhc: private key saved; recover the public key with hybrid-public\n");
        }
        OPENSSL_cleanse(seed, sizeof(seed));
    } else {
        unsigned char *stored = NULL;
        size_t n = 0;
        ok = load(priv, sizeof(seed), &stored, &n) &&
             qhc_hybrid_public(stored, n, key, sizeof(key)) == QHC_OK &&
             save(pub, key, sizeof(key));
        qhc_free(stored, n);
    }
    if (!ok) fprintf(stderr, "qhc: hybrid key operation failed\n");
    return ok ? 0 : 1;
}

static int file_op(int decrypt, int hybrid, char **argv, const char *aad_path)
{
    EVP_PKEY *key = NULL;
    unsigned char *raw = NULL, *data = NULL, *aad = NULL, *out = NULL;
    size_t kn = 0, n = 0, a = 0, o = 0;
    size_t overhead = hybrid ? QHC_HYBRID_OVERHEAD : QHC_OVERHEAD;
    size_t key_size = decrypt ? QHC_HYBRID_PRIVATE_SIZE : QHC_HYBRID_PUBLIC_SIZE;
    int error = 1;
    int key_ok = hybrid ? load(argv[0], key_size, &raw, &kn) && kn == key_size
                        : (key = read_key(argv[0], decrypt)) != NULL;
    if (!key_ok || !load(argv[1], QHC_MAX_INPUT + (decrypt ? overhead : 0), &data, &n) ||
        (aad_path && !load(aad_path, QHC_MAX_AAD, &aad, &a))) {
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
    if (!save(argv[2], out, o)) {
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

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--version")) {
        puts(QHC_VERSION);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        usage(stdout);
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "hybrid-keygen")) return hybrid_key_file(argv[2], argv[3], 1);
    if (argc == 4 && !strcmp(argv[1], "hybrid-public")) return hybrid_key_file(argv[2], argv[3], 0);
    if ((argc == 5 || argc == 6) &&
        (!strcmp(argv[1], "hybrid-decrypt") || !strcmp(argv[1], "hybrid-encrypt")))
        return file_op(!strcmp(argv[1], "hybrid-decrypt"), 1, argv + 2, argc == 6 ? argv[5] : NULL);
    if (argc == 4 && !strcmp(argv[1], "keygen")) return keygen(argv[2], argv[3]);
    if ((argc == 5 || argc == 6) &&
        (!strcmp(argv[1], "decrypt") || !strcmp(argv[1], "encrypt")))
        return file_op(!strcmp(argv[1], "decrypt"), 0, argv + 2, argc == 6 ? argv[5] : NULL);
    usage(stderr);
    return 2;
}
