#define _POSIX_C_SOURCE 200809L
#include "cli_file.h"
#include "qhybridcrypt.h"
#include <openssl/crypto.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int qhc_file_load(const char *path, size_t max, unsigned char **buf, size_t *len)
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
int qhc_file_save(const char *dest, const void *buf, size_t len)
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

