#include "cli_file.h"
#include "qhybridcrypt.h"
#include <windows.h>
#include <sddl.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int qhc_file_load(const qhc_path *path, size_t max, unsigned char **buf, size_t *len)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER size;
    unsigned char *data = NULL;
    size_t n = 0;
    DWORD got = 0;
    unsigned char extra;
    int ok = GetFileType(f) == FILE_TYPE_DISK && GetFileSizeEx(f, &size) &&
             size.QuadPart >= 0 && (uint64_t)size.QuadPart <= max &&
             (uint64_t)size.QuadPart <= MAXDWORD;
    if (ok) {
        n = (size_t)size.QuadPart;
        data = OPENSSL_malloc(n ? n : 1);
        ok = data && ReadFile(f, data, (DWORD)n, &got, NULL) && got == n &&
             ReadFile(f, &extra, 1, &got, NULL) && got == 0;
    }
    if (!CloseHandle(f)) ok = 0;
    if (!ok) {
        qhc_free(data, n);
        return 0;
    }
    *buf = data;
    *len = n;
    return 1;
}

/* Disable inheritance for the output and allow only this user and SYSTEM. */
static PSECURITY_DESCRIPTOR private_descriptor(void)
{
    HANDLE token;
    DWORD size = 0;
    LPWSTR sid = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return NULL;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    TOKEN_USER *user = size ? malloc(size) : NULL;
    if (user && GetTokenInformation(token, TokenUser, user, size, &size) &&
        ConvertSidToStringSidW(user->User.Sid, &sid)) {
        wchar_t sddl[256];
        int n = swprintf(sddl, sizeof(sddl) / sizeof(*sddl),
                         L"D:P(A;;GA;;;%ls)(A;;GA;;;SY)", sid);
        if (n > 0 && (size_t)n < sizeof(sddl) / sizeof(*sddl))
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
                                                                 &descriptor, NULL);
    }
    if (sid) LocalFree(sid);
    free(user);
    CloseHandle(token);
    return descriptor;
}

static HANDLE create_temp(wchar_t *name, size_t offset, SECURITY_ATTRIBUTES *attrs)
{
    static const wchar_t hex[] = L"0123456789abcdef";
    unsigned char random[16];
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (RAND_bytes(random, sizeof(random)) != 1) break;
        for (size_t i = 0; i < sizeof(random); ++i) {
            name[offset + 2*i] = hex[random[i] >> 4];
            name[offset + 2*i + 1] = hex[random[i] & 15];
        }
        name[offset + 2*sizeof(random)] = L'\0';
        HANDLE f = CreateFileW(name, GENERIC_WRITE, 0, attrs, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) return f;
        if (GetLastError() != ERROR_FILE_EXISTS) break;
    }
    return INVALID_HANDLE_VALUE;
}

int qhc_file_save(const qhc_path *dest, const void *buf, size_t len)
{
    static const wchar_t suffix[] = L".qhc-";
    size_t n = wcslen(dest), prefix = wcslen(suffix);
    if (n > SIZE_MAX / sizeof(wchar_t) - prefix - 33 || len > MAXDWORD) return 0;
    wchar_t *temp = malloc((n + prefix + 33) * sizeof(*temp));
    if (!temp) return 0;
    PSECURITY_DESCRIPTOR descriptor = private_descriptor();
    if (!descriptor) {
        free(temp);
        return 0;
    }
    SECURITY_ATTRIBUTES attrs = {sizeof(attrs), descriptor, FALSE};
    wmemcpy(temp, dest, n);
    wmemcpy(temp + n, suffix, prefix);
    HANDLE f = create_temp(temp, n + prefix, &attrs);
    LocalFree(descriptor);
    int ok = 0;
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        ok = (!len || (WriteFile(f, buf, (DWORD)len, &wrote, NULL) && wrote == len)) &&
             FlushFileBuffers(f);
        if (!CloseHandle(f)) ok = 0;
        if (ok) ok = MoveFileExW(temp, dest, MOVEFILE_WRITE_THROUGH);
        if (!ok && !DeleteFileW(temp))
            fputs("qhc: could not remove restricted temporary file\n", stderr);
    }
    free(temp);
    return ok;
}
