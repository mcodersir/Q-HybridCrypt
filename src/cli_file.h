#ifndef QHC_CLI_FILE_H
#define QHC_CLI_FILE_H
#include <stddef.h>

#ifdef _WIN32
#include <wchar.h>
typedef wchar_t qhc_path;
#define qhc_path_compare wcscmp
#define qhc_cli_main wmain
#define QHC_PATH_TEXT(value) L##value
#else
typedef char qhc_path;
#define qhc_path_compare strcmp
#define qhc_cli_main main
#define QHC_PATH_TEXT(value) value
#endif

int qhc_file_load(const qhc_path *path, size_t max, unsigned char **buf, size_t *len);
int qhc_file_save(const qhc_path *dest, const void *buf, size_t len);
#endif
