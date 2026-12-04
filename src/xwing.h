#ifndef QHC_XWING_H
#define QHC_XWING_H
#include "qhybridcrypt.h"

enum { XWING_CT = 1120, XWING_SECRET = 32 };
int qhc_xwing_public(const unsigned char *seed, unsigned char *public_key);
int qhc_xwing_encap(const unsigned char *public_key, unsigned char *ct, unsigned char *secret);
int qhc_xwing_decap(const unsigned char *seed, const unsigned char *ct, unsigned char *secret);
#endif
