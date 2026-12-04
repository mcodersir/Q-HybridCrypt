#include "../src/xwing.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void read_hex(FILE *in, unsigned char *out, size_t n)
{
    while (n--) {
        unsigned int value = 0;
        assert(fscanf(in, " %2x", &value) == 1);
        *out++ = (unsigned char)value;
    }
}

int main(void)
{
    FILE *f = fopen("tests/xwing-vectors.txt", "r");
    unsigned char seed[QHC_HYBRID_PRIVATE_SIZE], pk[QHC_HYBRID_PUBLIC_SIZE];
    unsigned char public_key[sizeof(pk)], ct[XWING_CT], expected[XWING_SECRET], ss[XWING_SECRET];
    assert(f);
    for (int i = 0; i < 3; i++) {
        read_hex(f, seed, sizeof(seed));
        read_hex(f, pk, sizeof(pk));
        read_hex(f, ct, sizeof(ct));
        read_hex(f, expected, sizeof(expected));
        assert(qhc_hybrid_public(seed, sizeof(seed), public_key, sizeof(public_key)) == QHC_OK);
        assert(memcmp(pk, public_key, sizeof(pk)) == 0);
        assert(qhc_xwing_decap(seed, ct, ss));
        assert(memcmp(ss, expected, sizeof(ss)) == 0);
        memset(ct + 1088, 0, 32);
        assert(!qhc_xwing_decap(seed, ct, ss));
        memset(public_key, 0xff, 1184); /* Invalid ML-KEM public encoding. */
        assert(!qhc_xwing_encap(public_key, ct, ss));
        memset(pk + 1184, 0, 32);
        assert(!qhc_xwing_encap(pk, ct, ss));
    }
    fclose(f);

    unsigned char *box = NULL, *plain = NULL;
    size_t box_len = 0, plain_len = 0;
    assert(qhc_hybrid_keygen(seed, sizeof(seed), pk, sizeof(pk)) == QHC_OK);
    assert(qhc_hybrid_seal(pk, sizeof(pk), "", 0, "aad", 3, &box, &box_len) == QHC_OK);
    assert(box_len == QHC_HYBRID_OVERHEAD);
    assert(qhc_hybrid_open(seed, sizeof(seed), box, box_len, "aad", 3, &plain, &plain_len) == QHC_OK);
    assert(plain_len == 0);
    qhc_free(plain, plain_len);
    for (size_t i = 0; i < box_len; i++) {
        box[i] ^= 1;
        assert(qhc_hybrid_open(seed, sizeof(seed), box, box_len, "aad", 3, &plain, &plain_len) == QHC_AUTH);
        assert(!plain && !plain_len);
        box[i] ^= 1;
    }
    assert(qhc_hybrid_open(seed, sizeof(seed), box, box_len - 1, "aad", 3, &plain, &plain_len) == QHC_AUTH);
    assert(qhc_hybrid_open(seed, sizeof(seed), box, box_len, "bad", 3, &plain, &plain_len) == QHC_AUTH);
    seed[0] ^= 1;
    assert(qhc_hybrid_open(seed, sizeof(seed), box, box_len, "aad", 3, &plain, &plain_len) == QHC_AUTH);
    qhc_free(box, box_len);
    puts("X-Wing: 3 IETF vectors, malformed and low-order keys, envelope tampering, truncation and wrong key/AAD passed");
    return 0;
}
