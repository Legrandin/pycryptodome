/*
 * SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Constant-time check of Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and
 * Ascon-CXOF128 with Valgrind memcheck, like test_aegis_ct.c.
 *
 * The key, the nonce, the data and the customization string are marked
 * as undefined memory: Valgrind then reports every conditional jump and
 * every memory access that depends on them (the lengths are public). Run under:
 *     valgrind --error-exitcode=1 ./test_ascon_ct
 * The results are not checked here (see test_ascon.c and the Python self-tests).
 */

#include <assert.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "ascon_aead.c"
#include "ascon_hash.c"

#define SECRET(p, len)  VALGRIND_MAKE_MEM_UNDEFINED(p, len)

static uint64_t state = 0x0123456789ABCDEFULL;

static uint8_t rnd(void)
{
    /* xorshift64 */
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (uint8_t)state;
}

static void fill_secret(uint8_t *p, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++)
        p[i] = rnd();
    SECRET(p, len);
}

int main(void)
{
    uint8_t key[32], nonce[16], ad[45], in[100], out[100], tag[16], z[40];
    ascon_aead_state *st;
    ascon_hash_state *hst;
    unsigned key_len, decrypt, v;

    for (key_len = 16; key_len <= 32; key_len += 16) {
        for (decrypt = 0; decrypt < 2; decrypt++) {
            fill_secret(key, sizeof key);
            fill_secret(nonce, sizeof nonce);
            fill_secret(ad, sizeof ad);
            fill_secret(in, sizeof in);

            assert(ascon_aead_init(key, key_len, nonce, 16, &st) == 0);
            /* Whole and partial blocks */
            assert(ascon_aead_update_ad(st, ad, 3) == 0);
            assert(ascon_aead_update_ad(st, ad + 3, 42) == 0);
            if (decrypt) {
                assert(ascon_aead_decrypt(st, in, out, 3) == 0);
                assert(ascon_aead_decrypt(st, in + 3, out + 3, 97) == 0);
            } else {
                assert(ascon_aead_encrypt(st, in, out, 3) == 0);
                assert(ascon_aead_encrypt(st, in + 3, out + 3, 97) == 0);
            }
            assert(ascon_aead_digest(st, tag, 16) == 0);
            assert(ascon_aead_destroy(st) == 0);
        }
    }

    for (v = ASCON_HASH256; v <= ASCON_CXOF128; v++) {
        fill_secret(in, sizeof in);
        fill_secret(z, sizeof z);

        assert(ascon_hash_init(&hst, v, z, v == ASCON_CXOF128 ? sizeof z : 0) == 0);
        assert(ascon_hash_update(hst, in, 5) == 0);
        assert(ascon_hash_update(hst, in + 5, 95) == 0);
        assert(ascon_hash_digest(hst, out, 32) == 0);
        assert(ascon_hash_squeeze(hst, out, 3) == 0);
        assert(ascon_hash_squeeze(hst, out + 3, 40) == 0);
        assert(ascon_hash_destroy(hst) == 0);
    }

    fill_secret(in, sizeof in);
    assert(ascon_hash256_oneshot(in, sizeof in, out) == 0);

    return 0;
}
