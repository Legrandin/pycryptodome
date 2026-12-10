/*
 * SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Tests for Ascon (NIST SP 800-232) that the Python self-tests cannot do:
 *  - the S-box against its table (Table 6), and Ascon-p[8] and Ascon-p[12]
 *    against a reference written from the equations of Section 3;
 *  - the precomputed initial states of the hash functions (Table 12);
 *  - the error codes, the data limit of Ascon-AEAD128, and the handling of
 *    an invalid position in the block (an object used by several threads);
 *  - the processing of the input in pieces of every size, also in place.
 * A few known-answer vectors are checked too.
 *
 * The files of the implementation are included, so that the internal
 * functions and states can be accessed.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "ascon_aead.c"
#include "ascon_hash.c"

static unsigned hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return (unsigned)(c - '0');
    if (c >= 'A' && c <= 'F')
        return (unsigned)(c - 'A' + 10);
    assert(c >= 'a' && c <= 'f');
    return (unsigned)(c - 'a' + 10);
}

/* Return the length of the decoded data */
static size_t unhex(uint8_t *out, const char *hex)
{
    size_t i, len = strlen(hex) / 2;

    assert(strlen(hex) % 2 == 0);
    for (i = 0; i < len; i++)
        out[i] = (uint8_t)(hex_digit(hex[2*i]) << 4 | hex_digit(hex[2*i + 1]));
    return len;
}

static uint64_t rng_state = 0x0123456789ABCDEFULL;

static uint64_t rnd64(void)
{
    /* xorshift64 */
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static void rnd_bytes(uint8_t *p, size_t len)
{
    while (len--)
        *p++ = (uint8_t)rnd64();
}

/*** The permutation ***/

/* Table 6 */
static const uint8_t sbox_table[32] = {
    0x04, 0x0b, 0x1f, 0x14, 0x1a, 0x15, 0x09, 0x02,
    0x1b, 0x05, 0x08, 0x12, 0x1d, 0x03, 0x06, 0x1c,
    0x1e, 0x13, 0x07, 0x0e, 0x00, 0x0d, 0x11, 0x18,
    0x10, 0x0c, 0x01, 0x19, 0x16, 0x0a, 0x0f, 0x17
};

/* Table 5 */
static const uint64_t ref_const[16] = {
    0x3c, 0x2d, 0x1e, 0x0f, 0xf0, 0xe1, 0xd2, 0xc3,
    0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b
};

static void test_sbox(void)
{
    uint64_t x0 = 0, x1 = 0, x2 = 0, x3 = 0, x4 = 0;
    unsigned j;

    /* Column j holds the input j mod 32: x0 is its most significant bit */
    for (j = 0; j < 64; j++) {
        uint64_t in = j % 32;

        x0 |= (in >> 4 & 1) << j;
        x1 |= (in >> 3 & 1) << j;
        x2 |= (in >> 2 & 1) << j;
        x3 |= (in >> 1 & 1) << j;
        x4 |= (in & 1) << j;
    }
    ASCON_SBOX();
    for (j = 0; j < 64; j++) {
        unsigned out = (unsigned)((x0 >> j & 1) << 4 | (x1 >> j & 1) << 3 |
                                  (x2 >> j & 1) << 2 | (x3 >> j & 1) << 1 | (x4 >> j & 1));
        assert(out == sbox_table[j % 32]);
    }
}

static uint64_t ref_ror(uint64_t x, unsigned n)
{
    return x >> n | x << (64 - n);
}

/* Ascon-p[rnd], from the equations (3), (4), (7) and (8)-(12) */
static void ref_permutation(uint64_t S[5], unsigned rnd)
{
    unsigned i;

    for (i = 0; i < rnd; i++) {
        uint64_t x0, x1, x2, x3, x4;

        S[2] ^= ref_const[16 - rnd + i];

        x0 = S[0]; x1 = S[1]; x2 = S[2]; x3 = S[3]; x4 = S[4];
        S[0] = (x4 & x1) ^ x3 ^ (x2 & x1) ^ x2 ^ (x1 & x0) ^ x1 ^ x0;
        S[1] = x4 ^ (x3 & x2) ^ (x3 & x1) ^ x3 ^ (x2 & x1) ^ x2 ^ x1 ^ x0;
        S[2] = (x4 & x3) ^ x4 ^ x2 ^ x1 ^ ~(uint64_t)0;
        S[3] = (x4 & x0) ^ x4 ^ (x3 & x0) ^ x3 ^ x2 ^ x1 ^ x0;
        S[4] = (x4 & x1) ^ x4 ^ x3 ^ (x1 & x0) ^ x1;

        S[0] ^= ref_ror(S[0], 19) ^ ref_ror(S[0], 28);
        S[1] ^= ref_ror(S[1], 61) ^ ref_ror(S[1], 39);
        S[2] ^= ref_ror(S[2], 1) ^ ref_ror(S[2], 6);
        S[3] ^= ref_ror(S[3], 10) ^ ref_ror(S[3], 17);
        S[4] ^= ref_ror(S[4], 7) ^ ref_ror(S[4], 41);
    }
}

static void test_permutations(void)
{
    unsigned i, k;

    for (i = 0; i < 1000; i++) {
        uint64_t S[5], R[5];

        for (k = 0; k < 5; k++)
            S[k] = R[k] = rnd64();
        ascon_p8(S);
        ref_permutation(R, 8);
        assert(memcmp(S, R, sizeof S) == 0);

        ascon_p12(S);
        ref_permutation(R, 12);
        assert(memcmp(S, R, sizeof S) == 0);
    }
}

/* Table 12 is Ascon-p[12](IV || 0^256), with the IVs of Table 14 */
static void test_precomputed(void)
{
    static const uint64_t ivs[3] = {
        0x0000080100cc0002ULL, 0x0000080000cc0003ULL, 0x0000080000cc0004ULL
    };
    const uint64_t *init[3] = { init_hash256, init_xof128, init_cxof128 };
    unsigned i;

    for (i = 0; i < 3; i++) {
        uint64_t S[5] = { ivs[i], 0, 0, 0, 0 };

        ref_permutation(S, 12);
        assert(memcmp(S, init[i], sizeof S) == 0);
    }
}

/*** Known-answer vectors (from the KAT files of the reference implementation) ***/

static void aead_encrypt(const uint8_t *key, size_t key_len, const uint8_t *nonce,
                         const uint8_t *ad, size_t ad_len, const uint8_t *pt, size_t pt_len,
                         uint8_t *ct, uint8_t *tag, size_t tag_len)
{
    ascon_aead_state *st;

    assert(ascon_aead_init(key, key_len, nonce, 16, &st) == 0);
    assert(ascon_aead_update_ad(st, ad, ad_len) == 0);
    assert(ascon_aead_encrypt(st, pt, ct, pt_len) == 0);
    assert(ascon_aead_digest(st, tag, tag_len) == 0);
    assert(ascon_aead_destroy(st) == 0);
}

static void xof(unsigned variant, const uint8_t *custom, size_t custom_len,
                const uint8_t *msg, size_t msg_len, uint8_t *out, size_t out_len)
{
    ascon_hash_state *st;

    assert(ascon_hash_init(&st, variant, custom, custom_len) == 0);
    assert(ascon_hash_update(st, msg, msg_len) == 0);
    assert(ascon_hash_squeeze(st, out, out_len) == 0);
    assert(ascon_hash_destroy(st) == 0);
}

static void test_kat(void)
{
    uint8_t key[16], nonce[16], ad[32], pt[32], ct[32], tag[16], expected[64], z[32], out[64];
    size_t ad_len, pt_len, len, z_len;

    unhex(key, "000102030405060708090A0B0C0D0E0F");
    unhex(nonce, "101112131415161718191A1B1C1D1E1F");

    /* AEAD, Count = 1 */
    aead_encrypt(key, 16, nonce, ad, 0, pt, 0, ct, tag, 16);
    unhex(expected, "4F9C278211BEC9316BF68F46EE8B2EC6");
    assert(memcmp(tag, expected, 16) == 0);

    /* AEAD, Count = 1089 */
    ad_len = unhex(ad, "303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F");
    pt_len = unhex(pt, "202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F");
    aead_encrypt(key, 16, nonce, ad, ad_len, pt, pt_len, ct, tag, 16);
    unhex(expected, "CB34D04660A66DBFBE9C856601F5B8AA51A499B55AC8F7FBEFBC331A613EE9CD"
                    "FD191750A47F211C0A15ED28173D7CAA");
    assert(memcmp(ct, expected, 32) == 0);
    assert(memcmp(tag, expected + 32, 16) == 0);

    /* Ascon-Hash256, Count = 9 */
    len = unhex(pt, "0001020304050607");
    assert(ascon_hash256_oneshot(pt, len, out) == 0);
    unhex(expected, "B88E497AE8E6FB641B87EF622EB8F2FCA0ED95383F7FFEBE167ACF1099BA764F");
    assert(memcmp(out, expected, 32) == 0);

    /* Ascon-XOF128, Count = 33 */
    len = unhex(pt, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    xof(ASCON_XOF128, z, 0, pt, len, out, 64);
    unhex(expected, "2E5F3403F4171471CC7934B51982CECE8D6628435DB70E89880F3BE4E0B7B052"
                    "32DFE63C44A836D771337C9C5A2688D1B71ECABE0D5C2006FEF36EF3186138AD");
    assert(memcmp(out, expected, 64) == 0);

    /* Ascon-CXOF128, Count = 307 */
    len = unhex(pt, "000102030405060708");
    z_len = unhex(z, "101112131415161718");
    xof(ASCON_CXOF128, z, z_len, pt, len, out, 64);
    unhex(expected, "75BA4455E500E37946C81FDDF6A5E168A94F18D1B31C7927D109736A8A33887E"
                    "3D7E189E569ACD8508F075E06E89C72877AFB39133EFE2A518DF33BD6D2499CA");
    assert(memcmp(out, expected, 64) == 0);
}

/*** Nonce masking (Section 4.2.2) ***/

static void test_nonce_masking(void)
{
    uint8_t key[32], nonce[16], masked[16], ad[40], pt[40], ct1[40], ct2[40], tag1[16], tag2[16];
    unsigned i, j;

    for (i = 0; i < 20; i++) {
        rnd_bytes(key, sizeof key);
        rnd_bytes(nonce, sizeof nonce);
        rnd_bytes(ad, sizeof ad);
        rnd_bytes(pt, sizeof pt);
        for (j = 0; j < 16; j++)
            masked[j] = nonce[j] ^ key[16 + j];

        aead_encrypt(key, 32, nonce, ad, i, pt, 2*i, ct1, tag1, 16);
        aead_encrypt(key, 16, masked, ad, i, pt, 2*i, ct2, tag2, 16);
        assert(memcmp(ct1, ct2, 2*i) == 0);
        assert(memcmp(tag1, tag2, 16) == 0);
    }
}

/*** Pieces of every size ***/

#define LEN 70

static void test_aead_pieces(void)
{
    uint8_t key[16], nonce[16], ad[LEN], pt[LEN], ct[LEN], tag[16];
    uint8_t buf[LEN], tag2[16];
    size_t ad_len, pt_len, split;

    rnd_bytes(key, sizeof key);
    rnd_bytes(nonce, sizeof nonce);
    rnd_bytes(ad, sizeof ad);
    rnd_bytes(pt, sizeof pt);

    for (ad_len = 0; ad_len <= LEN; ad_len += 7) {
        for (pt_len = 0; pt_len <= LEN; pt_len += 3) {
            aead_encrypt(key, 16, nonce, ad, ad_len, pt, pt_len, ct, tag, 16);

            for (split = 0; split <= pt_len; split++) {
                ascon_aead_state *st;
                size_t ad_split = split < ad_len ? split : ad_len;

                /* Encrypt in place, in two pieces */
                memcpy(buf, pt, pt_len);
                assert(ascon_aead_init(key, 16, nonce, 16, &st) == 0);
                assert(ascon_aead_update_ad(st, ad, ad_split) == 0);
                assert(ascon_aead_update_ad(st, ad + ad_split, ad_len - ad_split) == 0);
                assert(ascon_aead_encrypt(st, buf, buf, split) == 0);
                assert(ascon_aead_encrypt(st, buf + split, buf + split, pt_len - split) == 0);
                assert(ascon_aead_digest(st, tag2, 16) == 0);
                assert(ascon_aead_destroy(st) == 0);
                assert(memcmp(buf, ct, pt_len) == 0);
                assert(memcmp(tag2, tag, 16) == 0);

                /* Decrypt in place, in two pieces */
                assert(ascon_aead_init(key, 16, nonce, 16, &st) == 0);
                assert(ascon_aead_update_ad(st, ad, ad_len) == 0);
                assert(ascon_aead_decrypt(st, buf, buf, split) == 0);
                assert(ascon_aead_decrypt(st, buf + split, buf + split, pt_len - split) == 0);
                assert(ascon_aead_digest(st, tag2, 16) == 0);
                assert(ascon_aead_destroy(st) == 0);
                assert(memcmp(buf, pt, pt_len) == 0);
                assert(memcmp(tag2, tag, 16) == 0);
            }
        }
    }
}

static void test_hash_pieces(void)
{
    uint8_t msg[LEN], expected[LEN], out[LEN], z[20];
    size_t len, split;
    unsigned v;

    rnd_bytes(msg, sizeof msg);
    rnd_bytes(z, sizeof z);

    for (v = ASCON_HASH256; v <= ASCON_CXOF128; v++) {
        size_t z_len = v == ASCON_CXOF128 ? sizeof z : 0;

        for (len = 0; len <= LEN; len++) {
            xof(v, z, z_len, msg, len, expected, LEN);

            for (split = 0; split <= len; split++) {
                ascon_hash_state *st;

                /* Absorb in two pieces, squeeze in two pieces */
                assert(ascon_hash_init(&st, v, z, z_len) == 0);
                assert(ascon_hash_update(st, msg, split) == 0);
                assert(ascon_hash_update(st, msg + split, len - split) == 0);
                assert(ascon_hash_squeeze(st, out, split) == 0);
                assert(ascon_hash_squeeze(st, out + split, LEN - split) == 0);
                assert(ascon_hash_destroy(st) == 0);
                assert(memcmp(out, expected, LEN) == 0);
            }
        }
    }

    /* The one-shot Ascon-Hash256 */
    for (len = 0; len <= LEN; len++) {
        xof(ASCON_HASH256, z, 0, msg, len, expected, 32);
        assert(ascon_hash256_oneshot(msg, len, out) == 0);
        assert(memcmp(out, expected, 32) == 0);
    }
}

/* digest() does not change the state, and copy() gives the same state */
static void test_hash_digest_copy(void)
{
    ascon_hash_state *st, *st2;
    uint8_t msg[20], d1[32], d2[32], d3[32];

    rnd_bytes(msg, sizeof msg);
    assert(ascon_hash_init(&st, ASCON_HASH256, msg, 0) == 0);
    assert(ascon_hash_init(&st2, ASCON_HASH256, msg, 0) == 0);
    assert(ascon_hash_update(st, msg, 13) == 0);
    assert(ascon_hash_digest(st, d1, 32) == 0);
    assert(ascon_hash_digest(st, d2, 32) == 0);
    assert(memcmp(d1, d2, 32) == 0);
    assert(ascon_hash256_oneshot(msg, 13, d3) == 0);
    assert(memcmp(d1, d3, 32) == 0);

    assert(ascon_hash_copy(st, st2) == 0);
    assert(ascon_hash_update(st, msg + 13, 7) == 0);
    assert(ascon_hash_update(st2, msg + 13, 7) == 0);
    assert(ascon_hash_digest(st, d1, 32) == 0);
    assert(ascon_hash_digest(st2, d2, 32) == 0);
    assert(ascon_hash256_oneshot(msg, 20, d3) == 0);
    assert(memcmp(d1, d3, 32) == 0);
    assert(memcmp(d2, d3, 32) == 0);

    assert(ascon_hash_destroy(st) == 0);
    assert(ascon_hash_destroy(st2) == 0);
}

/*** Errors ***/

static void test_aead_errors(void)
{
    ascon_aead_state *st;
    uint8_t key[33] = { 0 }, nonce[17] = { 0 }, buf[16] = { 0 }, tag[17];
    static const size_t bad_keys[] = { 0, 1, 15, 17, 24, 31, 33 };
    unsigned i;

    assert(ascon_aead_init(NULL, 16, nonce, 16, &st) == ERR_NULL);
    assert(ascon_aead_init(key, 16, NULL, 16, &st) == ERR_NULL);
    assert(ascon_aead_init(key, 16, nonce, 16, NULL) == ERR_NULL);
    for (i = 0; i < sizeof bad_keys / sizeof bad_keys[0]; i++)
        assert(ascon_aead_init(key, bad_keys[i], nonce, 16, &st) == ERR_KEY_SIZE);
    assert(ascon_aead_init(key, 16, nonce, 0, &st) == ERR_NONCE_SIZE);
    assert(ascon_aead_init(key, 16, nonce, 15, &st) == ERR_NONCE_SIZE);
    assert(ascon_aead_init(key, 32, nonce, 17, &st) == ERR_NONCE_SIZE);
    assert(ascon_aead_destroy(NULL) == ERR_NULL);

    assert(ascon_aead_init(key, 16, nonce, 16, &st) == 0);
    assert(ascon_aead_update_ad(NULL, buf, 1) == ERR_NULL);
    assert(ascon_aead_update_ad(st, NULL, 1) == ERR_NULL);
    assert(ascon_aead_encrypt(NULL, buf, buf, 1) == ERR_NULL);
    assert(ascon_aead_encrypt(st, NULL, buf, 1) == ERR_NULL);
    assert(ascon_aead_encrypt(st, buf, NULL, 1) == ERR_NULL);
    assert(ascon_aead_decrypt(st, NULL, buf, 1) == ERR_NULL);
    assert(ascon_aead_digest(NULL, tag, 16) == ERR_NULL);
    assert(ascon_aead_digest(st, NULL, 16) == ERR_NULL);
    assert(ascon_aead_digest(st, tag, 0) == ERR_TAG_SIZE);
    assert(ascon_aead_digest(st, tag, 17) == ERR_TAG_SIZE);

    /* No associated data after the message */
    assert(ascon_aead_encrypt(st, buf, buf, 1) == 0);
    assert(ascon_aead_update_ad(st, buf, 1) == ERR_STATE);
    assert(ascon_aead_update_ad(st, buf, 0) == ERR_STATE);

    /* Nothing after the tag */
    assert(ascon_aead_digest(st, tag, 1) == 0);
    assert(ascon_aead_digest(st, tag, 16) == ERR_STATE);
    assert(ascon_aead_encrypt(st, buf, buf, 1) == ERR_STATE);
    assert(ascon_aead_decrypt(st, buf, buf, 1) == ERR_STATE);
    assert(ascon_aead_update_ad(st, buf, 1) == ERR_STATE);
    assert(ascon_aead_destroy(st) == 0);
}

/* At most 2^54 bytes with the nonce (R6): the length is checked before anything is read */
static void test_aead_max_len(void)
{
    ascon_aead_state *st, *ref;
    uint8_t key[16] = { 0 }, nonce[16] = { 0 }, buf[16] = { 0 }, out[16], tag[16], tag_ref[16];

    assert(ascon_aead_init(key, 16, nonce, 16, &st) == 0);
    /* With 64-bit lengths */
    if ((uint64_t)SIZE_MAX > MAX_LEN) {
        assert(ascon_aead_encrypt(st, buf, buf, SIZE_MAX) == ERR_MAX_DATA);
        assert(ascon_aead_update_ad(st, buf, SIZE_MAX) == ERR_MAX_DATA);
    }

    st->total_len = MAX_LEN - 5;
    assert(ascon_aead_update_ad(st, buf, 6) == ERR_MAX_DATA);
    assert(ascon_aead_update_ad(st, buf, 2) == 0);
    assert(ascon_aead_encrypt(st, buf, out, 4) == ERR_MAX_DATA);
    assert(ascon_aead_encrypt(st, buf, out, 3) == 0);
    assert(ascon_aead_encrypt(st, buf, out, 1) == ERR_MAX_DATA);
    assert(ascon_aead_encrypt(st, buf, out, 0) == 0);
    assert(ascon_aead_digest(st, tag, 16) == 0);
    assert(ascon_aead_destroy(st) == 0);

    /* The rejected data was not processed */
    assert(ascon_aead_init(key, 16, nonce, 16, &ref) == 0);
    assert(ascon_aead_update_ad(ref, buf, 2) == 0);
    assert(ascon_aead_encrypt(ref, buf, out, 3) == 0);
    assert(ascon_aead_digest(ref, tag_ref, 16) == 0);
    assert(ascon_aead_destroy(ref) == 0);
    assert(memcmp(tag, tag_ref, 16) == 0);
}

static void test_hash_errors(void)
{
    ascon_hash_state *st;
    uint8_t z[257] = { 0 }, buf[32];
    unsigned v;

    assert(ascon_hash_init(NULL, ASCON_XOF128, z, 0) == ERR_NULL);
    assert(ascon_hash_init(&st, ASCON_XOF128, NULL, 0) == ERR_NULL);
    for (v = 0; v < 8; v++)
        if (v < ASCON_HASH256 || v > ASCON_CXOF128)
            assert(ascon_hash_init(&st, v, z, 0) == ERR_VALUE);
    assert(ascon_hash_init(&st, ASCON_HASH256, z, 1) == ERR_VALUE);
    assert(ascon_hash_init(&st, ASCON_XOF128, z, 1) == ERR_VALUE);
    assert(ascon_hash_init(&st, ASCON_CXOF128, z, 257) == ERR_MAX_DATA);
    assert(ascon_hash_init(&st, ASCON_CXOF128, z, 256) == 0);
    assert(ascon_hash_destroy(st) == 0);
    assert(ascon_hash_destroy(NULL) == ERR_NULL);

    assert(ascon_hash_init(&st, ASCON_XOF128, z, 0) == 0);
    assert(ascon_hash_update(NULL, buf, 1) == ERR_NULL);
    assert(ascon_hash_update(st, NULL, 1) == ERR_NULL);
    assert(ascon_hash_squeeze(NULL, buf, 1) == ERR_NULL);
    assert(ascon_hash_squeeze(st, NULL, 1) == ERR_NULL);
    assert(ascon_hash_digest(NULL, buf, 1) == ERR_NULL);
    assert(ascon_hash_digest(st, NULL, 1) == ERR_NULL);
    assert(ascon_hash_copy(NULL, st) == ERR_NULL);
    assert(ascon_hash_copy(st, NULL) == ERR_NULL);
    assert(ascon_hash256_oneshot(NULL, 0, buf) == ERR_NULL);
    assert(ascon_hash256_oneshot(buf, 0, NULL) == ERR_NULL);

    /* No input and no digest() after the first output */
    assert(ascon_hash_squeeze(st, buf, 1) == 0);
    assert(ascon_hash_update(st, buf, 1) == ERR_STATE);
    assert(ascon_hash_digest(st, buf, 32) == ERR_STATE);
    assert(ascon_hash_squeeze(st, buf, 1) == 0);
    assert(ascon_hash_destroy(st) == 0);
}

/*
 * A position out of range (as two threads could leave with the same object)
 * gives wrong results, but no access outside the state (checked by ASan).
 */
static void test_invalid_position(void)
{
    ascon_aead_state *st;
    ascon_hash_state *hst;
    uint8_t key[16] = { 0 }, nonce[16] = { 0 }, buf[64] = { 0 }, tag[16];
    unsigned pos;

    for (pos = 0; pos < 70; pos += 3) {
        assert(ascon_aead_init(key, 16, nonce, 16, &st) == 0);
        st->pos = pos;
        assert(ascon_aead_update_ad(st, buf, 5) == 0);
        st->pos = pos;
        assert(ascon_aead_encrypt(st, buf, buf, 21) == 0);
        st->pos = pos;
        assert(ascon_aead_digest(st, tag, 16) == 0);
        assert(ascon_aead_destroy(st) == 0);

        assert(ascon_hash_init(&hst, ASCON_XOF128, key, 0) == 0);
        hst->pos = pos;
        assert(ascon_hash_update(hst, buf, 13) == 0);
        hst->pos = pos;
        assert(ascon_hash_digest(hst, buf, 20) == 0);
        hst->pos = pos;
        assert(ascon_hash_squeeze(hst, buf, 21) == 0);
        hst->pos = pos;
        assert(ascon_hash_squeeze(hst, buf, 21) == 0);
        assert(ascon_hash_destroy(hst) == 0);
    }
}

/* A phase that is not valid (a corrupted state) is refused, as after the tag */
static void test_invalid_phase(void)
{
    ascon_aead_state *st;
    uint8_t key[16] = { 0 }, nonce[16] = { 0 }, buf[16] = { 0 }, tag[16];

    assert(ascon_aead_init(key, 16, nonce, 16, &st) == 0);
    st->phase = (enum Phase)(DONE + 1);
    assert(ascon_aead_update_ad(st, buf, 1) == ERR_STATE);
    assert(ascon_aead_encrypt(st, buf, buf, 1) == ERR_STATE);
    assert(ascon_aead_decrypt(st, buf, buf, 1) == ERR_STATE);
    assert(ascon_aead_digest(st, tag, 16) == ERR_STATE);
    assert(ascon_aead_destroy(st) == 0);
}

int main(void)
{
    test_sbox();
    test_permutations();
    test_precomputed();
    test_kat();
    test_nonce_masking();
    test_aead_pieces();
    test_hash_pieces();
    test_hash_digest_copy();
    test_aead_errors();
    test_aead_max_len();
    test_hash_errors();
    test_invalid_position();
    test_invalid_phase();
    printf("Ascon: all tests passed\n");
    return 0;
}
