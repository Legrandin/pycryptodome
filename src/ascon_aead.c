/*
 * SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Ascon-AEAD128 (NIST SP 800-232, Section 4), with the nonce-masking option
 * (Section 4.2.2) when the key is 32 bytes long.
 *
 * The associated data and the message can be passed in pieces of any length.
 * The bytes of an incomplete block are XORed into the state as they come,
 * and the permutation is applied as soon as a block is complete: this is
 * correct because a (padded, possibly empty) last block always follows.
 */

#include <stdlib.h>
#include <string.h>
#include "errors.h"
#include "ascon.h"

FAKE_INIT(raw_ascon)

#define AEAD_RATE   16
#define IV_AEAD128  0x00001000808c0001ULL

/* R6: at most 2^54 bytes for a key, including the nonce (16 bytes) */
#define MAX_LEN     ((((uint64_t)1) << 54) - 16)

enum Phase { ASSOCIATED_DATA, MESSAGE, DONE };

typedef struct {
    uint64_t S[5];
    uint64_t K[2];
    enum Phase phase;
    unsigned pos;           /* The bytes in the current block, 0..15 */
    uint64_t ad_len;
    uint64_t total_len;     /* The associated data and the message */
} ascon_aead_state;

EXPORT_SYM int ascon_aead_init(const uint8_t *key, size_t key_len,
                               const uint8_t *nonce, size_t nonce_len,
                               ascon_aead_state **pState)
{
    ascon_aead_state *st;
    uint8_t n[16];
    unsigned i;

    if (NULL == key || NULL == nonce || NULL == pState)
        return ERR_NULL;
    if (key_len != 16 && key_len != 32)
        return ERR_KEY_SIZE;
    if (nonce_len != 16)
        return ERR_NONCE_SIZE;

    *pState = st = (ascon_aead_state*)calloc(1, sizeof(ascon_aead_state));
    if (NULL == st)
        return ERR_MEMORY;

    /* Nonce masking (4.2.2): the nonce is XORed with the second half of the key */
    memcpy(n, nonce, 16);
    if (key_len == 32)
        for (i = 0; i < 16; i++)
            n[i] ^= key[16 + i];

    st->K[0] = LOAD_U64_LITTLE(key);
    st->K[1] = LOAD_U64_LITTLE(key + 8);

    /* S <- IV || K || N; S <- Ascon-p[12](S); S <- S ^ (0^192 || K) */
    st->S[0] = IV_AEAD128;
    st->S[1] = st->K[0];
    st->S[2] = st->K[1];
    st->S[3] = LOAD_U64_LITTLE(n);
    st->S[4] = LOAD_U64_LITTLE(n + 8);
    ascon_p12(st->S);
    st->S[3] ^= st->K[0];
    st->S[4] ^= st->K[1];

    st->phase = ASSOCIATED_DATA;
    ascon_wipe(n, sizeof n);
    return 0;
}

EXPORT_SYM int ascon_aead_destroy(ascon_aead_state *st)
{
    if (NULL == st)
        return ERR_NULL;
    ascon_wipe(st, sizeof(ascon_aead_state));
    free(st);
    return 0;
}

static int add_length(ascon_aead_state *st, size_t len)
{
    if ((uint64_t)len > MAX_LEN - st->total_len)
        return ERR_MAX_DATA;
    st->total_len += len;
    return 0;
}

/*
 * The current position in the block is read once, and kept in a local variable
 * that is always valid (0..15): even if the same object is (wrongly) used
 * by several threads at once, no access goes outside the state.
 */
static inline unsigned aead_pos(const ascon_aead_state *st)
{
    return st->pos % AEAD_RATE;
}

/* Absorb a piece of associated data */
EXPORT_SYM int ascon_aead_update_ad(ascon_aead_state *st, const uint8_t *in, size_t len)
{
    unsigned pos;
    int res;

    if (NULL == st || NULL == in)
        return ERR_NULL;
    if (st->phase != ASSOCIATED_DATA)
        return ERR_STATE;
    res = add_length(st, len);
    if (res)
        return res;
    st->ad_len += len;
    pos = aead_pos(st);

    /* Complete the current block */
    while (pos > 0 && len > 0) {
        ascon_xor_byte(st->S, pos++, *in++);
        len--;
        if (pos == AEAD_RATE) {
            ascon_p8(st->S);
            pos = 0;
        }
    }

    /* Whole blocks */
    if (len >= AEAD_RATE) {
        ASCON_LOAD_STATE(st->S);
        while (len >= AEAD_RATE) {
            x0 ^= LOAD_U64_LITTLE(in);
            x1 ^= LOAD_U64_LITTLE(in + 8);
            ASCON_P8_ROUNDS();
            in += AEAD_RATE;
            len -= AEAD_RATE;
        }
        ASCON_STORE_STATE(st->S);
    }

    /* The start of the next block */
    while (len > 0) {
        ascon_xor_byte(st->S, pos++, *in++);
        len--;
    }

    st->pos = pos;
    return 0;
}

/* End of the associated data: last padded block (if any) and domain separation */
static void start_message(ascon_aead_state *st)
{
    if (st->phase != ASSOCIATED_DATA)
        return;
    if (st->ad_len > 0) {
        ascon_xor_byte(st->S, aead_pos(st), 0x01);
        ascon_p8(st->S);
    }
    st->S[4] ^= 0x8000000000000000ULL;
    st->pos = 0;
    st->phase = MESSAGE;
}

/* Encrypt or decrypt one byte at position pos of the current block */
static inline uint8_t crypt_byte(uint64_t S[5], unsigned pos, uint8_t x, int encrypt)
{
    uint8_t s;

    s = ascon_get_byte(S, pos);
    /* The state byte becomes the ciphertext byte */
    ascon_xor_byte(S, pos, encrypt ? x : (uint8_t)(s ^ x));
    return s ^ x;
}

/*
 * Encrypt or decrypt: the ciphertext replaces the first 16 bytes of the state,
 * and the plaintext is the XOR of the state with the ciphertext.
 * The input and the output can be the same buffer.
 */
static int ascon_crypt(ascon_aead_state *st, const uint8_t *in, uint8_t *out, size_t len, int encrypt)
{
    unsigned pos;
    int res;

    if (NULL == st || NULL == in || NULL == out)
        return ERR_NULL;
    if (st->phase != ASSOCIATED_DATA && st->phase != MESSAGE)
        return ERR_STATE;
    res = add_length(st, len);
    if (res)
        return res;
    start_message(st);
    pos = aead_pos(st);

    /* Complete the current block */
    while (pos > 0 && len > 0) {
        *out++ = crypt_byte(st->S, pos++, *in++, encrypt);
        len--;
        if (pos == AEAD_RATE) {
            ascon_p8(st->S);
            pos = 0;
        }
    }

    /* Whole blocks */
    if (len >= AEAD_RATE) {
        ASCON_LOAD_STATE(st->S);
        while (len >= AEAD_RATE) {
            uint64_t i0, i1;

            i0 = LOAD_U64_LITTLE(in);
            i1 = LOAD_U64_LITTLE(in + 8);
            if (encrypt) {
                x0 ^= i0;
                x1 ^= i1;
                STORE_U64_LITTLE(out, x0);
                STORE_U64_LITTLE(out + 8, x1);
            } else {
                uint64_t p0, p1;

                p0 = x0 ^ i0;
                p1 = x1 ^ i1;
                STORE_U64_LITTLE(out, p0);
                STORE_U64_LITTLE(out + 8, p1);
                x0 = i0;
                x1 = i1;
            }
            ASCON_P8_ROUNDS();
            in += AEAD_RATE;
            out += AEAD_RATE;
            len -= AEAD_RATE;
        }
        ASCON_STORE_STATE(st->S);
    }

    /* The start of the next block */
    while (len > 0) {
        *out++ = crypt_byte(st->S, pos++, *in++, encrypt);
        len--;
    }

    st->pos = pos;
    return 0;
}

EXPORT_SYM int ascon_aead_encrypt(ascon_aead_state *st, const uint8_t *in, uint8_t *out, size_t len)
{
    return ascon_crypt(st, in, out, len, 1);
}

EXPORT_SYM int ascon_aead_decrypt(ascon_aead_state *st, const uint8_t *in, uint8_t *out, size_t len)
{
    return ascon_crypt(st, in, out, len, 0);
}

/* Finalization: the tag, truncated to tag_len bytes (1..16) */
EXPORT_SYM int ascon_aead_digest(ascon_aead_state *st, uint8_t *tag, size_t tag_len)
{
    uint8_t t[16];
    uint64_t t0, t1;

    if (NULL == st || NULL == tag)
        return ERR_NULL;
    if (tag_len == 0 || tag_len > 16)
        return ERR_TAG_SIZE;
    if (st->phase != ASSOCIATED_DATA && st->phase != MESSAGE)
        return ERR_STATE;
    start_message(st);

    /* The last (padded) message block */
    ascon_xor_byte(st->S, aead_pos(st), 0x01);

    /* S <- Ascon-p[12](S ^ (0^128 || K || 0^64)); T <- S[192:319] ^ K */
    st->S[2] ^= st->K[0];
    st->S[3] ^= st->K[1];
    ascon_p12(st->S);
    t0 = st->S[3] ^ st->K[0];
    t1 = st->S[4] ^ st->K[1];
    STORE_U64_LITTLE(t, t0);
    STORE_U64_LITTLE(t + 8, t1);
    memcpy(tag, t, tag_len);

    /* The state is not needed anymore */
    ascon_wipe(t, sizeof t);
    ascon_wipe(st->S, sizeof st->S);
    ascon_wipe(st->K, sizeof st->K);
    st->phase = DONE;
    return 0;
}
