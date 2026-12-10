/*
 * SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 (NIST SP 800-232, Section 5).
 *
 * The three functions are the same sponge (rate 64 bits, Ascon-p[12]),
 * with a different initial state. The initial states are precomputed
 * (Appendix A.3, Table 12).
 *
 * The message can be passed in pieces of any length. The bytes of an
 * incomplete block are XORed into the state as they come, and the permutation
 * is applied as soon as a block is complete: this is correct because
 * a (padded, possibly empty) last block always follows.
 */

#include <stdlib.h>
#include <string.h>
#include "errors.h"
#include "ascon.h"

FAKE_INIT(ascon)

#define HASH_RATE   8

/* The variants: the identifiers v of the initial values (Appendix B) */
enum AsconHashVariant { ASCON_HASH256 = 2, ASCON_XOF128 = 3, ASCON_CXOF128 = 4 };

/* Maximum length of the customization string of Ascon-CXOF128 (2048 bits) */
#define MAX_CUSTOM_LEN  256

/* The state after the initialization: S <- Ascon-p[12](IV || 0^256) (Table 12) */
static const uint64_t init_hash256[5] = {
    0x9b1e5494e934d681ULL, 0x4bc3a01e333751d2ULL, 0xae65396c6b34b81aULL,
    0x3c7fd4a4d56a4db3ULL, 0x1a5c464906c5976dULL
};

static const uint64_t init_xof128[5] = {
    0xda82ce768d9447ebULL, 0xcc7ce6c75f1ef969ULL, 0xe7508fd780085631ULL,
    0x0ee0ea53416b58ccULL, 0xe0547524db6f0bdeULL
};

static const uint64_t init_cxof128[5] = {
    0x675527c2a0e8de03ULL, 0x43d12d7dc0377bbcULL, 0xe9901dec426e81b5ULL,
    0x2ab14907720780b6ULL, 0x8f3f1d02d432bc46ULL
};

typedef struct {
    uint64_t S[5];
    unsigned pos;           /* The bytes in the current block, 0..7 */
    int squeezing;
} ascon_hash_state;

/*
 * The current position in the block is read once, and kept in a local variable
 * that is always valid (0..7): even if the same object is (wrongly) used
 * by several threads at once, no access goes outside the state.
 */
static inline unsigned hash_pos(const ascon_hash_state *st)
{
    return st->pos % HASH_RATE;
}

static void absorb(ascon_hash_state *st, const uint8_t *in, size_t len)
{
    unsigned pos = hash_pos(st);

    /* Complete the current block */
    while (pos > 0 && len > 0) {
        ascon_xor_byte(st->S, pos++, *in++);
        len--;
        if (pos == HASH_RATE) {
            ascon_p12(st->S);
            pos = 0;
        }
    }

    /* Whole blocks */
    if (len >= HASH_RATE) {
        ASCON_LOAD_STATE(st->S);
        while (len >= HASH_RATE) {
            x0 ^= LOAD_U64_LITTLE(in);
            ASCON_P12_ROUNDS();
            in += HASH_RATE;
            len -= HASH_RATE;
        }
        ASCON_STORE_STATE(st->S);
    }

    /* The start of the next block */
    while (len > 0) {
        ascon_xor_byte(st->S, pos++, *in++);
        len--;
    }

    st->pos = pos;
}

/*
 * Pad the last block (possibly empty) and apply the permutation:
 * for the customization string of Ascon-CXOF128 (the message is padded in squeeze)
 */
static void pad(ascon_hash_state *st)
{
    ascon_xor_byte(st->S, hash_pos(st), 0x01);
    ascon_p12(st->S);
    st->pos = 0;
}

static void squeeze(ascon_hash_state *st, uint8_t *out, size_t len)
{
    unsigned pos = hash_pos(st);

    if (!st->squeezing) {
        /* Pad the last block: its permutation is the first one below */
        ascon_xor_byte(st->S, pos, 0x01);
        st->squeezing = 1;
        pos = 0;
    }

    /*
     * Each block of output starts with the permutation (pos == 0), which is
     * applied only when its output is requested
     */
    while (len > 0) {
        if (pos == 0) {
            ascon_p12(st->S);
            if (len >= HASH_RATE) {
                STORE_U64_LITTLE(out, st->S[0]);
                out += HASH_RATE;
                len -= HASH_RATE;
                continue;
            }
        }
        *out++ = ascon_get_byte(st->S, pos);
        pos = (pos + 1) % HASH_RATE;
        len--;
    }

    st->pos = pos;
}

/*
 * Create the state of a variant. For Ascon-CXOF128, also absorb the customization
 * string (custom, at most 256 bytes, can be empty); for the other variants,
 * it must be empty.
 */
EXPORT_SYM int ascon_hash_init(ascon_hash_state **pState, unsigned variant,
                               const uint8_t *custom, size_t custom_len)
{
    ascon_hash_state *st;
    const uint64_t *init;

    if (NULL == pState || NULL == custom)
        return ERR_NULL;

    switch (variant) {
    case ASCON_HASH256:
        init = init_hash256;
        break;
    case ASCON_XOF128:
        init = init_xof128;
        break;
    case ASCON_CXOF128:
        init = init_cxof128;
        break;
    default:
        return ERR_VALUE;
    }
    if (variant != ASCON_CXOF128 && custom_len > 0)
        return ERR_VALUE;
    if (custom_len > MAX_CUSTOM_LEN)
        return ERR_MAX_DATA;

    *pState = st = (ascon_hash_state*)calloc(1, sizeof(ascon_hash_state));
    if (NULL == st)
        return ERR_MEMORY;
    memcpy(st->S, init, sizeof st->S);

    if (variant == ASCON_CXOF128) {
        /* Z0 = int64(|Z|), then Z, padded separately from the message */
        st->S[0] ^= (uint64_t)custom_len * 8;
        ascon_p12(st->S);
        absorb(st, custom, custom_len);
        pad(st);
    }
    return 0;
}

EXPORT_SYM int ascon_hash_destroy(ascon_hash_state *st)
{
    if (NULL == st)
        return ERR_NULL;
    ascon_wipe(st, sizeof(ascon_hash_state));
    free(st);
    return 0;
}

EXPORT_SYM int ascon_hash_update(ascon_hash_state *st, const uint8_t *in, size_t len)
{
    if (NULL == st || NULL == in)
        return ERR_NULL;
    if (st->squeezing)
        return ERR_STATE;
    absorb(st, in, len);
    return 0;
}

/* The next piece of output (XOFs); the message cannot be extended anymore */
EXPORT_SYM int ascon_hash_squeeze(ascon_hash_state *st, uint8_t *out, size_t len)
{
    if (NULL == st || NULL == out)
        return ERR_NULL;
    squeeze(st, out, len);
    return 0;
}

/*
 * The first len bytes of output (Ascon-Hash256: 32 bytes), computed
 * on a copy: the state is unchanged, so the digest can be computed again
 * (more data could also be absorbed). Not allowed after the first squeeze.
 */
EXPORT_SYM int ascon_hash_digest(const ascon_hash_state *st, uint8_t *out, size_t len)
{
    ascon_hash_state tmp;

    if (NULL == st || NULL == out)
        return ERR_NULL;
    if (st->squeezing)
        return ERR_STATE;
    tmp = *st;
    squeeze(&tmp, out, len);
    ascon_wipe(&tmp, sizeof tmp);
    return 0;
}

EXPORT_SYM int ascon_hash_copy(const ascon_hash_state *src, ascon_hash_state *dst)
{
    if (NULL == src || NULL == dst)
        return ERR_NULL;
    *dst = *src;
    return 0;
}

/* Ascon-Hash256 of a whole message, in one go */
EXPORT_SYM int ascon_hash256_oneshot(const uint8_t *in, size_t len, uint8_t *out)
{
    ascon_hash_state st;

    if (NULL == in || NULL == out)
        return ERR_NULL;
    memcpy(st.S, init_hash256, sizeof st.S);
    st.pos = 0;
    st.squeezing = 0;
    absorb(&st, in, len);
    squeeze(&st, out, 32);
    ascon_wipe(&st, sizeof st);
    return 0;
}
