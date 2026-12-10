/*
 * SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * The Ascon permutations Ascon-p[12] and Ascon-p[8] (NIST SP 800-232, Section 3),
 * shared by ascon_aead.c and ascon_hash.c.
 *
 * The state is five 64-bit words S0..S4. Byte strings map to the words
 * in little-endian order (Appendix A): the first 8 bytes of the state
 * are S0, from its least significant byte.
 */

#ifndef ASCON_H
#define ASCON_H

#include "common.h"
#include "endianess.h"

/* Rotation to the right; compilers turn it into one instruction */
#define ASCON_ROR(x, n)     (((x) >> (n)) | ((x) << (64 - (n))))

/*
 * The layers of a round, on the words x0..x4 (local variables, so that they
 * stay in registers).
 *
 * Substitution layer pS: the 5-bit S-box on the 64 columns at once
 * (x0 is the most significant bit of the S-box input), bitsliced
 * as in the reference implementation.
 */
#define ASCON_SBOX() do {                                       \
        uint64_t t0, t1, t2, t3, t4;                            \
        x0 ^= x4;                                               \
        x4 ^= x3;                                               \
        x2 ^= x1;                                               \
        t0 = x0 ^ (~x1 & x2);                                   \
        t1 = x1 ^ (~x2 & x3);                                   \
        t2 = x2 ^ (~x3 & x4);                                   \
        t3 = x3 ^ (~x4 & x0);                                   \
        t4 = x4 ^ (~x0 & x1);                                   \
        x1 = t1 ^ t0;                                           \
        x0 = t0 ^ t4;                                           \
        x3 = t3 ^ t2;                                           \
        x2 = ~t2;                                               \
        x4 = t4;                                                \
    } while (0)

/* Linear diffusion layer pL */
#define ASCON_LINEAR() do {                                     \
        x0 ^= ASCON_ROR(x0, 19) ^ ASCON_ROR(x0, 28);            \
        x1 ^= ASCON_ROR(x1, 61) ^ ASCON_ROR(x1, 39);            \
        x2 ^= ASCON_ROR(x2, 1) ^ ASCON_ROR(x2, 6);              \
        x3 ^= ASCON_ROR(x3, 10) ^ ASCON_ROR(x3, 17);            \
        x4 ^= ASCON_ROR(x4, 7) ^ ASCON_ROR(x4, 41);             \
    } while (0)

/* One round: constant addition pC (round constant c), pS and pL */
#define ASCON_ROUND(c) do {                                     \
        x2 ^= (c);                                              \
        ASCON_SBOX();                                           \
        ASCON_LINEAR();                                         \
    } while (0)

#define ASCON_LOAD_STATE(S) \
    uint64_t x0 = (S)[0], x1 = (S)[1], x2 = (S)[2], x3 = (S)[3], x4 = (S)[4]

#define ASCON_STORE_STATE(S) do {                               \
        (S)[0] = x0; (S)[1] = x1; (S)[2] = x2; (S)[3] = x3; (S)[4] = x4; \
    } while (0)

/*
 * The rounds of Ascon-p[8] and Ascon-p[12], on the words x0..x4:
 * the round constants const8..const15 and const4..const15 (Table 5).
 * The rounds are written out, so that the state stays in registers.
 */
#define ASCON_P8_ROUNDS() do {                                  \
        ASCON_ROUND(0xb4);                                      \
        ASCON_ROUND(0xa5);                                      \
        ASCON_ROUND(0x96);                                      \
        ASCON_ROUND(0x87);                                      \
        ASCON_ROUND(0x78);                                      \
        ASCON_ROUND(0x69);                                      \
        ASCON_ROUND(0x5a);                                      \
        ASCON_ROUND(0x4b);                                      \
    } while (0)

#define ASCON_P12_ROUNDS() do {                                 \
        ASCON_ROUND(0xf0);                                      \
        ASCON_ROUND(0xe1);                                      \
        ASCON_ROUND(0xd2);                                      \
        ASCON_ROUND(0xc3);                                      \
        ASCON_P8_ROUNDS();                                      \
    } while (0)

/* Ascon-p[8] */
static inline void ascon_p8(uint64_t S[5])
{
    ASCON_LOAD_STATE(S);
    ASCON_P8_ROUNDS();
    ASCON_STORE_STATE(S);
}

/* Ascon-p[12] */
static inline void ascon_p12(uint64_t S[5])
{
    ASCON_LOAD_STATE(S);
    ASCON_P12_ROUNDS();
    ASCON_STORE_STATE(S);
}

/*
 * Byte i (0..39) of the state, and XOR of a byte into it:
 * for the bytes of an incomplete block.
 */
static inline uint8_t ascon_get_byte(const uint64_t S[5], unsigned i)
{
    return (uint8_t)(S[i / 8] >> (8 * (i % 8)));
}

static inline void ascon_xor_byte(uint64_t S[5], unsigned i, uint8_t b)
{
    S[i / 8] ^= (uint64_t)b << (8 * (i % 8));
}

static inline void ascon_wipe(void *p, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t*)p;

    while (len--)
        *v++ = 0;
}

#endif
