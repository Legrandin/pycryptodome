#
# SecretSharing.py : distribute a secret amongst a group of participants
#
# SPDX-FileCopyrightText: 2014 Legrandin <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

from __future__ import annotations

from typing import Optional, Union

from Crypto.Random import get_random_bytes as rng
from Crypto.Util import number
from Crypto.Util.number import bytes_to_long, long_to_bytes


def _mult_gf2(f1: int, f2: int) -> int:
    """Multiply two polynomials in GF(2).

    Not constant time: only use with public values (e.g. derived from the share indices).
    """

    # Ensure f2 is the smallest
    if f2 > f1:
        f1, f2 = f2, f1
    z = 0
    while f2:
        if f2 & 1:
            z ^= f1
        f1 <<= 1
        f2 >>= 1
    return z


def _div_gf2(a: int, b: int) -> tuple[int, int]:
    """
    Compute division of polynomials over GF(2).
    Given a and b, it finds two polynomials q and r such that:

    a = b*q + r with deg(r)<deg(b)

    Not constant time: only use with public values (e.g. derived from the share indices).
    """

    if a < b:
        return 0, a

    deg = number.size
    q = 0
    r = a
    d = deg(b)
    while deg(r) >= d:
        s = 1 << (deg(r) - d)
        q ^= s
        r ^= _mult_gf2(b, s)
    return (q, r)


# The irreducible polynomials defining the fields GF(2^128) and GF(2^256),
# indexed by the size in bytes of their elements.
# They are the same as in the ssss utility.
_IRR_POLY = {
    16: 2**128 + 2**7 + 2**2 + 2 + 1,  # Same as AES-GCM
    32: 2**256 + 2**10 + 2**5 + 2**2 + 1,
}


class _Element:
    """Element of the field GF(2^128) or GF(2^256)"""

    def __init__(self, encoded_value: Union[int, bytes], size: int = 16) -> None:
        """Initialize the element to a certain value.

        The value passed as parameter is internally encoded as
        an integer of ``8*size`` bits, where each bit represents a polynomial
        coefficient. The LSB is the constant coefficient.

        ``size`` is the length in bytes of the encoded element:
        16 for GF(2^128), 32 for GF(2^256).
        """

        if size not in _IRR_POLY:
            raise ValueError("The size of the field element must be 16 or 32 bytes")
        self._size = size
        self.irr_poly: int = _IRR_POLY[size]

        if isinstance(encoded_value, int):
            self._value = encoded_value
        elif len(encoded_value) == size:
            self._value = bytes_to_long(encoded_value)
        else:
            raise ValueError("The encoded value must be an integer or a %d byte string" % size)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _Element):
            return NotImplemented
        return self._value == other._value

    def __int__(self) -> int:
        """Return the field element, encoded as an integer."""
        return self._value

    def encode(self) -> bytes:
        """Return the field element, encoded as a byte string (16 or 32 bytes)."""
        return long_to_bytes(self._value, self._size)

    def _check_field(self, other: _Element) -> None:
        if self._size != other._size:
            raise ValueError("The field elements belong to different fields")

    def __mul__(self, factor: _Element) -> _Element:
        """Multiply two field elements.

        The time depends on the bit length of ``factor``, which must be
        a public value (such as an index). ``self`` can be secret.
        """

        self._check_field(factor)
        f1 = self._value
        f2 = factor._value

        if self.irr_poly in (f1, f2):
            return _Element(0, self._size)

        bits = 8 * self._size
        mask1 = 2**bits
        v, z = f1, 0
        while f2:
            # if f2 ^ 1: z ^= v
            mask2 = int(bin(f2 & 1)[2:] * bits, base=2)
            z = (mask2 & (z ^ v)) | ((mask1 - mask2 - 1) & z)
            v <<= 1
            # if v & mask1: v ^= self.irr_poly
            mask3 = int(bin((v >> bits) & 1)[2:] * bits, base=2)
            v = (mask3 & (v ^ self.irr_poly)) | ((mask1 - mask3 - 1) & v)
            f2 >>= 1
        return _Element(z, self._size)

    def __add__(self, term: _Element) -> _Element:
        self._check_field(term)
        return _Element(self._value ^ term._value, self._size)

    def inverse(self) -> _Element:
        """Return the inverse of this element in the field.

        Not constant time: only use with public values (e.g. derived from the share indices).
        """

        # We use the Extended GCD algorithm
        # http://en.wikipedia.org/wiki/Polynomial_greatest_common_divisor

        if self._value == 0:
            raise ValueError("Inversion of zero")

        r0, r1 = self._value, self.irr_poly
        s0, s1 = 1, 0
        while r1 > 0:
            q = _div_gf2(r0, r1)[0]
            r0, r1 = r1, r0 ^ _mult_gf2(q, r1)
            s0, s1 = s1, s0 ^ _mult_gf2(q, s1)
        return _Element(s0, self._size)

    def __pow__(self, exponent: int) -> _Element:
        result = _Element(self._value, self._size)
        for _ in range(exponent - 1):
            result = result * self
        return result


class Shamir:
    """Shamir's secret sharing scheme.

    A secret is split into ``n`` shares, and it is sufficient to collect
    ``k`` of them to reconstruct the secret.
    """

    @staticmethod
    def split(k: int, n: int, secret: bytes, ssss: Optional[bool] = False) -> list[tuple[int, bytes]]:
        """Split a secret into ``n`` shares.

        The secret can be reconstructed later using just ``k`` shares
        out of the original ``n``.
        Each share must be kept confidential to the person it was
        assigned to.

        Each share is associated to an index (starting from 1).

        Args:
          k (integer):
            The number of shares needed to reconstruct the secret.
          n (integer):
            The number of shares to create (at least ``k``).
          secret (byte string):
            A byte string of 16 bytes (e.g. an AES 128 key)
            or 32 bytes (e.g. an AES 256 key).
          ssss (bool):
            If ``True``, the shares can be used with the ``ssss`` utility
            (without using the "diffusion layer").
            Default: ``False``.

        Return (tuples):
            ``n`` tuples, one per participant.
            A tuple contains two items:

            1. the unique index (an integer)
            2. the share (as long as the secret: 16 or 32 bytes)
        """

        size = len(secret)
        if size not in _IRR_POLY:
            raise ValueError("The secret must be 16 or 32 bytes long")
        if not 1 <= k <= n:
            raise ValueError("k and n must satisfy 1 <= k <= n")

        #
        # We create a polynomial with random coefficients
        # in GF(2^128) or GF(2^256), depending on the size of the secret:
        #
        # p(x) = c_0 + \sum_{i=1}^{k-1} c_i * x^i
        #
        # c_0 is the secret.
        #

        coeffs = [_Element(rng(size), size) for i in range(k - 1)]
        coeffs.append(_Element(secret, size))

        # Each share is y_i = p(x_i) where x_i
        # is the index assigned to the share.

        def make_share(user, coeffs, ssss):
            idx = _Element(user, size)

            # Horner's method
            share = _Element(0, size)
            for coeff in coeffs:
                share = share * idx + coeff

            # The ssss utility actually uses:
            #
            # p(x) = c_0 + \sum_{i=1}^{k-1} c_i * x^i + x^k
            #
            if ssss:
                share += _Element(user, size) ** len(coeffs)

            return share.encode()

        return [(i, make_share(i, coeffs, ssss)) for i in range(1, n + 1)]

    @staticmethod
    def combine(shares: list[tuple[int, bytes]], ssss: Optional[bool] = False) -> bytes:
        """Recombine a secret, if enough shares are presented.

        Args:
          shares (tuples):
            The *k* tuples, each containing the index (an integer) and
            the share (a byte string, 16 or 32 bytes long) that were assigned to
            a participant. All shares must have the same length.

            .. note::

                Pass exactly as many share as they are required,
                and no more.

          ssss (bool):
            If ``True``, the shares were produced by the ``ssss`` utility
            (without using the "diffusion layer").
            Default: ``False``.

        Return:
            The original secret, as a byte string (as long as the shares).
        """

        #
        # Given k points (x,y), the interpolation polynomial of degree k-1 is:
        #
        # L(x) = \sum_{j=0}^{k-1} y_i * l_j(x)
        #
        # where:
        #
        # l_j(x) = \prod_{ \overset{0 \le m \le k-1}{m \ne j} }
        #          \frac{x - x_m}{x_j - x_m}
        #
        # However, in this case we are purely interested in the constant
        # coefficient of L(x).
        #

        k = len(shares)
        size = len(shares[0][1])
        if size not in _IRR_POLY:
            raise ValueError("The shares must be 16 or 32 bytes long")

        gf_shares: list[tuple[_Element, _Element]] = []
        for x in shares:
            if len(x[1]) != size:
                raise ValueError("The shares must all have the same length")
            if not 0 < x[0] < (1 << (8 * size)):
                raise ValueError("Invalid share index")
            idx = _Element(x[0], size)
            value = _Element(x[1], size)
            if any(y[0] == idx for y in gf_shares):
                raise ValueError("Duplicate share")
            if ssss:
                value += idx**k
            gf_shares.append((idx, value))

        result = _Element(0, size)
        for j in range(k):
            x_j, y_j = gf_shares[j]

            numerator = _Element(1, size)
            denominator = _Element(1, size)

            for m in range(k):
                x_m = gf_shares[m][0]
                if m != j:
                    numerator *= x_m
                    denominator *= x_j + x_m
            # numerator and denominator only depend on the (public) indices
            result += y_j * numerator * denominator.inverse()

        return result.encode()
