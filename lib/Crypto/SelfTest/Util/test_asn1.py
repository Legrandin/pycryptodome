#
#  SelfTest/Util/test_asn.py: Self-test for the Crypto.Util.asn1 module
#
# SPDX-FileCopyrightText: 2014 Legrandin <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Self-tests for Crypto.Util.asn1"""

import doctest
import random
from typing import TYPE_CHECKING, Any

import pytest

from Crypto.Util.asn1 import (
    ContextTag,
    DerBitString,
    DerBoolean,
    DerInteger,
    DerNull,
    DerObject,
    DerObjectId,
    DerOctetString,
    DerSequence,
    DerSetOf,
)

if TYPE_CHECKING:
    from typing_extensions import assert_type


class TestDerObject:
    def testObjInit1(self):
        # Fail with invalid tag format (must be 1 byte)
        with pytest.raises(ValueError):
            DerObject(b"\x00\x99")
        # Fail with invalid implicit tag (must be <0x1F)
        with pytest.raises(ValueError):
            DerObject(0x1F)

    # ------

    def testObjEncode1(self):
        # No payload
        der = DerObject(b"\x02")
        assert der.encode() == b"\x02\x00"
        # Small payload (primitive)
        der.payload = b"\x45"
        assert der.encode() == b"\x02\x01\x45"
        # Invariant
        assert der.encode() == b"\x02\x01\x45"
        # Initialize with numerical tag
        der = DerObject(0x04)
        der.payload = b"\x45"
        assert der.encode() == b"\x04\x01\x45"
        # Initialize with constructed type
        der = DerObject(b"\x10", constructed=True)
        assert der.encode() == b"\x30\x00"

    def testObjEncode2(self):
        # Initialize with payload
        der = DerObject(0x03, b"\x12\x12")
        assert der.encode() == b"\x03\x02\x12\x12"

    def testObjEncode3(self):
        # Long payload
        der = DerObject(b"\x10")
        der.payload = b"0" * 128
        assert der.encode() == ("\x10\x81\x80" + "0" * 128).encode("latin-1")

    def testObjEncode4(self):
        # Implicit tags (constructed)
        der = DerObject(0x10, implicit=1, constructed=True)
        der.payload = b"ppll"
        assert der.encode() == b"\xa1\x04ppll"
        # Implicit tags (primitive)
        der = DerObject(0x02, implicit=0x1E, constructed=False)
        der.payload = b"ppll"
        assert der.encode() == b"\x9e\x04ppll"

    def testObjEncode5(self):
        # Encode type with explicit tag
        der = DerObject(0x10, explicit=5)
        der.payload = b"xxll"
        assert der.encode() == b"\xa5\x06\x10\x04xxll"

    # -----

    def testObjDecode1(self):
        # Decode short payload
        der = DerObject(0x02)
        der.decode(b"\x02\x02\x01\x02")
        assert der.payload == b"\x01\x02"
        assert der._tag_octet == 0x02

    def testObjDecode2(self):
        # Decode long payload
        der = DerObject(0x02)
        der.decode(("\x02\x81\x80" + "1" * 128).encode("latin-1"))
        assert der.payload == b"1" * 128
        assert der._tag_octet == 0x02

    def testObjDecode3(self):
        # Decode payload with too much data gives error
        der = DerObject(0x02)
        with pytest.raises(ValueError):
            der.decode(b"\x02\x02\x01\x02\xff")
        # Decode payload with too little data gives error
        der = DerObject(0x02)
        with pytest.raises(ValueError):
            der.decode(b"\x02\x02\x01")

    def testObjDecode4(self):
        # Decode implicit tag (primitive)
        der = DerObject(0x02, constructed=False, implicit=0xF)
        with pytest.raises(ValueError):
            der.decode(b"\x02\x02\x01\x02")
        der.decode(b"\x8f\x01\x00")
        assert der.payload == b"\x00"
        # Decode implicit tag (constructed)
        der = DerObject(0x02, constructed=True, implicit=0xF)
        with pytest.raises(ValueError):
            der.decode(b"\x02\x02\x01\x02")
        der.decode(b"\xaf\x01\x00")
        assert der.payload == b"\x00"

    def testObjDecode5(self):
        # Decode payload with unexpected tag gives error
        der = DerObject(0x02)
        with pytest.raises(ValueError):
            der.decode(b"\x03\x02\x01\x02")

    def testObjDecode6(self):
        # Arbitrary DER object
        der = DerObject()
        der.decode(b"\x65\x01\x88")
        assert der._tag_octet == 0x65
        assert der.payload == b"\x88"

    def testObjDecode7(self):
        # Decode explicit tag
        der = DerObject(0x10, explicit=5)
        der.decode(b"\xa5\x06\x10\x04xxll")
        assert der._inner_tag_octet == 0x10
        assert der.payload == b"xxll"

        # Explicit tag may be 0
        der = DerObject(0x10, explicit=0)
        der.decode(b"\xa0\x06\x10\x04xxll")
        assert der._inner_tag_octet == 0x10
        assert der.payload == b"xxll"

    def testObjDecode8(self):
        # Verify that decode returns the object
        der = DerObject(0x02)
        assert der == der.decode(b"\x02\x02\x01\x02")

    def test_indefinite_length(self):
        # Indefinite length (0x80) is forbidden in DER (X.690, 10.1)
        for encoded in (b"\x30\x80", b"\x30\x80\x00\x00", b"\x04\x80\x01\x00\x00"):
            with pytest.raises(ValueError):
                DerObject().decode(encoded)
            with pytest.raises(ValueError):
                DerObject().decode(encoded, strict=True)


class TestDerInteger:
    def testInit1(self):
        der = DerInteger(1)
        assert der.encode() == b"\x02\x01\x01"

    def testEncode1(self):
        # Single-byte integers
        # Value 0
        der = DerInteger(0)
        assert der.encode() == b"\x02\x01\x00"
        # Value 1
        der = DerInteger(1)
        assert der.encode() == b"\x02\x01\x01"
        # Value 127
        der = DerInteger(127)
        assert der.encode() == b"\x02\x01\x7f"

    def testEncode2(self):
        # Multi-byte integers
        # Value 128
        der = DerInteger(128)
        assert der.encode() == b"\x02\x02\x00\x80"
        # Value 0x180
        der = DerInteger(0x180)
        assert der.encode() == b"\x02\x02\x01\x80"
        # One very long integer
        der = DerInteger(2**2048)
        assert (
            der.encode()
            == b"\x02\x82\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        )

    def testEncode3(self):
        # Negative integers
        # Value -1
        der = DerInteger(-1)
        assert der.encode() == b"\x02\x01\xff"
        # Value -128
        der = DerInteger(-128)
        assert der.encode() == b"\x02\x01\x80"
        # Value
        der = DerInteger(-87873)
        assert der.encode() == b"\x02\x03\xfe\xa8\xbf"

    def testEncode4(self):
        # Explicit encoding
        number = DerInteger(0x34, explicit=3)
        assert number.encode() == b"\xa3\x03\x02\x01\x34"

    # -----

    def testDecode1(self):
        # Single-byte integer
        der = DerInteger()
        # Value 0
        der.decode(b"\x02\x01\x00")
        assert der.value == 0
        # Value 1
        der.decode(b"\x02\x01\x01")
        assert der.value == 1
        # Value 127
        der.decode(b"\x02\x01\x7f")
        assert der.value == 127

    def testDecode2(self):
        # Multi-byte integer
        der = DerInteger()
        # Value 0x180L
        der.decode(b"\x02\x02\x01\x80")
        assert der.value == 0x180
        # One very long integer
        der.decode(
            b"\x02\x82\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        )
        assert der.value == 2**2048

    def testDecode3(self):
        # Negative integer
        der = DerInteger()
        # Value -1
        der.decode(b"\x02\x01\xff")
        assert der.value == -1
        # Value -32768
        der.decode(b"\x02\x02\x80\x00")
        assert der.value == -32768

    def testDecode5(self):
        # We still accept BER integer format
        der = DerInteger()
        # Redundant leading zeroes
        der.decode(b"\x02\x02\x00\x01")
        assert der.value == 1
        # Redundant leading 0xFF
        der.decode(b"\x02\x02\xff\xff")
        assert der.value == -1
        # Empty payload
        der.decode(b"\x02\x00")
        assert der.value == 0

    def testDecode6(self):
        # Explicit encoding
        number = DerInteger(explicit=3)
        number.decode(b"\xa3\x03\x02\x01\x34")
        assert number.value == 0x34

    def testDecode7(self):
        # Verify decode returns the DerInteger
        der = DerInteger()
        assert der == der.decode(b"\x02\x01\x7f")

    def testLarge(self):
        # Integers of 1 MB: with an algorithm that is quadratic
        # in the length of the payload, this takes minutes
        length = 1 << 20
        header = b"\x02\x83" + length.to_bytes(3, "big")
        der = DerInteger()
        der.decode(header + b"\x01" + b"\x00" * (length - 1))
        assert der.value == 1 << (8 * (length - 1))
        der.decode(header + b"\x80" + b"\x00" * (length - 1))
        assert der.value == -(1 << (8 * length - 1))
        assert DerInteger(der.value).encode() == header + b"\x80" + b"\x00" * (length - 1)
        assert DerInteger((1 << (8 * length - 1)) - 1).encode() == header + b"\x7f" + b"\xff" * (length - 1)

    ###

    def testStrict1(self):
        number = DerInteger()

        number.decode(b"\x02\x02\x00\x01")
        number.decode(b"\x02\x02\x00\x7f")
        with pytest.raises(ValueError):
            number.decode(b"\x02\x02\x00\x01", strict=True)
        with pytest.raises(ValueError):
            number.decode(b"\x02\x02\x00\x7f", strict=True)

    def testStrictNegativeRedundantFF(self):
        number = DerInteger()

        # -128 is minimally encoded as 0x80, not 0xFF80
        number.decode(b"\x02\x02\xff\x80")
        assert number.value == -128
        with pytest.raises(ValueError):
            number.decode(b"\x02\x02\xff\x80", strict=True)
        with pytest.raises(ValueError):
            number.decode(b"\x02\x02\xff\xff", strict=True)

        # Minimal encodings are still accepted
        assert number.decode(b"\x02\x01\x80", strict=True).value == -128
        assert number.decode(b"\x02\x02\xff\x7f", strict=True).value == -129
        assert number.decode(b"\x02\x02\x00\x80", strict=True).value == 128
        assert number.decode(b"\x02\x01\xff", strict=True).value == -1

    ###

    def testErrDecode1(self):
        # Wide length field
        der = DerInteger()
        with pytest.raises(ValueError):
            der.decode(b"\x02\x81\x01\x01")


class TestDerSequence:
    def testInit1(self):
        der = DerSequence([1, DerInteger(2), b"0\x00"])
        assert der.encode() == b"0\x08\x02\x01\x01\x02\x01\x020\x00"

    def test_append_after_tuple_init(self):
        der = DerSequence((1, 2))
        der.append(3)
        assert DerSequence().decode(der.encode())[:] == [1, 2, 3]

    def testEncode1(self):
        # Empty sequence
        der = DerSequence()
        assert der.encode() == b"0\x00"
        assert not der.hasOnlyInts()
        # One single-byte integer (zero)
        der.append(0)
        assert der.encode() == b"0\x03\x02\x01\x00"
        assert der.hasInts() == 1
        assert der.hasInts(False) == 1
        assert der.hasOnlyInts()
        assert der.hasOnlyInts(False)
        # Invariant
        assert der.encode() == b"0\x03\x02\x01\x00"

    def testEncode2(self):
        # Indexing
        der = DerSequence()
        der.append(0)
        der[0] = 1
        assert len(der) == 1
        assert der[0] == 1
        assert der[-1] == 1
        assert der.encode() == b"0\x03\x02\x01\x01"
        #
        der[:] = [1]
        assert len(der) == 1
        assert der[0] == 1
        assert der.encode() == b"0\x03\x02\x01\x01"

    def testEncode3(self):
        # One multi-byte integer (non-zero)
        der = DerSequence()
        der.append(0x180)
        assert der.encode() == b"0\x04\x02\x02\x01\x80"

    def testEncode4(self):
        # One very long integer
        der = DerSequence()
        der.append(2**2048)
        assert (
            der.encode()
            == b"0\x82\x01\x05"
            + b"\x02\x82\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        )

    def testEncode5(self):
        der = DerSequence()
        der += 1
        der += b"\x30\x00"
        assert der.encode() == b"\x30\x05\x02\x01\x01\x30\x00"

    def testEncode6(self):
        # Two positive integers
        der = DerSequence()
        der.append(0x180)
        der.append(0xFF)
        assert der.encode() == b"0\x08\x02\x02\x01\x80\x02\x02\x00\xff"
        assert der.hasOnlyInts()
        assert der.hasOnlyInts(False)
        # Two mixed integers
        der = DerSequence()
        der.append(2)
        der.append(-2)
        assert der.encode() == b"0\x06\x02\x01\x02\x02\x01\xfe"
        assert der.hasInts() == 1
        assert der.hasInts(False) == 2
        assert not der.hasOnlyInts()
        assert der.hasOnlyInts(False)
        #
        der.append(0x01)
        der[1:] = [9, 8]
        assert len(der) == 3
        assert der[1:] == [9, 8]
        assert der[1:-1] == [9]
        assert der.encode() == b"0\x09\x02\x01\x02\x02\x01\x09\x02\x01\x08"

    def testEncode7(self):
        # One integer and another type (already encoded)
        der = DerSequence()
        der.append(0x180)
        der.append(b"0\x03\x02\x01\x05")
        assert der.encode() == b"0\x09\x02\x02\x01\x800\x03\x02\x01\x05"
        assert not der.hasOnlyInts()

    def testEncode8(self):
        # One integer and another type (yet to encode)
        der = DerSequence()
        der.append(0x180)
        der.append(DerSequence([5]))
        assert der.encode() == b"0\x09\x02\x02\x01\x800\x03\x02\x01\x05"
        assert not der.hasOnlyInts()

    ####

    def testDecode1(self):
        # Empty sequence
        der = DerSequence()
        der.decode(b"0\x00")
        assert len(der) == 0
        # One single-byte integer (zero)
        der.decode(b"0\x03\x02\x01\x00")
        assert len(der) == 1
        assert der[0] == 0
        # Invariant
        der.decode(b"0\x03\x02\x01\x00")
        assert len(der) == 1
        assert der[0] == 0

    def testDecode2(self):
        # One single-byte integer (non-zero)
        der = DerSequence()
        der.decode(b"0\x03\x02\x01\x7f")
        assert len(der) == 1
        assert der[0] == 127

    def testDecode4(self):
        # One very long integer
        der = DerSequence()
        der.decode(
            b"0\x82\x01\x05"
            + b"\x02\x82\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        )
        assert len(der) == 1
        assert der[0] == 2**2048

    def testDecode6(self):
        # Two integers
        der = DerSequence()
        der.decode(b"0\x08\x02\x02\x01\x80\x02\x02\x00\xff")
        assert len(der) == 2
        assert der[0] == 0x180
        assert der[1] == 0xFF

    def testDecode7(self):
        # One integer and 2 other types
        der = DerSequence()
        der.decode(b"0\x0a\x02\x02\x01\x80\x24\x02\xb6\x63\x12\x00")
        assert len(der) == 3
        assert der[0] == 0x180
        assert der[1] == b"\x24\x02\xb6\x63"
        assert der[2] == b"\x12\x00"

    def testDecode8(self):
        # Only 2 other types
        der = DerSequence()
        der.decode(b"0\x06\x24\x02\xb6\x63\x12\x00")
        assert len(der) == 2
        assert der[0] == b"\x24\x02\xb6\x63"
        assert der[1] == b"\x12\x00"
        assert der.hasInts() == 0
        assert der.hasInts(False) == 0
        assert not der.hasOnlyInts()
        assert not der.hasOnlyInts(False)

    def testDecode9(self):
        # Verify that decode returns itself
        der = DerSequence()
        assert der == der.decode(b"0\x06\x24\x02\xb6\x63\x12\x00")

    ###

    def testErrDecode1(self):
        # Not a sequence
        der = DerSequence()
        with pytest.raises(ValueError):
            der.decode(b"")
        with pytest.raises(ValueError):
            der.decode(b"\x00")
        with pytest.raises(ValueError):
            der.decode(b"\x30")

    def testErrDecode2(self):
        der = DerSequence()
        # Too much data
        with pytest.raises(ValueError):
            der.decode(b"\x30\x00\x00")

    def testErrDecode3(self):
        # Wrong length format
        der = DerSequence()
        # Missing length in sub-item
        with pytest.raises(ValueError):
            der.decode(b"\x30\x04\x02\x01\x01\x00")
        # Valid BER, but invalid DER length
        with pytest.raises(ValueError):
            der.decode(b"\x30\x81\x03\x02\x01\x01")
        with pytest.raises(ValueError):
            der.decode(b"\x30\x04\x02\x81\x01\x01")
        # Indefinite length (BER only)
        with pytest.raises(ValueError):
            der.decode(b"\x30\x80\x02\x01\x01\x00\x00")
        with pytest.raises(ValueError):
            der.decode(b"\x30\x04\x02\x80\x00\x00")

    def test_expected_nr_elements(self):
        der_bin = DerSequence([1, 2, 3]).encode()

        DerSequence().decode(der_bin, nr_elements=3)
        DerSequence().decode(der_bin, nr_elements=(2, 3))
        with pytest.raises(ValueError):
            DerSequence().decode(der_bin, nr_elements=1)
        with pytest.raises(ValueError):
            DerSequence().decode(der_bin, nr_elements=(4, 5))

    def test_expected_only_integers(self):
        der_bin1 = DerSequence([1, 2, 3]).encode()
        der_bin2 = DerSequence([1, 2, DerSequence([3, 4])]).encode()

        DerSequence().decode(der_bin1, only_ints_expected=True)
        DerSequence().decode(der_bin1, only_ints_expected=False)
        DerSequence().decode(der_bin2, only_ints_expected=False)
        with pytest.raises(ValueError):
            DerSequence().decode(der_bin2, only_ints_expected=True)

    def test_item_types(self):
        items = [
            -5,
            DerBoolean(True),
            DerBitString(b"x"),
            DerOctetString(b"abc"),
            DerNull(),
            DerObjectId("1.2.3"),
            DerSequence([1]),
            DerSetOf([1]),
            DerInteger(7, explicit=0),
            DerBitString(b"x", implicit=1),
            DerSequence([1], implicit=2),
        ]
        expected = [
            DerInteger,
            DerBoolean,
            DerBitString,
            DerOctetString,
            DerNull,
            DerObjectId,
            DerSequence,
            DerSetOf,
            ContextTag(0),
            ContextTag(1),
            ContextTag(2),
        ]
        # Decoded sequence
        assert DerSequence().decode(DerSequence(items).encode()).item_types() == expected
        # Not yet encoded: DER objects and raw DER elements
        assert DerSequence(items).item_types() == expected
        assert DerSequence([b"\x04\x00", 2**100]).item_types() == [DerOctetString, DerInteger]
        assert DerSequence().item_types() == []

    def test_item_types_other(self):
        # UTF8String (universal, no class), application and private tags,
        # and a SEQUENCE tag without the constructed bit
        seq = DerSequence([b"\x0c\x00", b"\x41\x00", b"\xc1\x00", b"\x10\x00"])
        assert seq.item_types() == [DerObject] * 4

    def test_item_types_invalid(self):
        for item in (b"", "abc", None, DerObject()):
            with pytest.raises(ValueError):
                DerSequence([item]).item_types()


class TestContextTag:
    def test_eq(self):
        assert ContextTag(1) == ContextTag(1)
        assert ContextTag(1) != ContextTag(2)
        assert ContextTag(1) != 1
        assert ContextTag(1) != DerBitString
        assert hash(ContextTag(3)) == hash(ContextTag(3))
        assert ContextTag(3) in {ContextTag(3)}
        assert repr(ContextTag(30)) == "ContextTag(30)"

    def test_invalid(self):
        for number in (-1, 31, 1.0, "1", None):
            with pytest.raises(ValueError):
                ContextTag(number)


class TestDerOctetString:
    def testInit1(self):
        der = DerOctetString(b"\xff")
        assert der.encode() == b"\x04\x01\xff"

    def testEncode1(self):
        # Empty sequence
        der = DerOctetString()
        assert der.encode() == b"\x04\x00"
        # Small payload
        der.payload = b"\x01\x02"
        assert der.encode() == b"\x04\x02\x01\x02"

    ####

    def testDecode1(self):
        # Empty sequence
        der = DerOctetString()
        der.decode(b"\x04\x00")
        assert der.payload == b""
        # Small payload
        der.decode(b"\x04\x02\x01\x02")
        assert der.payload == b"\x01\x02"

    def testDecode2(self):
        # Verify that decode returns the object
        der = DerOctetString()
        assert der == der.decode(b"\x04\x00")

    def testErrDecode1(self):
        # No leftovers allowed
        der = DerOctetString()
        with pytest.raises(ValueError):
            der.decode(b"\x04\x01\x01\xff")


class TestDerNull:
    def testEncode1(self):
        der = DerNull()
        assert der.encode() == b"\x05\x00"

    ####

    def testDecode1(self):
        # Empty sequence
        der = DerNull()
        assert der == der.decode(b"\x05\x00")

    def testErrDecode1(self):
        # The contents of a NULL must be empty (X.690, 8.8.2)
        der = DerNull()
        for encoded in (b"\x05\x01\x00", b"\x05\x05hello"):
            with pytest.raises(ValueError):
                der.decode(encoded)
            with pytest.raises(ValueError):
                der.decode(encoded, strict=True)


class TestDerObjectId:
    def testInit1(self):
        der = DerObjectId("1.1")
        assert der.encode() == b"\x06\x01)"

    def testEncode1(self):
        der = DerObjectId("1.2.840.113549.1.1.1")
        assert der.encode() == b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"

        der = DerObjectId()
        der.value = "1.2.840.113549.1.1.1"
        assert der.encode() == b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"

        der = DerObjectId("2.999.1234")
        assert der.encode() == b"\x06\x04\x88\x37\x89\x52"

    def testEncode2(self):
        der = DerObjectId("3.4")
        with pytest.raises(ValueError):
            der.encode()

        der = DerObjectId("1.40")
        with pytest.raises(ValueError):
            der.encode()

    @pytest.mark.parametrize(
        "oid",
        [
            "-1.0",
            "-1.39",
            "0.-1",
            "1.-1",
            "1.-40",
            "2.-1",
            "2.-38",
            "2.-80",
            "2.-81",
            "1.2.-1",
            "1.2.840.-113549.1",
        ],
    )
    def test_encode_negative_components(self, oid):
        der = DerObjectId(oid)
        with pytest.raises(ValueError):
            der.encode()

    @pytest.mark.parametrize(
        "oid",
        [
            "",
            "1",
            "1.-0",
            "1.2.+3",
            "1. 2",
            " 1.2",
            "1.2 ",
            "1.2\n",
            "1.2_3",
            "1.2.\u0663",  # ARABIC-INDIC DIGIT THREE
            "1.2.\u00b2",  # SUPERSCRIPT TWO
            "1..2",
            "1.2.",
            ".1.2",
            "0x1.2",
        ],
    )
    def test_encode_malformed(self, oid):
        der = DerObjectId(oid)
        with pytest.raises(ValueError):
            der.encode()

    ####

    def testDecode1(self):
        # Empty sequence
        der = DerObjectId()
        der.decode(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")
        assert der.value == "1.2.840.113549.1.1.1"

    def testDecode2(self):
        # Verify that decode returns the object
        der = DerObjectId()
        assert der == der.decode(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")

    def testDecode3(self):
        der = DerObjectId()
        der.decode(b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x00\x01")
        assert der.value == "1.2.840.113549.1.0.1"

    def testDecode4(self):
        der = DerObjectId()
        der.decode(b"\x06\x04\x88\x37\x89\x52")
        assert der.value == "2.999.1234"

    def testDecode5(self):
        # Zero-valued subidentifiers and 0x80 octets past the leading one
        der = DerObjectId()
        der.decode(b"\x06\x03\x00\x81\x00")
        assert der.value == "0.0.128"
        der.decode(b"\x06\x04\x2a\x81\x80\x00")
        assert der.value == "1.2.16384"

    def testDecode6(self):
        # A UUID (ITU-T X.667): a subidentifier of 128 bits
        uuid = 0xF81D4FAE_7DEC_11D0_A765_00A0C91E6BF6
        der = DerObjectId("2.25.%d" % uuid)
        assert der.encode()[1] == 20
        assert DerObjectId().decode(der.encode()).value == "2.25.%d" % uuid

    def testDecode7(self):
        # Subidentifiers of up to 128 bytes, also in a long OID
        largest = (1 << (7 * 128)) - 1
        subid = b"\xff" * 127 + b"\x7f"
        der = DerObjectId()
        der.decode(b"\x06\x81\x81\x2a" + subid)
        assert der.value == "1.2.%d" % largest
        payload = b"\x2a" + subid * 1000
        der.decode(b"\x06\x83" + len(payload).to_bytes(3, "big") + payload)
        assert der.value == "1.2" + (".%d" % largest) * 1000

    def testErrDecode2(self):
        # A subidentifier longer than 128 bytes
        with pytest.raises(ValueError, match="longer than 128 bytes"):
            DerObjectId().decode(b"\x06\x81\x82\x2a\x81" + b"\xff" * 127 + b"\x7f")
        # Also with a payload of 1 MB
        length = 1 << 20
        payload = b"\x2a" + b"\xff" * (length - 2) + b"\x7f"
        with pytest.raises(ValueError, match="longer than 128 bytes"):
            DerObjectId().decode(b"\x06\x83" + length.to_bytes(3, "big") + payload)

    @pytest.mark.parametrize("strict", [False, True])
    @pytest.mark.parametrize(
        "payload",
        [
            # Last subidentifier is truncated
            b"\x06\x02\x2a\x86",
            b"\x06\x01\x80",
            b"\x06\x03\x2a\x86\xf7",
            # Subidentifier with a leading 0x80 (not minimally encoded)
            b"\x06\x02\x80\x2a",
            b"\x06\x04\x2a\x80\x86\x48",
            b"\x06\x05\x2a\x86\x48\x80\x01",
        ],
    )
    def testErrDecode1(self, payload, strict):
        der = DerObjectId()
        with pytest.raises(ValueError):
            der.decode(payload, strict)


class TestDerBitString:
    def testInit1(self):
        der = DerBitString(b"\xff")
        assert der.encode() == b"\x03\x02\x00\xff"

    def testInit2(self):
        der = DerBitString(DerInteger(1))
        assert der.encode() == b"\x03\x04\x00\x02\x01\x01"

    def testEncode1(self):
        # Empty sequence
        der = DerBitString()
        assert der.encode() == b"\x03\x01\x00"
        # Small payload
        der = DerBitString(b"\x01\x02")
        assert der.encode() == b"\x03\x03\x00\x01\x02"
        # Small payload
        der = DerBitString()
        der.value = b"\x01\x02"
        assert der.encode() == b"\x03\x03\x00\x01\x02"

    ####

    def testDecode1(self):
        # Empty sequence
        der = DerBitString()
        der.decode(b"\x03\x00")
        assert der.value == b""
        # Small payload
        der.decode(b"\x03\x03\x00\x01\x02")
        assert der.value == b"\x01\x02"

    def testDecode2(self):
        # Verify that decode returns the object
        der = DerBitString()
        assert der == der.decode(b"\x03\x00")


class TestDerSetOf:
    def testInit1(self):
        der = DerSetOf([DerInteger(1), DerInteger(2)])
        assert der.encode() == b"1\x06\x02\x01\x01\x02\x01\x02"

    def testEncode1(self):
        # Empty set
        der = DerSetOf()
        assert der.encode() == b"1\x00"
        # One single-byte integer (zero)
        der.add(0)
        assert der.encode() == b"1\x03\x02\x01\x00"
        # Invariant
        assert der.encode() == b"1\x03\x02\x01\x00"

    def testEncode2(self):
        # Two integers
        der = DerSetOf()
        der.add(0x180)
        der.add(0xFF)
        assert der.encode() == b"1\x08\x02\x02\x00\xff\x02\x02\x01\x80"
        # Initialize with integers
        der = DerSetOf([0x180, 0xFF])
        assert der.encode() == b"1\x08\x02\x02\x00\xff\x02\x02\x01\x80"

    def testEncode3(self):
        # One integer and another type (no matter what it is)
        der = DerSetOf()
        der.add(0x180)
        with pytest.raises(ValueError):
            der.add(b"\x00\x02\x00\x00")

    def testEncode4(self):
        # Only non integers
        der = DerSetOf()
        der.add(b"\x01\x00")
        der.add(b"\x01\x01\x01")
        assert der.encode() == b"1\x05\x01\x00\x01\x01\x01"

    ####

    def testDecode1(self):
        # Empty sequence
        der = DerSetOf()
        der.decode(b"1\x00")
        assert len(der) == 0
        # One single-byte integer (zero)
        der.decode(b"1\x03\x02\x01\x00")
        assert len(der) == 1
        assert list(der) == [0]

    def testDecode2(self):
        # Two integers
        der = DerSetOf()
        der.decode(b"1\x08\x02\x02\x01\x80\x02\x02\x00\xff")
        assert len(der) == 2
        members = list(der)
        assert 0x180 in members
        assert 0xFF in members

    def testDecode3(self):
        # One integer and 2 other types
        der = DerSetOf()
        # import pdb; pdb.set_trace()
        with pytest.raises(ValueError):
            der.decode(b"0\x0a\x02\x02\x01\x80\x24\x02\xb6\x63\x12\x00")

    def testDecode4(self):
        # Verify that decode returns the object
        der = DerSetOf()
        assert der == der.decode(b"1\x08\x02\x02\x01\x80\x02\x02\x00\xff")

    ###

    def testErrDecode1(self):
        # No leftovers allowed
        der = DerSetOf()
        with pytest.raises(ValueError):
            der.decode(b"1\x08\x02\x02\x01\x80\x02\x02\x00\xff\xaa")


class TestDerBoolean:
    def testEncode1(self):
        der = DerBoolean(False)
        assert der.encode() == b"\x01\x01\x00"

    def testEncode2(self):
        der = DerBoolean(True)
        assert der.encode() == b"\x01\x01\xff"

    def testEncode3(self):
        der = DerBoolean(False, implicit=0x12)
        assert der.encode() == b"\x92\x01\x00"

    def testEncode4(self):
        der = DerBoolean(False, explicit=0x05)
        assert der.encode() == b"\xa5\x03\x01\x01\x00"

    ####

    def testDecode1(self):
        der = DerBoolean()
        der.decode(b"\x01\x01\x00")
        assert der.value is False

    def testDecode2(self):
        der = DerBoolean()
        der.decode(b"\x01\x01\xff")
        assert der.value is True

    def testDecode3(self):
        der = DerBoolean(implicit=0x12)
        der.decode(b"\x92\x01\x00")
        assert der.value is False

    def testDecode4(self):
        der = DerBoolean(explicit=0x05)
        der.decode(b"\xa5\x03\x01\x01\x00")
        assert der.value is False

    def testErrorDecode1(self):
        der = DerBoolean()
        # Wrong tag
        with pytest.raises(ValueError):
            der.decode(b"\x02\x01\x00")

    def testErrorDecode2(self):
        der = DerBoolean()
        # Payload too long
        with pytest.raises(ValueError):
            der.decode(b"\x01\x01\x00\xff")


def wrong(value: Any) -> Any:
    """A value of the wrong type, on purpose"""
    return value


class TestErrors:
    """ValueError is the only exception for invalid data or invalid values"""

    @pytest.mark.parametrize(
        "make",
        [
            lambda: DerObject().encode(),
            lambda: DerObject(0x02, payload=wrong("x")).encode(),
            lambda: DerOctetString(wrong("ab")).encode(),
            lambda: DerOctetString(wrong(None)).encode(),
            lambda: DerInteger(wrong(None)).encode(),
            lambda: DerInteger(wrong("12")).encode(),
            lambda: DerInteger(wrong(1.5)).encode(),
            lambda: DerBitString(wrong("ab")).encode(),
            lambda: DerObjectId(wrong(None)).encode(),
            lambda: DerObjectId(wrong(b"1.2")).encode(),
            lambda: DerSequence(wrong(5)),
            lambda: DerSequence([wrong(None)]).encode(),
            lambda: DerSequence([wrong("ab")]).encode(),
            lambda: DerSequence([wrong(1.5)]).encode(),
            lambda: DerSequence([wrong(1.5)]).item_types(),
            lambda: DerSequence().decode(b"\x30\x00", nr_elements=wrong(2.0)),
            lambda: DerSequence().decode(b"\x30\x00", nr_elements=wrong("0")),
            lambda: DerSequence().decode(b"\x30\x00", nr_elements=wrong([0, None])),
            lambda: DerSetOf(wrong(5)),
            lambda: DerSetOf().add(b""),
            lambda: DerSetOf().add(wrong(None)),
            lambda: DerSetOf().add(wrong("ab")),
            lambda: DerSetOf().add(wrong(1.5)),
            lambda: DerSetOf().add(wrong(DerObject())),
        ],
    )
    def test_invalid_values(self, make):
        with pytest.raises(ValueError):
            make()

    def test_encode_method(self):
        # Any object that encodes itself into bytes can be an item of a SEQUENCE
        class Raw:
            def __init__(self, encoded):
                self.encoded = encoded

            def encode(self):
                return self.encoded

        assert DerSequence([Raw(b"\x05\x00")]).encode() == b"\x30\x02\x05\x00"
        with pytest.raises(ValueError):
            DerSequence([Raw("05 00")]).encode()

    def test_not_numbers(self):
        # Floats, strings and complex numbers are not integers
        seq = DerSequence([1, 1.5, "1", 1j])
        assert seq.hasInts(only_non_negative=False) == 1
        assert not seq.hasOnlyInts()

    def test_bytes_like(self):
        assert (
            DerSequence([bytearray(b"\x05\x00"), memoryview(b"\x05\x00")]).encode()
            == b"\x30\x04\x05\x00\x05\x00"
        )
        assert DerBitString(bytearray(b"\xaa")).encode() == b"\x03\x02\x00\xaa"
        assert DerOctetString(bytearray(b"\xaa")).encode() == b"\x04\x01\xaa"
        assert DerSetOf([bytearray(b"\x05\x00")]).encode() == b"\x31\x02\x05\x00"

    def test_set_of_der_objects(self):
        # The type of a DER object in a SET OF is its own tag
        set_der = DerSetOf([DerInteger(1), 2])
        assert set_der.encode() == b"\x31\x06\x02\x01\x01\x02\x01\x02"
        with pytest.raises(ValueError):
            set_der.add(DerNull())

    def test_high_tag_number(self):
        # X.690, 8.1.2.4: the tag number is in the following octets (not supported)
        for der in (b"\x1f\x01\x00", b"\x9f\x22\x00", b"\x3f\x81\x00\x00"):
            with pytest.raises(ValueError):
                DerObject().decode(der)
        with pytest.raises(ValueError):
            DerSequence().decode(b"\x30\x03\x1f\x01\x00")

    def test_fuzz_decode(self):
        rng = random.Random(0x41534E31)
        seeds = [
            DerInteger(-129).encode(),
            DerBoolean(True).encode(),
            DerNull().encode(),
            DerObjectId("1.2.840.113549.1.1.1").encode(),
            DerBitString(b"\x01\x02").encode(),
            DerSetOf([1, 2, 3]).encode(),
            DerSequence(
                [1, b"\x04\x01a", DerSequence([2, 3], explicit=1), DerInteger(5, implicit=2)]
            ).encode(),
            DerInteger(7, explicit=3).encode(),
        ]
        factories = [
            DerObject,
            DerInteger,
            DerBoolean,
            DerOctetString,
            DerNull,
            DerObjectId,
            DerBitString,
            DerSetOf,
            DerSequence,
            lambda: DerInteger(explicit=3),
            lambda: DerSequence(implicit=1),
        ]
        for _ in range(3000):
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 3)):
                position = rng.randint(0, len(data))
                operation = rng.randrange(3)
                if operation == 0:
                    data[position : position + 1] = bytes([rng.randrange(256)])
                elif operation == 1:
                    del data[position:]
                else:
                    data.insert(position, rng.randrange(256))
            obj = rng.choice(factories)()
            try:
                obj.decode(bytes(data), strict=rng.random() < 0.5)
                if isinstance(obj, DerSequence):
                    obj.item_types()
                obj.encode()
            except ValueError:
                pass


class TestTagOptions:
    """All the types accept an IMPLICIT or an EXPLICIT tag"""

    @pytest.mark.parametrize(
        "der_type, args, tags, der",
        [
            (DerOctetString, (b"a",), {"explicit": 1}, "a103040161"),
            (DerOctetString, (b"a",), {"implicit": 1}, "810161"),
            (DerNull, (), {"implicit": 2}, "8200"),
            (DerNull, (), {"explicit": 0}, "a0020500"),
            (DerSetOf, ([1],), {"explicit": 0}, "a0053103020101"),
            (DerSetOf, ([1],), {"implicit": 3}, "a303020101"),
        ],
    )
    def test_encode_decode(self, der_type, args, tags, der):
        assert der_type(*args, **tags).encode().hex() == der
        decoded = der_type(**tags).decode(bytes.fromhex(der))
        assert decoded.encode().hex() == der
        # Without the tag
        with pytest.raises(ValueError):
            der_type().decode(bytes.fromhex(der))

    def test_both_tags(self):
        for der_type in (DerOctetString, DerNull, DerSetOf):
            with pytest.raises(ValueError):
                der_type(implicit=1, explicit=2)


class TestRepr:
    @pytest.mark.parametrize(
        "obj, text",
        [
            (DerInteger(5), "DerInteger(5)"),
            (DerInteger(-5, explicit=3), "DerInteger(-5, explicit=3)"),
            (DerBoolean(True), "DerBoolean(True)"),
            (DerOctetString(b"\xaa", implicit=2), "DerOctetString(b'\\xaa', implicit=2)"),
            (DerNull(), "DerNull()"),
            (DerNull(explicit=0), "DerNull(explicit=0)"),
            (DerObjectId("1.2.840.113549"), "DerObjectId('1.2.840.113549')"),
            (DerBitString(b"\x01"), "DerBitString(b'\\x01')"),
            (DerSequence([1, b"\x05\x00", DerNull()]), "DerSequence([1, b'\\x05\\x00', DerNull()])"),
            (DerSetOf([1, 2], explicit=1), "DerSetOf([1, 2], explicit=1)"),
            (DerObject(), "<DerObject>"),
            (DerObject().decode(b"\x04\x01a"), "<DerObject tag=0x04 (OCTET STRING) payload=b'a'>"),
            (DerObject().decode(b"\xa1\x00"), "<DerObject tag=0xa1 ([1]) payload=b''>"),
        ],
    )
    def test_repr(self, obj, text):
        assert repr(obj) == text

    def test_eval(self):
        # The repr of a type of this module rebuilds the same object
        namespace = {
            cls.__name__: cls for cls in (DerInteger, DerNull, DerObjectId, DerOctetString, DerSequence)
        }
        for obj in (DerInteger(7, implicit=1), DerSequence([1, DerNull(explicit=2)]), DerObjectId("2.5.4.3")):
            assert eval(repr(obj), namespace).encode() == obj.encode()


class TestErrorMessages:
    def test_tags(self):
        with pytest.raises(ValueError, match=r"tag 0x02 \(INTEGER\), expected 0x30 \(SEQUENCE\)"):
            DerSequence().decode(b"\x02\x01\x00")
        with pytest.raises(ValueError, match=r"tag 0xa1 \(\[1\]\), expected 0xa0 \(\[0\]\)"):
            DerInteger(explicit=0).decode(b"\xa1\x03\x02\x01\x00")
        with pytest.raises(
            ValueError, match=r"internal DER tag 0x04 \(OCTET STRING\), expected 0x02 \(INTEGER\)"
        ):
            DerInteger(explicit=0).decode(b"\xa0\x03\x04\x01\x00")
        with pytest.raises(ValueError, match=r"tag 0x41, expected"):
            DerNull().decode(b"\x41\x00")

    def test_nr_elements(self):
        with pytest.raises(ValueError, match=r"members \(0\) in the sequence, expected 2$"):
            DerSequence().decode(b"\x30\x00", nr_elements=2)
        with pytest.raises(ValueError, match=r"members \(0\) in the sequence, expected one of 1, 3$"):
            DerSequence().decode(b"\x30\x00", nr_elements=(3, 1))


# One item of each type, two of them tagged
ITEMS_DER = DerSequence(
    [
        DerObjectId("1.2.3.4"),
        DerBitString(b"\x01\x02"),
        DerInteger(5, explicit=0),
        DerOctetString(b"\xaa"),
        DerNull(),
        DerSequence([1]),
        DerSetOf([2]),
        DerBoolean(True),
        7,
        DerBitString(b"\x03", implicit=1),
    ]
).encode()


class TestDecodeItem:
    def test_types(self):
        seq = DerSequence().decode(ITEMS_DER, strict=True)
        assert seq.decode_item(0, DerObjectId) == "1.2.3.4"
        assert seq.decode_item(1, DerBitString) == b"\x01\x02"
        assert seq.decode_item(2, DerInteger, explicit=0) == 5
        assert seq.decode_item(3, DerOctetString) == b"\xaa"
        assert seq.decode_item(4, DerNull) is None
        inner = seq.decode_item(5, DerSequence, nr_elements=1)
        assert isinstance(inner, DerSequence) and list(inner) == [1]
        set_of = seq.decode_item(6, DerSetOf)
        assert isinstance(set_of, DerSetOf) and list(set_of) == [2]
        assert seq.decode_item(7, DerBoolean) is True
        assert seq.decode_item(8, DerInteger) == 7
        assert seq.decode_item(9, DerBitString, implicit=1) == b"\x03"
        assert seq.decode_item(-1, DerBitString, implicit=1) == b"\x03"

    def test_decode_items(self):
        seq = DerSequence().decode(bytes.fromhex("300a06032a03040303000102"))
        values = seq.decode_items(DerObjectId, DerBitString)
        assert values == ("1.2.3.4", b"\x01\x02")
        oid, bits = values
        assert (oid, bits) == ("1.2.3.4", b"\x01\x02")
        # More than 6 items
        seven = DerSequence([DerNull()] * 7)
        assert seven.decode_items(*[DerNull] * 7) == (None,) * 7
        with pytest.raises(ValueError, match="expected 3"):
            seq.decode_items(DerObjectId, DerBitString, DerNull)
        with pytest.raises(ValueError):
            seq.decode_items(DerObjectId)
        with pytest.raises(ValueError):
            seq.decode_items(DerBitString, DerObjectId)

    def test_static_types(self) -> None:
        """The type checkers know the type of each value (checked by mypy)"""
        seq = DerSequence().decode(ITEMS_DER)
        six = DerSequence(seq[:6])
        if TYPE_CHECKING:
            assert_type(seq.decode_item(0, DerObjectId), str)
            assert_type(seq.decode_item(1, DerBitString), bytes)
            assert_type(seq.decode_item(2, DerInteger, explicit=0), int)
            assert_type(seq.decode_item(3, DerOctetString), bytes)
            assert_type(seq.decode_item(4, DerNull), None)
            assert_type(seq.decode_item(5, DerSequence, nr_elements=1), DerSequence)
            assert_type(seq.decode_item(6, DerSetOf), DerSetOf)
            assert_type(seq.decode_item(7, DerBoolean), bool)
            assert_type(
                six.decode_items(DerObjectId, DerBitString, DerInteger, DerOctetString, DerNull, DerSequence),
                tuple[str, bytes, int, bytes, None, DerSequence],
            )
            assert_type(seq.decode_items(*[DerNull] * 10), tuple[Any, ...])

    @pytest.mark.parametrize(
        "call",
        [
            lambda seq: seq.decode_item(10, DerNull),
            lambda seq: seq.decode_item(-11, DerNull),
            lambda seq: seq.decode_item(wrong("0"), DerObjectId),
            lambda seq: seq.decode_item(0, DerBitString),
            lambda seq: seq.decode_item(0, DerObjectId, explicit=0),
            lambda seq: seq.decode_item(2, DerInteger),
            lambda seq: seq.decode_item(2, DerInteger, explicit=1),
            lambda seq: seq.decode_item(8, DerOctetString),
            lambda seq: seq.decode_item(8, DerInteger, explicit=0),
            lambda seq: seq.decode_item(5, DerSequence, nr_elements=2),
            lambda seq: seq.decode_item(0, DerObjectId, nr_elements=1),
            lambda seq: seq.decode_item(0, DerObjectId, explicit=0, implicit=0),
            lambda seq: seq.decode_item(0, wrong(DerObject)),
            lambda seq: seq.decode_item(0, wrong(int)),
            lambda seq: seq.decode_item(0, wrong(DerObjectId())),
            lambda seq: seq.decode_items(wrong(DerObjectId())),
        ],
    )
    def test_errors(self, call):
        seq = DerSequence().decode(ITEMS_DER)
        with pytest.raises(ValueError):
            call(seq)

    def test_strict(self):
        # SEQUENCE { SEQUENCE { INTEGER 1 with a leading zero }, [0] EXPLICIT INTEGER (same) }
        der = bytes.fromhex("300c" + "300402020001" + "a00402020001")
        loose = DerSequence().decode(der)
        assert list(loose.decode_item(0, DerSequence)) == [1]
        assert loose.decode_item(1, DerInteger, explicit=0) == 1
        with pytest.raises(ValueError):
            loose.decode_item(0, DerSequence, strict=True)

        # The strict mode of the sequence is the default for its items, also nested
        strict = DerSequence().decode(der, strict=True)
        with pytest.raises(ValueError):
            strict.decode_item(0, DerSequence)
        with pytest.raises(ValueError):
            strict.decode_item(1, DerInteger, explicit=0)
        assert list(strict.decode_item(0, DerSequence, strict=False)) == [1]

    def test_built_by_hand(self):
        seq = DerSequence([DerObjectId("1.2.3"), b"\x05\x00", 7, DerInteger(9, explicit=1)])
        assert seq.decode_item(0, DerObjectId) == "1.2.3"
        assert seq.decode_item(1, DerNull) is None
        assert seq.decode_item(2, DerInteger) == 7
        assert seq.decode_item(3, DerInteger, explicit=1) == 9
        with pytest.raises(ValueError):
            DerSequence([wrong("x")]).decode_item(0, DerNull)


def test_docstring_examples():
    """The examples in the documentation of the module are correct"""
    from Crypto.Util import asn1

    failures, attempted = doctest.testmod(asn1)
    assert attempted > 0
    assert failures == 0
