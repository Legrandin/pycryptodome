#
#  SelfTest/Protocol/test_KDF.py: Self-test for key derivation functions
#
# ===================================================================
# The contents of this file are dedicated to the public domain.  To
# the extent that dedication to the public domain is not available,
# everyone is granted a worldwide, perpetual, royalty-free,
# non-exclusive license to exercise all rights associated with the
# contents of this file for any purpose whatsoever.
# No rights are reserved.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
# ===================================================================

import re
from binascii import unhexlify
from typing import TYPE_CHECKING, Union

import pytest

from Crypto import KdfIterationLimitError
from Crypto.Cipher import AES, DES3
from Crypto.Hash import CMAC, HMAC, MD5, SHA1, SHA224, SHA256, SHA384, SHA512, keccak
from Crypto.Protocol.KDF import (
    _PBKDF2_HMAC_SHA256_1,
    _S2V,
    HKDF,
    PBKDF1,
    PBKDF2,
    HKDF_expand,
    SP800_108_Counter,
    _bcrypt_decode,
    bcrypt,
    bcrypt_check,
    scrypt,
)
from Crypto.SelfTest.loader import load_test_vectors, load_test_vectors_wycheproof, wycheproof_id
from Crypto.SelfTest.st_common import mark_slow, wycheproof_warnings

if TYPE_CHECKING:
    from typing_extensions import assert_type


def t2b(t):
    if t is None:
        return None
    t2 = t.replace(" ", "").replace("\n", "")
    return unhexlify(t2.encode("latin-1"))


class TestPBKDF1:
    # List of tuples with test data.
    # Each tuple is made up by:
    #       Item #0: a pass phrase
    #       Item #1: salt (8 bytes encoded in hex)
    #       Item #2: output key length
    #       Item #3: iterations to use
    #       Item #4: expected result (encoded in hex)
    _testData = (
        # From http://www.di-mgt.com.au/cryptoKDFs.html#examplespbkdf
        ("password", "78578E5A5D63CB06", 16, 1000, "DC19847E05C64D2FAF10EBFB4A3D2A20"),
    )

    def test1(self):
        v = self._testData[0]
        res = PBKDF1(v[0], t2b(v[1]), v[2], v[3], SHA1)
        assert res == t2b(v[4])


class TestPBKDF1_C:
    """The C loop of PBKDF1 (MD5 and SHA-1) matches the generic one."""

    @pytest.mark.parametrize("hashmod", [MD5, SHA1], ids=["MD5", "SHA1"])
    @pytest.mark.parametrize("password", [b"", b"xxx", b"p" * 200], ids=["empty_pw", "short_pw", "long_pw"])
    @pytest.mark.parametrize("count", [1, 2, 3, 77])
    def test_same_output(self, hashmod, password, count):
        from Crypto.Protocol.KDF import _hash_assist

        assert _hash_assist(hashmod, "_pbkdf1_assist") is not None

        h = hashmod.new(password + b"saltsalt")
        for _ in range(count - 1):
            h = hashmod.new(h.digest())

        for dk_len in (1, 8, hashmod.digest_size):
            assert PBKDF1(password, b"saltsalt", dk_len, count, hashmod) == h.digest()[:dk_len]


class TestPBKDF2:
    # List of tuples with test data.
    # Each tuple is made up by:
    #       Item #0: a pass phrase
    #       Item #1: salt (encoded in hex)
    #       Item #2: output key length
    #       Item #3: iterations to use
    #       Item #4: hash module
    #       Item #5: expected result (encoded in hex)
    _testData = (
        # From http://www.di-mgt.com.au/cryptoKDFs.html#examplespbkdf
        ("password", "78578E5A5D63CB06", 24, 2048, SHA1, "BFDE6BE94DF7E11DD409BCE20A0255EC327CB936FFE93643"),
        # From RFC 6050
        ("password", "73616c74", 20, 1, SHA1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
        ("password", "73616c74", 20, 2, SHA1, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
        ("password", "73616c74", 20, 4096, SHA1, "4b007901b765489abead49d926f721d065a429c1"),
        (
            "passwordPASSWORDpassword",
            "73616c7453414c5473616c7453414c5473616c7453414c5473616c7453414c5473616c74",
            25,
            4096,
            SHA1,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
        ("pass\x00word", "7361006c74", 16, 4096, SHA1, "56fa6aa75548099dcc37d7f03425e0c3"),
        # From draft-josefsson-scrypt-kdf-01, Chapter 10
        (
            "passwd",
            "73616c74",
            64,
            1,
            SHA256,
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
        ),
        (
            "Password",
            "4e61436c",
            64,
            80000,
            SHA256,
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
        ),
    )

    # Only the first vectors are fast
    @pytest.mark.parametrize("v", [*_testData[:3], *mark_slow(_testData[3:])])
    def test1(self, v):
        # Test only for HMAC-SHA1 as PRF

        def prf_SHA1(p, s):
            return HMAC.new(p, s, SHA1).digest()

        def prf_SHA256(p, s):
            return HMAC.new(p, s, SHA256).digest()

        password = v[0]
        salt = t2b(v[1])
        out_len = v[2]
        iters = v[3]
        hash_mod = v[4]
        expected = t2b(v[5])

        if hash_mod is SHA1:
            res = PBKDF2(password, salt, out_len, iters, hmac_hash_module=SHA1)
            assert res == expected

            res = PBKDF2(password, salt, out_len, iters, prf_SHA1)
            assert res == expected
        else:
            res = PBKDF2(password, salt, out_len, iters, prf_SHA256)
            assert res == expected

    def test2(self):
        # Verify that prf and hmac_hash_module are mutual exclusive
        def prf_SHA1(p, s):
            return HMAC.new(p, s, SHA1).digest()

        with pytest.raises(ValueError):
            PBKDF2(b"xxx", b"yyy", 16, 100, prf=prf_SHA1, hmac_hash_module=SHA1)

    def test3(self):
        # Verify that hmac_hash_module works like prf

        password = b"xxx"
        salt = b"yyy"

        for hashmod in (MD5, SHA1, SHA224, SHA256, SHA384, SHA512):
            pr1 = PBKDF2(password, salt, 16, 100, prf=lambda p, s: HMAC.new(p, s, hashmod).digest())  # noqa: B023
            pr2 = PBKDF2(password, salt, 16, 100, hmac_hash_module=hashmod)

            assert pr1 == pr2

    def test4(self):
        # Verify that PBKDF2 can take bytes or strings as password or salt
        k1 = PBKDF2("xxx", b"yyy", 16, 10, hmac_hash_module=SHA256)
        k2 = PBKDF2(b"xxx", b"yyy", 16, 10, hmac_hash_module=SHA256)
        assert k1 == k2

        k1 = PBKDF2(b"xxx", "yyy", 16, 10, hmac_hash_module=SHA256)
        k2 = PBKDF2(b"xxx", b"yyy", 16, 10, hmac_hash_module=SHA256)
        assert k1 == k2

    def test_deprecated_defaults(self):
        # Without count, 1000 iterations; without hash or prf, HMAC-SHA1
        expected = PBKDF2(b"xxx", b"yyy", 16, 1000, hmac_hash_module=SHA1)
        with pytest.warns(DeprecationWarning, match="'count'") as record:
            assert PBKDF2(b"xxx", b"yyy", 16, hmac_hash_module=SHA1) == expected
        assert "'hmac_hash_module'" not in str(record[0].message)
        with pytest.warns(DeprecationWarning, match="'hmac_hash_module'") as record:
            assert PBKDF2(b"xxx", b"yyy", 16, 1000) == expected
        assert "'count'" not in str(record[0].message)
        with pytest.warns(DeprecationWarning, match="'count'.*'hmac_hash_module'"):
            assert PBKDF2(b"xxx", b"yyy") == expected

    class _SHA512Truncated:
        # Module-like wrapper, to drive the optimized C path with SHA-512/t

        def __init__(self, truncate):
            self._truncate = truncate
            self.digest_size = SHA512.new(truncate=truncate).digest_size
            self.block_size = SHA512.block_size

        def new(self, data=None):
            return SHA512.new(data, truncate=self._truncate)

        def _pbkdf2_hmac_assist(self, *args):
            return SHA512._pbkdf2_hmac_assist(*args)

    @pytest.mark.parametrize(
        "hashmod",
        [SHA1, SHA224, SHA256, SHA384, SHA512, _SHA512Truncated("224"), _SHA512Truncated("256")],
        ids=["SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA512/224", "SHA512/256"],
    )
    @pytest.mark.parametrize("password", [b"xxx", b"p" * 200], ids=["short_pw", "long_pw"])
    @pytest.mark.parametrize("count", [1, 2, 3, 77])
    def test5(self, hashmod, password, count):
        # Verify that the optimized C path matches the generic one,
        # also when the digest does not fill the last word (SHA-512/224)
        # and when more than one block of output is requested

        def prf(p, s):
            return HMAC.new(p, s, hashmod).digest()

        salt = b"yyy"
        dk_len = hashmod.digest_size * 2 + 5

        pr1 = PBKDF2(password, salt, dk_len, count, prf=prf)
        pr2 = PBKDF2(password, salt, dk_len, count, hmac_hash_module=hashmod)
        assert pr1 == pr2

    def test6(self):
        # Test vector for PBKDF2-HMAC-SHA512/224 (cross-checked with OpenSSL)
        hashmod = self._SHA512Truncated("224")
        res = PBKDF2(b"p", b"s", 28, 3, hmac_hash_module=hashmod)
        assert res == t2b("f494b312268f820917e98f0b2f6fadc12778d9d300412603d8a51541")

    @pytest.mark.parametrize(
        "name",
        [
            "SHA1",
            "SHA224",
            "SHA256",
            "SHA384",
            "SHA512",
            "SHA512-224",
            "SHA512-256",
            "SHA3-224",
            "SHA3-256",
            "SHA3-384",
            "SHA3-512",
        ],
    )
    def test_hash_object(self, name):
        # A hash object (like the ones of Crypto.Hash.new(), which PBES2 uses)
        # takes the C path too
        from Crypto import Hash
        from Crypto.Protocol.KDF import _pbkdf2_hmac_assist

        hash_obj = Hash.new(name)
        assert _pbkdf2_hmac_assist(hash_obj) is not None

        def prf(p, s):
            return HMAC.new(p, s, hash_obj).digest()

        dk_len = hash_obj.digest_size * 2 + 5
        for password in (b"xxx", b"p" * 200):
            expected = PBKDF2(password, b"yyy", dk_len, 77, prf=prf)
            assert PBKDF2(password, b"yyy", dk_len, 77, hmac_hash_module=hash_obj) == expected


# Both Keccak modules, if the CPU supports the AVX2/BMI2 one
_keccak_libs = [pytest.param(keccak._raw_keccak_portable_lib, id="portable")]
if keccak._raw_keccak_avx2_bmi2_lib is not None:
    _keccak_libs.append(pytest.param(keccak._raw_keccak_avx2_bmi2_lib, id="avx2_bmi2"))


class TestPBKDF2_SHA3:
    """The C loop for SHA-3 (in both Keccak modules) matches the generic one."""

    @pytest.mark.parametrize("lib", _keccak_libs)
    @pytest.mark.parametrize("bits", [224, 256, 384, 512])
    @pytest.mark.parametrize("password", [b"xxx", b"p" * 200], ids=["short_pw", "long_pw"])
    @pytest.mark.parametrize("count", [1, 2, 3, 77])
    def test_same_output(self, monkeypatch, lib, bits, password, count):
        import importlib

        hashmod = importlib.import_module("Crypto.Hash.SHA3_%d" % bits)
        monkeypatch.setattr(keccak, "_raw_keccak_lib", lib)
        monkeypatch.setattr(hashmod, "_raw_keccak_lib", lib)

        def prf(p, s):
            return HMAC.new(p, s, hashmod).digest()

        # More than one block of output too
        dk_len = hashmod.digest_size * 2 + 5
        expected = PBKDF2(password, b"yyy", dk_len, count, prf=prf)
        assert PBKDF2(password, b"yyy", dk_len, count, hmac_hash_module=hashmod) == expected

    def test_vector(self):
        # PBKDF2-HMAC-SHA3-256 (cross-checked with OpenSSL)
        from Crypto.Hash import SHA3_256

        res = PBKDF2(b"password", b"salt", 32, 1000, hmac_hash_module=SHA3_256)
        assert res == t2b("ee56a9b7311bb081d0bbfa8dc3c2798f30abbbec6344426829d956ed06eaecab")


class TestS2V:
    # Sequence of test vectors.
    # Each test vector is made up by:
    #   Item #0: a tuple of strings
    #   Item #1: an AES key
    #   Item #2: the result
    #   Item #3: the cipher module S2V is based on
    # Everything is hex encoded
    _testData = [
        # RFC5297, A.1
        (
            ("101112131415161718191a1b1c1d1e1f2021222324252627", "112233445566778899aabbccddee"),
            "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0",
            "85632d07c6e8f37f950acd320a2ecc93",
            AES,
        ),
        # RFC5297, A.2
        (
            (
                "00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddcc" + "bbaa99887766554433221100",
                "102030405060708090a0",
                "09f911029d74e35bd84156c5635688c0",
                "7468697320697320736f6d6520706c61"
                + "696e7465787420746f20656e63727970"
                + "74207573696e67205349562d414553",
            ),
            "7f7e7d7c7b7a79787776757473727170",
            "7bdb6e3b432667eb06f4d14bff2fbd0f",
            AES,
        ),
    ]

    @pytest.mark.parametrize("tv", _testData)
    def test1(self, tv):
        """Verify correctness of test vector"""
        s2v = _S2V.new(t2b(tv[1]), tv[3])
        for s in tv[0]:
            s2v.update(t2b(s))
        result = s2v.derive()
        assert result == t2b(tv[2])

    def test2(self):
        """Verify that no more than 127(AES) and 63(TDES)
        components are accepted."""
        key = bytes([0]) * 8 + bytes([255]) * 8
        for module in (AES, DES3):
            s2v = _S2V.new(key, module)
            max_comps = module.block_size * 8 - 1
            for _i in range(max_comps):
                s2v.update(b"XX")
            with pytest.raises(TypeError):
                s2v.update(b"YY")


class TestHKDF:
    # Test vectors from RFC5869, Appendix A
    # Each tuple is made up by:
    #       Item #0: hash module
    #       Item #1: secret
    #       Item #2: salt
    #       Item #3: context
    #       Item #4: expected result
    _test_vector = (
        (
            SHA256,
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "000102030405060708090a0b0c",
            "f0f1f2f3f4f5f6f7f8f9",
            42,
            "3cb25f25faacd57a90434f64d0362f2a" + "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" + "34007208d5b887185865",
        ),
        (
            SHA256,
            "000102030405060708090a0b0c0d0e0f"
            + "101112131415161718191a1b1c1d1e1f"
            + "202122232425262728292a2b2c2d2e2f"
            + "303132333435363738393a3b3c3d3e3f"
            + "404142434445464748494a4b4c4d4e4f",
            "606162636465666768696a6b6c6d6e6f"
            + "707172737475767778797a7b7c7d7e7f"
            + "808182838485868788898a8b8c8d8e8f"
            + "909192939495969798999a9b9c9d9e9f"
            + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            + "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
            + "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            + "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
            + "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            82,
            "b11e398dc80327a1c8e7f78c596a4934"
            + "4f012eda2d4efad8a050cc4c19afa97c"
            + "59045a99cac7827271cb41c65e590e09"
            + "da3275600c2f09b8367793a9aca3db71"
            + "cc30c58179ec3e87c14c01d5c1f3434f"
            + "1d87",
        ),
        (
            SHA256,
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            None,
            None,
            42,
            "8da4e775a563c18f715f802a063c5a31" + "b8a11f5c5ee1879ec3454e5f3c738d2d" + "9d201395faa4b61a96c8",
        ),
        (
            SHA1,
            "0b0b0b0b0b0b0b0b0b0b0b",
            "000102030405060708090a0b0c",
            "f0f1f2f3f4f5f6f7f8f9",
            42,
            "085a01ea1b10f36933068b56efa5ad81" + "a4f14b822f5b091568a9cdd4f155fda2" + "c22e422478d305f3f896",
        ),
        (
            SHA1,
            "000102030405060708090a0b0c0d0e0f"
            + "101112131415161718191a1b1c1d1e1f"
            + "202122232425262728292a2b2c2d2e2f"
            + "303132333435363738393a3b3c3d3e3f"
            + "404142434445464748494a4b4c4d4e4f",
            "606162636465666768696a6b6c6d6e6f"
            + "707172737475767778797a7b7c7d7e7f"
            + "808182838485868788898a8b8c8d8e8f"
            + "909192939495969798999a9b9c9d9e9f"
            + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            + "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
            + "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            + "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
            + "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            82,
            "0bd770a74d1160f7c9f12cd5912a06eb"
            + "ff6adcae899d92191fe4305673ba2ffe"
            + "8fa3f1a4e5ad79f3f334b3b202b2173c"
            + "486ea37ce3d397ed034c7f9dfeb15c5e"
            + "927336d0441f4c4300e2cff0d0900b52"
            + "d3b4",
        ),
        (
            SHA1,
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "",
            "",
            42,
            "0ac1af7002b3d761d1e55298da9d0506" + "b9ae52057220a306e07b6b87e8df21d0" + "ea00033de03984d34918",
        ),
        (
            SHA1,
            "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
            None,
            "",
            42,
            "2c91117204d745f3500d636a62f64f0a" + "b3bae548aa53d423b0d1f27ebba6f5e5" + "673a081d70cce7acfc48",
        ),
    )

    @pytest.mark.parametrize("tv", _test_vector)
    def test1(self, tv):
        secret, salt, info, exp = (t2b(tv[x]) for x in (1, 2, 3, 5))
        key_len, hashmod = (tv[x] for x in (4, 0))

        output = HKDF(secret, key_len, salt, hashmod, 1, info)
        assert output == exp

    def test2(self):
        ref = HKDF(b"XXXXXX", 12, b"YYYY", SHA1)

        # Same output, but this time split over 2 keys
        key1, key2 = HKDF(b"XXXXXX", 6, b"YYYY", SHA1, 2)
        assert (ref[:6], ref[6:]) == (key1, key2)

        # Same output, but this time split over 3 keys
        key1, key2, key3 = HKDF(b"XXXXXX", 4, b"YYYY", SHA1, 3)
        assert (ref[:4], ref[4:8], ref[8:]) == (key1, key2, key3)


class TestHKDFExpand:
    # The pseudorandom keys (PRK) from RFC5869, Appendix A,
    # in the same order as TestHKDF._test_vector
    _prk = (
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
        "8adae09a2a307059478d309b26c4115a224cfaf6",
        "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
        "2adccada18779e7c2077ad2eb19d3f3e731385dd",
    )

    @pytest.mark.parametrize("tv, prk", list(zip(TestHKDF._test_vector, _prk)))
    def test_rfc5869(self, tv, prk):
        hashmod, info, key_len, exp = tv[0], t2b(tv[3]), tv[4], t2b(tv[5])

        assert HKDF_expand(t2b(prk), key_len, hashmod=hashmod, num_keys=1, context=info) == exp
        assert HKDF_expand(bytearray(t2b(prk)), key_len, hashmod=hashmod, context=info) == exp
        assert HKDF_expand(memoryview(t2b(prk)), key_len, hashmod=hashmod, context=info) == exp

    def test_same_as_hkdf(self):
        master, salt = b"M" * 20, b"S" * 16
        prk = HMAC.new(salt, master, digestmod=SHA256).digest()
        for key_len, num_keys in ((16, 1), (32, 3), (100, 2)):
            assert HKDF_expand(prk, key_len, hashmod=SHA256, num_keys=num_keys, context=b"ctx") == HKDF(
                master, key_len, salt, SHA256, num_keys, b"ctx"
            )

    def test_context(self):
        prk = b"P" * 32
        ref = HKDF_expand(prk, 32, hashmod=SHA256)
        assert HKDF_expand(prk, 32, hashmod=SHA256, context=b"") == ref
        assert HKDF_expand(prk, 32, hashmod=SHA256, context=b"x") != ref

    def test_multiple_keys(self):
        prk = b"P" * 32
        ref = HKDF_expand(prk, 12, hashmod=SHA256)
        assert HKDF_expand(prk, 6, hashmod=SHA256, num_keys=2) == [ref[:6], ref[6:]]
        assert HKDF_expand(prk, 4, hashmod=SHA256, num_keys=3) == [ref[:4], ref[4:8], ref[8:]]

    def test_short_prk(self):
        with pytest.raises(ValueError, match="at least 32 bytes"):
            HKDF_expand(b"P" * 31, 16, hashmod=SHA256)
        with pytest.raises(ValueError, match="at least 20 bytes"):
            HKDF_expand(b"", 16, hashmod=SHA1)
        # Longer keys are fine
        assert len(HKDF_expand(b"P" * 100, 16, hashmod=SHA256)) == 16

    def test_keyword_only(self):
        prk = b"P" * 32
        with pytest.raises(TypeError):
            HKDF_expand(prk, 16, SHA256)
        with pytest.raises(TypeError):
            HKDF_expand(prk, 16, SHA256, 1, b"ctx")
        with pytest.raises(TypeError):
            HKDF_expand(prk, 16)

    def test_output_limit(self):
        prk = b"P" * 32
        assert len(HKDF_expand(prk, 255 * 32, hashmod=SHA256)) == 255 * 32
        assert len(HKDF_expand(prk, 255 * 16, hashmod=SHA256, num_keys=2)[1]) == 255 * 16
        with pytest.raises(ValueError):
            HKDF_expand(prk, 255 * 32 + 1, hashmod=SHA256)
        with pytest.raises(ValueError):
            HKDF_expand(prk, 128 * 32, hashmod=SHA256, num_keys=2)


class TestScrypt:
    # Test vectors taken from
    # https://tools.ietf.org/html/rfc7914
    # - password
    # - salt
    # - N
    # - r
    # - p
    data = (
        (
            "",
            "",
            16,  # 2K
            1,
            1,
            """
                    77 d6 57 62 38 65 7b 20 3b 19 ca 42 c1 8a 04 97
                    f1 6b 48 44 e3 07 4a e8 df df fa 3f ed e2 14 42
                    fc d0 06 9d ed 09 48 f8 32 6a 75 3a 0f c8 1f 17
                    e8 d3 e0 fb 2e 0d 36 28 cf 35 e2 0c 38 d1 89 06
                    """,
        ),
        (
            "password",
            "NaCl",
            1024,  # 1M
            8,
            16,
            """
                    fd ba be 1c 9d 34 72 00 78 56 e7 19 0d 01 e9 fe
                    7c 6a d7 cb c8 23 78 30 e7 73 76 63 4b 37 31 62
                    2e af 30 d9 2e 22 a3 88 6f f1 09 27 9d 98 30 da
                    c7 27 af b9 4a 83 ee 6d 83 60 cb df a2 cc 06 40
                    """,
        ),
        (
            "pleaseletmein",
            "SodiumChloride",
            16384,  # 16M
            8,
            1,
            """
                    70 23 bd cb 3a fd 73 48 46 1c 06 cd 81 fd 38 eb
                    fd a8 fb ba 90 4f 8e 3e a9 b5 43 f6 54 5d a1 f2
                    d5 43 29 55 61 3f 0f cf 62 d4 97 05 24 2a 9a f9
                    e6 1e 85 dc 0d 65 1e 40 df cf 01 7b 45 57 58 87
                    """,
        ),
        (
            "pleaseletmein",
            "SodiumChloride",
            1048576,  # 1G
            8,
            1,
            """
                    21 01 cb 9b 6a 51 1a ae ad db be 09 cf 70 f8 81
                    ec 56 8d 57 4a 2f fd 4d ab e5 ee 98 20 ad aa 47
                    8e 56 fd 8f 4b a5 d0 9f fa 1c 6d 92 7c 40 f4 c3
                    37 30 40 49 e8 a9 52 fb cb f4 5c 6f a7 7a 41 a4
                    """,
        ),
    )

    # Only the first vectors are fast
    @pytest.mark.parametrize("tv", [*data[:3], *mark_slow(data[3:])])
    def test2(self, tv):
        password = tv[0].encode("latin-1")
        salt = tv[1].encode("latin-1")
        N, r, p = tv[2:5]
        expected = t2b(tv[5])

        try:
            output = scrypt(password, salt, len(expected), N, r, p)
        except ValueError as e:
            if " 2 " in str(e) and N >= 1048576:
                pytest.skip("Not enough memory to unit test scrypt() with N=1048576")
            raise
        assert output == expected

    def test3(self):
        ref = scrypt(b"password", b"salt", 12, 16, 1, 1)

        # Same output, but this time split over 2 keys
        key1, key2 = scrypt(b"password", b"salt", 6, 16, 1, 1, 2)
        assert (ref[:6], ref[6:]) == (key1, key2)

        # Same output, but this time split over 3 keys
        key1, key2, key3 = scrypt(b"password", b"salt", 4, 16, 1, 1, 3)
        assert (ref[:4], ref[4:8], ref[8:]) == (key1, key2, key3)

    # The fast PBKDF2 used internally by scrypt must match the generic one,
    # also for passwords shorter, as long as, and longer than a SHA-256 block
    @pytest.mark.parametrize("password", [b"", b"pw", b"x" * 64, b"y" * 65, b"z" * 200])
    @pytest.mark.parametrize("dkLen", [1, 32, 33, 1000])
    def test_pbkdf2_hmac_sha256_1(self, password, dkLen):
        expected = PBKDF2(password, b"salt", dkLen, 1, hmac_hash_module=SHA256)
        assert _PBKDF2_HMAC_SHA256_1(password, b"salt", dkLen) == expected

    def test_str_password(self):
        # Strings are encoded as Latin-1
        ref = scrypt("p\xe4ss".encode("latin-1"), b"salt", 32, 16, 1, 1)
        assert scrypt("p\xe4ss", "salt", 32, 16, 1, 1) == ref


class TestScryptThreads:
    def test_threads_negative(self):
        for threads in (1.0, "2", None, True):
            with pytest.raises(TypeError):
                scrypt(b"password", b"salt", 16, 16, 1, 2, threads=threads)
        for threads in (-1, -8):
            with pytest.raises(ValueError):
                scrypt(b"password", b"salt", 16, 16, 1, 2, threads=threads)
        # Keyword only
        with pytest.raises(TypeError):
            scrypt(b"password", b"salt", 16, 16, 1, 2, 1, 2)

    @pytest.mark.parametrize("p", [1, 2, 3, 5, 16])
    def test_output_independent_of_threads(self, p):
        ref = scrypt(b"password", b"salt", 40, 64, 2, p)
        for threads in (0, 2, 3, 4, 8, 32):
            assert scrypt(b"password", b"salt", 40, 64, 2, p, threads=threads) == ref

    def test_rfc7914(self):
        # Test vector from RFC 7914 (N=1024, r=8, p=16)
        expected = t2b(
            """
            fd ba be 1c 9d 34 72 00 78 56 e7 19 0d 01 e9 fe
            7c 6a d7 cb c8 23 78 30 e7 73 76 63 4b 37 31 62
            2e af 30 d9 2e 22 a3 88 6f f1 09 27 9d 98 30 da
            c7 27 af b9 4a 83 ee 6d 83 60 cb df a2 cc 06 40
            """
        )
        assert scrypt(b"password", b"NaCl", 64, 1024, 8, 16, threads=4) == expected

    def test_p_zero(self):
        # No flows at all: as in 3.24, only the final PBKDF2 is left (with an empty salt)
        expected = PBKDF2(b"password", b"", 16, 1, hmac_hash_module=SHA256)
        for threads in (1, 4):
            assert scrypt(b"password", b"salt", 16, 16, 1, 0, threads=threads) == expected

    def test_multiple_keys(self):
        ref = scrypt(b"password", b"salt", 12, 16, 1, 4)
        keys = scrypt(b"password", b"salt", 4, 16, 1, 4, 3, threads=2)
        assert keys == [ref[:4], ref[4:8], ref[8:]]


class TestBcryptHash2:
    """_bcrypt_hash2() (two salts at once) matches two calls to _bcrypt_hash()."""

    @pytest.mark.parametrize("invert", [False, True])
    @pytest.mark.parametrize("salt_len", [1, 16, 64, 100])
    @pytest.mark.parametrize("password", [b"p", b"x" * 72])
    def test_same_output(self, invert, salt_len, password):
        from Crypto.Protocol.KDF import _bcrypt_hash, _bcrypt_hash2

        salt1 = bytes(range(salt_len))
        salt2 = bytes(255 - (i % 256) for i in range(salt_len))
        constant = b"OxychromaticBlowfishSwatDynamite"
        expected = (
            _bcrypt_hash(password, 4, salt1, constant, invert),
            _bcrypt_hash(password, 4, salt2, constant, invert),
        )
        assert _bcrypt_hash2(password, 4, salt1, salt2, constant, invert) == expected

    def test_invalid(self):
        from Crypto.Protocol.KDF import _bcrypt_hash, _bcrypt_hash2

        constant = b"OrpheanBeholderScryDoubt"
        for cost in (3, 32):
            with pytest.raises(ValueError):
                _bcrypt_hash(b"p", cost, b"s" * 16, constant, False)
            with pytest.raises(ValueError):
                _bcrypt_hash2(b"p", cost, b"s" * 16, b"t" * 16, constant, False)
        with pytest.raises(ValueError):
            _bcrypt_hash2(b"p" * 73, 4, b"s" * 16, b"t" * 16, constant, False)
        with pytest.raises(ValueError):
            _bcrypt_hash2(b"p", 4, b"s" * 16, b"t" * 15, constant, False)
        with pytest.raises(ValueError):
            _bcrypt_hash(b"p", 4, b"s" * 16, b"x" * 7, False)
        # An empty password or salt cannot fill the state of Blowfish
        with pytest.raises(ValueError):
            _bcrypt_hash(b"", 4, b"s" * 16, constant, False)
        with pytest.raises(ValueError):
            _bcrypt_hash2(b"", 4, b"s" * 16, b"t" * 16, constant, False)
        with pytest.raises(ValueError):
            _bcrypt_hash(b"p", 4, b"", constant, False)
        with pytest.raises(ValueError):
            _bcrypt_hash2(b"p", 4, b"", b"", constant, False)


class TestBcrypt:
    def test_max_cost(self):
        """The cost of the hash is checked before any hashing."""
        from Crypto.Protocol.KDF import _BCRYPT_COST_ERROR, _DEFAULT_MAX_BCRYPT_COST

        password = b"password"
        hash5 = bcrypt(password, 5)
        assert hash5[4:7] == b"05$"

        for max_cost in (5, 6, 0, None):
            bcrypt_check(password, hash5, max_cost=max_cost)
        with pytest.raises(KdfIterationLimitError) as ctx:
            bcrypt_check(password, hash5, max_cost=4)
        assert str(ctx.value) == _BCRYPT_COST_ERROR.format(cost=5, limit=4)

        # The same hash, with a cost above the default limit (never computed)
        for cost in (_DEFAULT_MAX_BCRYPT_COST + 1, 31):
            costly = hash5[:4] + b"%02d" % cost + hash5[6:]
            with pytest.raises(KdfIterationLimitError) as ctx:
                bcrypt_check(password, costly)
            expected_limit = "%d (the default)" % _DEFAULT_MAX_BCRYPT_COST
            assert str(ctx.value) == _BCRYPT_COST_ERROR.format(cost=cost, limit=expected_limit)
            with pytest.raises(KdfIterationLimitError):
                bcrypt_check(password, costly, max_cost=cost - 1)

    def test_max_cost_negative(self):
        hash5 = bcrypt(b"password", 5)
        for max_cost, exc in ((1.5, TypeError), ("10", TypeError), (True, TypeError), (-1, ValueError)):
            with pytest.raises(exc):
                bcrypt_check(b"password", hash5, max_cost=max_cost)
            # Checked even before the hash
            with pytest.raises(exc):
                bcrypt_check(b"password", b"not a hash", max_cost=max_cost)
        # Keyword only
        with pytest.raises(TypeError):
            bcrypt_check(b"password", hash5, 10)

    def test_negative_cases(self):
        with pytest.raises(ValueError):
            bcrypt(b"1" * 73, 10)
        with pytest.raises(ValueError):
            bcrypt(b"1" * 10, 3)
        with pytest.raises(ValueError):
            bcrypt(b"1" * 10, 32)
        with pytest.raises(ValueError):
            bcrypt(b"1" * 10, 4, salt=b"")
        with pytest.raises(ValueError):
            bcrypt(b"1" * 10, 4, salt=b"1")
        with pytest.raises(ValueError):
            bcrypt(b"1" * 10, 4, salt=b"1" * 17)
        with pytest.raises(ValueError):
            bcrypt(b"1\x00" * 10, 4)

    def test_bytearray_mismatch(self):
        ref = bcrypt("pwd", 4)
        bcrypt_check("pwd", ref)
        bref = bytearray(ref)
        bcrypt_check("pwd", bref)

        wrong = ref[:-1] + bytes([bref[-1] ^ 0x01])
        with pytest.raises(ValueError):
            bcrypt_check("pwd", wrong)

        wrong = b"x" + ref[1:]
        with pytest.raises(ValueError):
            bcrypt_check("pwd", wrong)

    # https://github.com/patrickfav/bcrypt/wiki/Published-Test-Vectors

    def test_empty_password(self):
        # password, cost, salt, bcrypt hash
        # fmt: off
        tvs = [
            (b"", 4, b"zVHmKQtGGQob.b/Nc7l9NO", b"$2a$04$zVHmKQtGGQob.b/Nc7l9NO8UlrYcW05FiuCj/SxsFO/ZtiN9.mNzy"),
            (b"", 5, b"zVHmKQtGGQob.b/Nc7l9NO", b"$2a$05$zVHmKQtGGQob.b/Nc7l9NOWES.1hkVBgy5IWImh9DOjKNU8atY4Iy"),
            (b"", 6, b"zVHmKQtGGQob.b/Nc7l9NO", b"$2a$06$zVHmKQtGGQob.b/Nc7l9NOjOl7l4oz3WSh5fJ6414Uw8IXRAUoiaO"),
            (b"", 7, b"zVHmKQtGGQob.b/Nc7l9NO", b"$2a$07$zVHmKQtGGQob.b/Nc7l9NOBsj1dQpBA1HYNGpIETIByoNX9jc.hOi"),
            (b"", 8, b"zVHmKQtGGQob.b/Nc7l9NO", b"$2a$08$zVHmKQtGGQob.b/Nc7l9NOiLTUh/9MDpX86/DLyEzyiFjqjBFePgO"),
        ]
        # fmt: on

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_random_password_and_salt_short_pw(self):
        # password, cost, salt, bcrypt hash
        # fmt: off
        tvs = [
            (b"<.S.2K(Zq'", 4, b"VYAclAMpaXY/oqAo9yUpku", b"$2a$04$VYAclAMpaXY/oqAo9yUpkuWmoYywaPzyhu56HxXpVltnBIfmO9tgu"),
            (b"5.rApO%5jA", 5, b"kVNDrnYKvbNr5AIcxNzeIu", b"$2a$05$kVNDrnYKvbNr5AIcxNzeIuRcyIF5cZk6UrwHGxENbxP5dVv.WQM/G"),
            (b"oW++kSrQW^", 6, b"QLKkRMH9Am6irtPeSKN5sO", b"$2a$06$QLKkRMH9Am6irtPeSKN5sObJGr3j47cO6Pdf5JZ0AsJXuze0IbsNm"),
            (b"ggJ\\KbTnDG", 7, b"4H896R09bzjhapgCPS/LYu", b"$2a$07$4H896R09bzjhapgCPS/LYuMzAQluVgR5iu/ALF8L8Aln6lzzYXwbq"),
            (b"49b0:;VkH/", 8, b"hfvO2retKrSrx5f2RXikWe", b"$2a$08$hfvO2retKrSrx5f2RXikWeFWdtSesPlbj08t/uXxCeZoHRWDz/xFe"),
            (b">9N^5jc##'", 9, b"XZLvl7rMB3EvM0c1.JHivu", b"$2a$09$XZLvl7rMB3EvM0c1.JHivuIDPJWeNJPTVrpjZIEVRYYB/mF6cYgJK"),
            (b"\\$ch)s4WXp", 10, b"aIjpMOLK5qiS9zjhcHR5TO", b"$2a$10$aIjpMOLK5qiS9zjhcHR5TOU7v2NFDmcsBmSFDt5EHOgp/jeTF3O/q"),
            (b"RYoj\\_>2P7", 12, b"esIAHiQAJNNBrsr5V13l7.", b"$2a$12$esIAHiQAJNNBrsr5V13l7.RFWWJI2BZFtQlkFyiWXjou05GyuREZa"),
        ]
        # fmt: on

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_random_password_and_salt_long_pw(self):
        # password, cost, salt, bcrypt hash
        # fmt: off
        tvs = [
            (b"^Q&\"]A`%/A(BVGt>QaX0M-#<Q148&f", 4, b"vrRP5vQxyD4LrqiLd/oWRO", b"$2a$04$vrRP5vQxyD4LrqiLd/oWROgrrGINsw3gb4Ga5x2sn01jNmiLVECl6"),
            (b"nZa!rRf\\U;OL;R?>1ghq_+\":Y0CRmY", 5, b"YuQvhokOGVnevctykUYpKu", b"$2a$05$YuQvhokOGVnevctykUYpKutZD2pWeGGYn3auyLOasguMY3/0BbIyq"),
            (b"F%uN/j>[GuB7-jB'_Yj!Tnb7Y!u^6)", 6, b"5L3vpQ0tG9O7k5gQ8nAHAe", b"$2a$06$5L3vpQ0tG9O7k5gQ8nAHAe9xxQiOcOLh8LGcI0PLWhIznsDt.S.C6"),
            (b"Z>BobP32ub\"Cfe*Q<<WUq3rc=[GJr-", 7, b"hp8IdLueqE6qFh1zYycUZ.", b"$2a$07$hp8IdLueqE6qFh1zYycUZ.twmUH8eSTPQAEpdNXKMlwms9XfKqfea"),
            (b"Ik&8N['7*[1aCc1lOm8\\jWeD*H$eZM", 8, b"2ANDTYCB9m7vf0Prh7rSru", b"$2a$08$2ANDTYCB9m7vf0Prh7rSrupqpO3jJOkIz2oW/QHB4lCmK7qMytGV6"),
            (b"O)=%3[E$*q+>-q-=tRSjOBh8\\mLNW.", 9, b"nArqOfdCsD9kIbVnAixnwe", b"$2a$09$nArqOfdCsD9kIbVnAixnwe6s8QvyPYWtQBpEXKir2OJF9/oNBsEFe"),
            (b"/MH51`!BP&0tj3%YCA;Xk%e3S`o\\EI", 10, b"ePiAc.s.yoBi3B6p1iQUCe", b"$2a$10$ePiAc.s.yoBi3B6p1iQUCezn3mraLwpVJ5XGelVyYFKyp5FZn/y.u"),
            (b"ptAP\"mcg6oH.\";c0U2_oll.OKi<!ku", 12, b"aroG/pwwPj1tU5fl9a9pkO", b"$2a$12$aroG/pwwPj1tU5fl9a9pkO4rydAmkXRj/LqfHZOSnR6LGAZ.z.jwa"),
        ]
        # fmt: on

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_same_password_and_random_salt(self):
        # password, cost, salt, bcrypt hash
        tvs = [
            (
                b'Q/A:k3DP;X@=<0"hg&9c',
                4,
                b"wbgDTvLMtyjQlNK7fjqwyO",
                b"$2a$04$wbgDTvLMtyjQlNK7fjqwyOakBoACQuYh11.VsKNarF4xUIOBWgD6S",
            ),
            (
                b'Q/A:k3DP;X@=<0"hg&9c',
                5,
                b"zbAaOmloOhxiKItjznRqru",
                b"$2a$05$zbAaOmloOhxiKItjznRqrunRqHlu3MAa7pMGv26Rr3WwyfGcwoRm6",
            ),
            (
                b'Q/A:k3DP;X@=<0"hg&9c',
                6,
                b"aOK0bWUvLI0qLkc3ti5jyu",
                b"$2a$06$aOK0bWUvLI0qLkc3ti5jyuAIQoqRzuqoK09kQqQ6Ou/YKDhW50/qa",
            ),
        ]

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_same_password_and_salt_increasing_cost_factor(self):
        # password, cost, salt, bcrypt hash
        # fmt: off
        tvs = [
            (b"o<&+X'F4AQ8H,LU,N`&r", 4, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$04$BK5u.QHk1Driey7bvnFTH.3smGwxd91PtoK2GxH5nZ7pcBsYX4lMq"),
            (b"o<&+X'F4AQ8H,LU,N`&r", 5, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$05$BK5u.QHk1Driey7bvnFTH.t5P.jZvFBMzDB1IY4PwkkRPOyVbEtFG"),
            (b"o<&+X'F4AQ8H,LU,N`&r", 6, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$06$BK5u.QHk1Driey7bvnFTH.6Ea1Z5db2p25CPXZbxb/3OyKQagg3pa"),
            (b"o<&+X'F4AQ8H,LU,N`&r", 7, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$07$BK5u.QHk1Driey7bvnFTH.sruuQi8Lhv/0LWKDvNp3AGFk7ltdkm6"),
            (b"o<&+X'F4AQ8H,LU,N`&r", 8, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$08$BK5u.QHk1Driey7bvnFTH.IE7KsaUzc4m7gzAMlyUPUeiYyACWe0q"),
            (b"o<&+X'F4AQ8H,LU,N`&r", 9, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$09$BK5u.QHk1Driey7bvnFTH.1v4Xj1dwkp44QNg0cVAoQt4FQMMrvnS"),
            (b"o<&+X'F4AQ8H,LU,N`&r", 10, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$10$BK5u.QHk1Driey7bvnFTH.ESINe9YntUMcVgFDfkC.Vbhc9vMhNX2"),
            (b"o<&+X'F4AQ8H,LU,N`&r", 12, b"BK5u.QHk1Driey7bvnFTH.", b"$2a$12$BK5u.QHk1Driey7bvnFTH.QM1/nnGe/f5cTzb6XTTi/vMzcAnycqG"),
        ]
        # fmt: on

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_long_passwords(self):
        # password, cost, salt, bcrypt hash
        tvs = [
            (
                b'g*3Q45="8NNgpT&mbMJ$Omfr.#ZeW?FP=CE$#roHd?97uL0F-]`?u73c"\\[."*)qU34@VG',
                4,
                b"T2XJ5MOWvHQZRijl8LIKkO",
                b"$2a$04$T2XJ5MOWvHQZRijl8LIKkOQKIyX75KBfuLsuRYOJz5OjwBNF2lM8a",
            ),
            (
                b'\\M+*8;&QE=Ll[>5?Ui"^ai#iQH7ZFtNMfs3AROnIncE9"BNNoEgO[[*Yk8;RQ(#S,;I+aT',
                5,
                b"wgkOlGNXIVE2fWkT3gyRoO",
                b"$2a$05$wgkOlGNXIVE2fWkT3gyRoOqWi4gbi1Wv2Q2Jx3xVs3apl1w.Wtj8C",
            ),
            (
                b"M.E1=dt<.L0Q&p;94NfGm_Oo23+Kpl@M5?WIAL.[@/:'S)W96G8N^AWb7_smmC]>7#fGoB",
                6,
                b"W9zTCl35nEvUukhhFzkKMe",
                b"$2a$06$W9zTCl35nEvUukhhFzkKMekjT9/pj7M0lihRVEZrX3m8/SBNZRX7i",
            ),
        ]

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_increasing_password_length(self):
        # password, cost, salt, bcrypt hash
        # fmt: off
        tvs = [
            (b"a", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.l4WvgHIVg17ZawDIrDM2IjlE64GDNQS"),
            (b"aa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.AyUxBk.ThHlsLvRTH7IqcG7yVHJ3SXq"),
            (b"aaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.BxOVac5xPB6XFdRc/ZrzM9FgZkqmvbW"),
            (b"aaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.Qbr209bpCtfl5hN7UQlG/L4xiD3AKau"),
            (b"aaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.oWszihPjDZI0ypReKsaDOW1jBl7oOii"),
            (b"aaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ./k.Xxn9YiqtV/sxh3EHbnOHd0Qsq27K"),
            (b"aaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.PYJqRFQbgRbIjMd5VNKmdKS4sBVOyDe"),
            (b"aaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ..VMYfzaw1wP/SGxowpLeGf13fxCCt.q"),
            (b"aaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.5B0p054nO5WgAD1n04XslDY/bqY9RJi"),
            (b"aaaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.INBTgqm7sdlBJDg.J5mLMSRK25ri04y"),
            (b"aaaaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.s3y7CdFD0OR5p6rsZw/eZ.Dla40KLfm"),
            (b"aaaaaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.Jx742Djra6Q7PqJWnTAS.85c28g.Siq"),
            (b"aaaaaaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.oKMXW3EZcPHcUV0ib5vDBnh9HojXnLu"),
            (b"aaaaaaaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.w6nIjWpDPNSH5pZUvLjC1q25ONEQpeS"),
            (b"aaaaaaaaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.k1b2/r9A/hxdwKEKurg6OCn4MwMdiGq"),
            (b"aaaaaaaaaaaaaaaa", 4, b"5DCebwootqWMCp59ISrMJ.", b"$2a$04$5DCebwootqWMCp59ISrMJ.3prCNHVX1Ws.7Hm2bJxFUnQOX9f7DFa"),
        ]
        # fmt: on

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_non_ascii_characters(self):
        # password, cost, salt, bcrypt hash
        # fmt: off
        tvs = [
            ("àèìòùÀÈÌÒÙáéíóúýÁÉÍÓÚÝðÐ", 4, b"D3qS2aoTVyqM7z8v8crLm.", b"$2a$04$D3qS2aoTVyqM7z8v8crLm.3nKt4CzBZJbyFB.ZebmfCvRw7BGs.Xm"),
            ("àèìòùÀÈÌÒÙáéíóúýÁÉÍÓÚÝðÐ", 5, b"VA1FujiOCMPkUHQ8kF7IaO", b"$2a$05$VA1FujiOCMPkUHQ8kF7IaOg7NGaNvpxwWzSluQutxEVmbZItRTsAa"),
            ("àèìòùÀÈÌÒÙáéíóúýÁÉÍÓÚÝðÐ", 6, b"TXiaNrPeBSz5ugiQlehRt.", b"$2a$06$TXiaNrPeBSz5ugiQlehRt.gwpeDQnXWteQL4z2FulouBr6G7D9KUi"),
            ("âêîôûÂÊÎÔÛãñõÃÑÕäëïöüÿ", 4, b"YTn1Qlvps8e1odqMn6G5x.", b"$2a$04$YTn1Qlvps8e1odqMn6G5x.85pqKql6w773EZJAExk7/BatYAI4tyO"),
            ("âêîôûÂÊÎÔÛãñõÃÑÕäëïöüÿ", 5, b"C.8k5vJKD2NtfrRI9o17DO", b"$2a$05$C.8k5vJKD2NtfrRI9o17DOfIW0XnwItA529vJnh2jzYTb1QdoY0py"),
            ("âêîôûÂÊÎÔÛãñõÃÑÕäëïöüÿ", 6, b"xqfRPj3RYAgwurrhcA6uRO", b"$2a$06$xqfRPj3RYAgwurrhcA6uROtGlXDp/U6/gkoDYHwlubtcVcNft5.vW"),
            ("ÄËÏÖÜŸåÅæÆœŒßçÇøØ¢¿¡€", 4, b"y8vGgMmr9EdyxP9rmMKjH.", b"$2a$04$y8vGgMmr9EdyxP9rmMKjH.wv2y3r7yRD79gykQtmb3N3zrwjKsyay"),
            ("ÄËÏÖÜŸåÅæÆœŒßçÇøØ¢¿¡€", 5, b"iYH4XIKAOOm/xPQs7xKP1u", b"$2a$05$iYH4XIKAOOm/xPQs7xKP1upD0cWyMn3Jf0ZWiizXbEkVpS41K1dcO"),
            ("ÄËÏÖÜŸåÅæÆœŒßçÇøØ¢¿¡€", 6, b"wCOob.D0VV8twafNDB2ape", b"$2a$06$wCOob.D0VV8twafNDB2apegiGD5nqF6Y1e6K95q6Y.R8C4QGd265q"),
            ("ΔημοσιεύθηκεστηνΕφημερίδατης", 4, b"E5SQtS6P4568MDXW7cyUp.", b"$2a$04$E5SQtS6P4568MDXW7cyUp.18wfDisKZBxifnPZjAI1d/KTYMfHPYO"),
            ("АБбВвГгДдЕеЁёЖжЗзИиЙйКкЛлМмН", 4, b"03e26gQFHhQwRNf81/ww9.", b"$2a$04$03e26gQFHhQwRNf81/ww9.p1UbrNwxpzWjLuT.zpTLH4t/w5WhAhC"),
            ("нОоПпРрСсТтУуФфХхЦцЧчШшЩщЪъЫыЬьЭэЮю", 4, b"PHNoJwpXCfe32nUtLv2Upu", b"$2a$04$PHNoJwpXCfe32nUtLv2UpuhJXOzd4k7IdFwnEpYwfJVCZ/f/.8Pje"),
            ("電电電島岛島兔兔兎龜龟亀國国国區区区", 4, b"wU4/0i1TmNl2u.1jIwBX.u", b"$2a$04$wU4/0i1TmNl2u.1jIwBX.uZUaOL3Rc5ID7nlQRloQh6q5wwhV/zLW"),
            ("诶比伊艾弗豆贝尔维吾艾尺开艾丝维贼德", 4, b"P4kreGLhCd26d4WIy7DJXu", b"$2a$04$P4kreGLhCd26d4WIy7DJXusPkhxLvBouzV6OXkL5EB0jux0osjsry"),
        ]
        # fmt: on

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)

    def test_special_case_salt(self):
        # password, cost, salt, bcrypt hash
        # fmt: off
        tvs = [
            ("-O_=*N!2JP", 4, b"......................", b"$2a$04$......................JjuKLOX9OOwo5PceZZXSkaLDvdmgb82"),
            ("7B[$Q<4b>U", 5, b"......................", b"$2a$05$......................DRiedDQZRL3xq5A5FL8y7/6NM8a2Y5W"),
            (">d5-I_8^.h", 6, b"......................", b"$2a$06$......................5Mq1Ng8jgDY.uHNU4h5p/x6BedzNH2W"),
            (")V`/UM/]1t", 4, b".OC/.OC/.OC/.OC/.OC/.O", b"$2a$04$.OC/.OC/.OC/.OC/.OC/.OQIvKRDAam.Hm5/IaV/.hc7P8gwwIbmi"),
            (":@t2.bWuH]", 5, b".OC/.OC/.OC/.OC/.OC/.O", b"$2a$05$.OC/.OC/.OC/.OC/.OC/.ONDbUvdOchUiKmQORX6BlkPofa/QxW9e"),
            ("b(#KljF5s\"", 6, b".OC/.OC/.OC/.OC/.OC/.O", b"$2a$06$.OC/.OC/.OC/.OC/.OC/.OHfTd9e7svOu34vi1PCvOcAEq07ST7.K"),
            ("@3YaJ^Xs]*", 4, b"eGA.eGA.eGA.eGA.eGA.e.", b"$2a$04$eGA.eGA.eGA.eGA.eGA.e.stcmvh.R70m.0jbfSFVxlONdj1iws0C"),
            ("'\"5\\!k*C(p", 5, b"eGA.eGA.eGA.eGA.eGA.e.", b"$2a$05$eGA.eGA.eGA.eGA.eGA.e.vR37mVSbfdHwu.F0sNMvgn8oruQRghy"),
            ("edEu7C?$'W", 6, b"eGA.eGA.eGA.eGA.eGA.e.", b"$2a$06$eGA.eGA.eGA.eGA.eGA.e.tSq0FN8MWHQXJXNFnHTPQKtA.n2a..G"),
            ("N7dHmg\\PI^", 4, b"999999999999999999999u", b"$2a$04$999999999999999999999uCZfA/pLrlyngNDMq89r1uUk.bQ9icOu"),
            ("\"eJuHh!)7*", 5, b"999999999999999999999u", b"$2a$05$999999999999999999999uj8Pfx.ufrJFAoWFLjapYBS5vVEQQ/hK"),
            ("ZeDRJ:_tu:", 6, b"999999999999999999999u", b"$2a$06$999999999999999999999u6RB0P9UmbdbQgjoQFEJsrvrKe.BoU6q"),
        ]
        # fmt: on

        for _idx, (password, cost, salt64, result) in enumerate(tvs):
            x = bcrypt(password, cost, salt=_bcrypt_decode(salt64))
            assert x == result
            bcrypt_check(password, result)


def _load_tests_hkdf(filename):
    def filter_algo(root):
        algo_name = root["algorithm"]
        if algo_name == "HKDF-SHA-1":
            return SHA1
        elif algo_name == "HKDF-SHA-256":
            return SHA256
        elif algo_name == "HKDF-SHA-384":
            return SHA384
        elif algo_name == "HKDF-SHA-512":
            return SHA512
        else:
            raise ValueError("Unknown algorithm " + algo_name)

    def filter_size(unit):
        return int(unit["size"])

    result = load_test_vectors_wycheproof(
        ("Protocol", "wycheproof"),
        filename,
        "Wycheproof HMAC (%s)" % filename,
        root_tag={"hash_module": filter_algo},
        unit_tag={"size": filter_size},
    )
    return result


def load_wycheproof_vectors_hkdf():
    vectors = []
    vectors += _load_tests_hkdf("hkdf_sha1_test.json")
    vectors += _load_tests_hkdf("hkdf_sha256_test.json")
    vectors += _load_tests_hkdf("hkdf_sha384_test.json")
    vectors += _load_tests_hkdf("hkdf_sha512_test.json")
    return vectors


class TestVectorsHKDFWycheproof:
    _id = "None"

    def warn(self, tv):
        if tv.warning and wycheproof_warnings():
            import warnings

            warnings.warn("Wycheproof warning: %s (%s)" % (self._id, tv.comment))

    def check_verify(self, tv):
        self._id = "Wycheproof HKDF Test #%d (%s, %s)" % (tv.id, tv.comment, tv.filename)

        try:
            key = HKDF(tv.ikm, tv.size, tv.salt, tv.hash_module, 1, tv.info)
        except ValueError:
            assert not tv.valid
        else:
            if key != tv.okm:
                assert not tv.valid
            else:
                assert tv.valid
                self.warn(tv)

    @pytest.mark.parametrize("tv", load_wycheproof_vectors_hkdf(), ids=wycheproof_id)
    def test(self, tv):
        self.check_verify(tv)


_PBKDF2_WYCHEPROOF_HASHES = {
    "PBKDF2-HMACSHA1": SHA1,
    "PBKDF2-HMACSHA224": SHA224,
    "PBKDF2-HMACSHA256": SHA256,
    "PBKDF2-HMACSHA384": SHA384,
    "PBKDF2-HMACSHA512": SHA512,
}


def _load_tests_pbkdf2(filename):
    result = load_test_vectors_wycheproof(
        ("Protocol", "wycheproof"),
        filename,
        "Wycheproof PBKDF2 (%s)" % filename,
        root_tag={"hash_module": lambda root: _PBKDF2_WYCHEPROOF_HASHES[root["algorithm"]]},
        unit_tag={
            "password": lambda unit: unhexlify(unit["password"]),
            "iterationCount": lambda unit: int(unit["iterationCount"]),
            "dkLen": lambda unit: int(unit["dkLen"]),
            "dk": lambda unit: unhexlify(unit["dk"]),
        },
    )
    return result


def load_wycheproof_vectors_pbkdf2():
    vectors = []
    for name in ("sha1", "sha224", "sha256", "sha384", "sha512"):
        vectors += _load_tests_pbkdf2("pbkdf2_hmac%s_test.json" % name)
    # The vectors with millions of iterations take seconds each
    return [tv for tv in vectors if tv.iterationCount <= 100000] + mark_slow(
        [tv for tv in vectors if tv.iterationCount > 100000]
    )


class TestVectorsPBKDF2Wycheproof:
    @pytest.mark.parametrize("tv", load_wycheproof_vectors_pbkdf2(), ids=wycheproof_id)
    def test(self, tv):
        # All the vectors are valid
        assert tv.valid
        key = PBKDF2(tv.password, tv.salt, tv.dkLen, count=tv.iterationCount, hmac_hash_module=tv.hash_module)
        assert key == tv.dk


def load_hash_by_name(hash_name):
    return __import__("Crypto.Hash." + hash_name, globals(), locals(), ["new"])


def _load_sp800_108_counter_vectors():
    test_vectors_sp800_108_counter = (
        load_test_vectors(
            ("Protocol",),
            "KDF_SP800_108_COUNTER.txt",
            "NIST SP 800 108 KDF Counter Mode",
            {"count": lambda x: int(x)},
        )
        or []
    )

    params = []
    mac_type = None
    for idx, tv in enumerate(test_vectors_sp800_108_counter):
        if isinstance(tv, str):
            res = re.match(r"\[HMAC-(SHA-[0-9]+)\]", tv)
            if res:
                hash_name = res.group(1).replace("-", "")
                hash_module = load_hash_by_name(hash_name)
                mac_type = "hmac"
                continue
            res = re.match(r"\[CMAC-AES-128\]", tv)
            if res:
                mac_type = "cmac"
                continue
            assert res

        if mac_type == "hmac":

            def prf(s, x, hash_module=hash_module):
                return HMAC.new(s, x, hash_module).digest()
        elif mac_type == "cmac":

            def prf(s, x, hash_module=hash_module):
                return CMAC.new(s, x, AES).digest()

            continue

        params.append(pytest.param(prf, tv.kin, tv.label, tv.context, tv.kout, id=str(idx)))
    return params


class TestSP800_108_Counter:
    def test_zeroes(self):
        def prf(s, x):
            return HMAC.new(s, x, SHA256).digest()

        # The zero byte after the label separates it from the context
        for label in (b"A\x00B", bytearray(b"A\x00B"), memoryview(b"A\x00B")):
            with pytest.raises(ValueError):
                SP800_108_Counter(b"0" * 16, 1, prf, label=label)

        # The context can contain zero bytes: PRF([1] || Label || 0x00 || Context || [L])
        key = SP800_108_Counter(b"0" * 16, 16, prf, label=b"L", context=b"A\x00B")
        expected = prf(b"0" * 16, b"\x00\x00\x00\x01" + b"L" + b"\x00" + b"A\x00B" + b"\x00\x00\x00\x80")
        assert key == expected[:16]

        # A label without zero bytes gives the same key whatever its type
        for label in (bytearray(b"L"), memoryview(b"L")):
            assert SP800_108_Counter(b"0" * 16, 16, prf, label=label, context=b"A\x00B") == key

    def test_multiple_keys(self):
        def prf(s, x):
            return HMAC.new(s, x, SHA256).digest()

        key = b"0" * 16
        expected = SP800_108_Counter(key, 2 * 3 * 23, prf)
        for r in (1, 2, 3, 23):
            dks = SP800_108_Counter(key, r, prf, 138 // r)
            assert len(dks) == 138 // r
            assert len(dks[0]) == r
            assert b"".join(dks) == expected

    @pytest.mark.parametrize("prf, kin, label, context, kout", _load_sp800_108_counter_vectors())
    def test_kdf_sp800_108_counter(self, prf, kin, label, context, kout):
        result = SP800_108_Counter(kin, len(kout), prf, 1, label, context)
        assert len(result) == len(kout)
        assert result == kout


def _prf_sha256(s, x):
    return HMAC.new(s, x, SHA256).digest()


# The functions that derive one or more keys, called with (key_len, num_keys)
_MULTI_KEY_KDFS = {
    "HKDF": lambda key_len, num_keys: HKDF(b"M" * 32, key_len, None, SHA256, num_keys),
    "HKDF_expand": lambda key_len, num_keys: HKDF_expand(
        b"P" * 32, key_len, hashmod=SHA256, num_keys=num_keys
    ),
    "scrypt": lambda key_len, num_keys: scrypt(b"pw", b"salt", key_len, 16, 1, 1, num_keys),
    "SP800_108_Counter": lambda key_len, num_keys: SP800_108_Counter(
        b"K" * 32, key_len, _prf_sha256, num_keys
    ),
}


class TestNumKeys:
    @pytest.mark.parametrize("kdf", _MULTI_KEY_KDFS.values(), ids=_MULTI_KEY_KDFS.keys())
    @pytest.mark.parametrize("key_len, num_keys", [(16, 0), (16, -1), (0, 1), (0, 2), (-4, 3)])
    def test_not_positive(self, kdf, key_len, num_keys):
        # No empty keys, and no empty list of keys
        with pytest.raises(ValueError, match="at least 1"):
            kdf(key_len, num_keys)

    @pytest.mark.parametrize("kdf", _MULTI_KEY_KDFS.values(), ids=_MULTI_KEY_KDFS.keys())
    def test_return_types(self, kdf):
        # Same types at runtime as in the typing test below
        assert isinstance(kdf(16, 1), bytes)
        for num_keys in (2, 3, 4, 16, 17):
            keys = kdf(4, num_keys)
            assert isinstance(keys, list) and len(keys) == num_keys
            assert all(isinstance(k, bytes) and len(k) == 4 for k in keys)

    def test_static_types(self) -> None:
        # Checked by mypy only: a literal count of 1 (or none) gives bytes,
        # a literal count from 2 to 16 a list, and any other integer either of them
        if TYPE_CHECKING:
            n = int("3")
            m, p, k = b"M" * 32, b"P" * 32, b"K" * 32

            assert_type(HKDF(m, 16, None, SHA256), bytes)
            assert_type(HKDF(m, 16, None, SHA256, 1), bytes)
            assert_type(HKDF(m, 16, None, SHA256, 2), list[bytes])
            assert_type(HKDF(m, 16, None, SHA256, 3), list[bytes])
            assert_type(HKDF(m, 16, None, SHA256, 4), list[bytes])
            assert_type(HKDF(m, 16, None, SHA256, n), Union[bytes, list[bytes]])

            assert_type(HKDF_expand(p, 16, hashmod=SHA256), bytes)
            assert_type(HKDF_expand(p, 16, hashmod=SHA256, num_keys=1), bytes)
            assert_type(HKDF_expand(p, 16, hashmod=SHA256, num_keys=2), list[bytes])
            assert_type(HKDF_expand(p, 16, hashmod=SHA256, num_keys=3), list[bytes])
            assert_type(HKDF_expand(p, 16, hashmod=SHA256, num_keys=4), list[bytes])
            assert_type(HKDF_expand(p, 16, hashmod=SHA256, num_keys=n), Union[bytes, list[bytes]])

            assert_type(scrypt(b"pw", b"salt", 16, 16, 1, 1), bytes)
            assert_type(scrypt(b"pw", b"salt", 16, 16, 1, 1, 1), bytes)
            assert_type(scrypt(b"pw", b"salt", 16, 16, 1, 1, 2), list[bytes])
            assert_type(scrypt(b"pw", b"salt", 16, 16, 1, 1, 3), list[bytes])
            assert_type(scrypt(b"pw", b"salt", 16, 16, 1, 1, 4, threads=2), list[bytes])
            assert_type(scrypt(b"pw", b"salt", 16, 16, 1, 1, n), Union[bytes, list[bytes]])

            assert_type(SP800_108_Counter(k, 16, _prf_sha256), bytes)
            assert_type(SP800_108_Counter(k, 16, _prf_sha256, 1), bytes)
            assert_type(SP800_108_Counter(k, 16, _prf_sha256, 2), list[bytes])
            assert_type(SP800_108_Counter(k, 16, _prf_sha256, 3), list[bytes])
            assert_type(SP800_108_Counter(k, 16, _prf_sha256, 4, b"label"), list[bytes])
            assert_type(SP800_108_Counter(k, 16, _prf_sha256, n), Union[bytes, list[bytes]])
