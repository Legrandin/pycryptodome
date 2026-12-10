# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Self-test for Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 (NIST SP 800-232)"""

import random

import pytest

from Crypto.Hash import HMAC, AsconCXOF128, AsconHash256, AsconXOF128
from Crypto.SelfTest.loader import load_test_vectors
from Crypto.SelfTest.st_common import mark_slow_except

# From the KAT files of the reference implementation (count, Msg, [Z,] MD),
# so that some vectors are tested even without the package pycryptodome-test-vectors
_hash_vectors = [
    (1, "", "0B3BE5850F2F6B98CAF29F8FDEA89B64A1FA70AA249B8F839BD53BAA304D92B2"),
    (8, "00010203040506", "3E4D273BA69B3B9C53216107E88B75CDBEEDBCBF8FAF0219C3928AB62B116577"),
    (9, "0001020304050607", "B88E497AE8E6FB641B87EF622EB8F2FCA0ED95383F7FFEBE167ACF1099BA764F"),
    (
        17,
        "000102030405060708090A0B0C0D0E0F",
        "3158C1940A2FBADBD68AB661777859B94A689E4EFC375911467ADDD641835C38",
    ),
]

_xof_vectors = [
    (
        1,
        "",
        "473D5E6164F58B39DFD84AACDB8AE42EC2D91FED33388EE0D960D9B3993295C6"
        "AD77855A5D3B13FE6AD9E6098988373AF7D0956D05A8F1665D2C67D1A3AD10FF",
    ),
    (
        9,
        "0001020304050607",
        "8D1886F5D3EC4AF8D15B44BC62B74DA6EA91BC28FB82F9C34079B5ED6E38B6C9"
        "51803D7DFB3C5E512A0EF5E4060062A6FD067F9C73EF9BEE527411BDA67FC896",
    ),
    (
        33,
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        "2E5F3403F4171471CC7934B51982CECE8D6628435DB70E89880F3BE4E0B7B052"
        "32DFE63C44A836D771337C9C5A2688D1B71ECABE0D5C2006FEF36EF3186138AD",
    ),
]

_cxof_vectors = [
    (
        1,
        "",
        "",
        "4F50159EF70BB3DAD8807E034EAEBD44C4FA2CBBC8CF1F05511AB66CDCC52990"
        "5CA12083FC186AD899B270B1473DC5F7EC88D1052082DCDFE69FB75D269E7B74",
    ),
    (
        2,
        "",
        "10",
        "0C93A483E7D574D49FE52CCE03EE646117977D57A8AA57704AB4DAF44B501430"
        "FF6AC11A5D1FD6F2154B5C65728268270C8BB578508487B8965718ADA6272FD6",
    ),
    (
        307,
        "000102030405060708",
        "101112131415161718",
        "75BA4455E500E37946C81FDDF6A5E168A94F18D1B31C7927D109736A8A33887E"
        "3D7E189E569ACD8508F075E06E89C72877AFB39133EFE2A518DF33BD6D2499CA",
    ),
    (
        1089,
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        "101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F",
        "F22E68AFDBC5CED421B3679E8606666B1E9F080EF42A70EF9BC32D764DDDF27F"
        "CD879490428977C5AC7D7DB6CB16C9E26A2CEA1586EC0AE2AA5C8B0135CFC38C",
    ),
]


def _ids(vector):
    return str(vector[0])


class TestVectorsInline:
    @pytest.mark.parametrize("vector", _hash_vectors, ids=_ids)
    def test_hash256(self, vector):
        msg, md = bytes.fromhex(vector[1]), bytes.fromhex(vector[2])
        assert AsconHash256.new(msg).digest() == md
        assert AsconHash256.digest(msg) == md

    @pytest.mark.parametrize("vector", _xof_vectors, ids=_ids)
    def test_xof128(self, vector):
        msg, md = bytes.fromhex(vector[1]), bytes.fromhex(vector[2])
        assert AsconXOF128.new(msg).read(len(md)) == md

    @pytest.mark.parametrize("vector", _cxof_vectors, ids=_ids)
    def test_cxof128(self, vector):
        msg, z, md = (bytes.fromhex(x) for x in vector[1:])
        assert AsconCXOF128.new(msg, custom=z).read(len(md)) == md


def _load(filename, description):
    return load_test_vectors(("Hash", "Ascon"), filename, description, {"count": int}) or []


def _load_kat(filename, description):
    # About 1000 vectors each: a sample of them when the slow tests are skipped
    return mark_slow_except(_load(filename, description), 33)


def _tv_id(tv):
    return str(tv.count)


class TestVectorsFiles:
    @pytest.mark.parametrize("tv", _load_kat("LWC_HASH_KAT_128_256.txt", "Ascon-Hash256 KAT"), ids=_tv_id)
    def test_hash256_kat(self, tv):
        assert AsconHash256.new(tv.msg).digest() == tv.md
        assert AsconHash256.digest(tv.msg) == tv.md

    @pytest.mark.parametrize("tv", _load("acvp_hash256.txt", "Ascon-Hash256 ACVP"), ids=_tv_id)
    def test_hash256_acvp(self, tv):
        assert AsconHash256.new(tv.msg).digest() == tv.md
        assert AsconHash256.digest(tv.msg) == tv.md

    @pytest.mark.parametrize("tv", _load_kat("LWC_XOF_KAT_128_512.txt", "Ascon-XOF128 KAT"), ids=_tv_id)
    def test_xof128_kat(self, tv):
        assert AsconXOF128.new(tv.msg).read(len(tv.md)) == tv.md

    @pytest.mark.parametrize("tv", _load("acvp_xof128.txt", "Ascon-XOF128 ACVP"), ids=_tv_id)
    def test_xof128_acvp(self, tv):
        assert AsconXOF128.new(tv.msg).read(len(tv.md)) == tv.md

    @pytest.mark.parametrize("tv", _load_kat("LWC_CXOF_KAT_128_512.txt", "Ascon-CXOF128 KAT"), ids=_tv_id)
    def test_cxof128_kat(self, tv):
        assert AsconCXOF128.new(tv.msg, custom=tv.z).read(len(tv.md)) == tv.md

    @pytest.mark.parametrize("tv", _load("acvp_cxof128.txt", "Ascon-CXOF128 ACVP"), ids=_tv_id)
    def test_cxof128_acvp(self, tv):
        assert AsconCXOF128.new(tv.msg, custom=tv.z).read(len(tv.md)) == tv.md


class TestHash256:
    def test_digest_size(self):
        assert AsconHash256.new().digest_size == 32
        assert len(AsconHash256.new().digest()) == 32

    def test_update(self):
        pieces = [bytes([10]) * 200, bytes([20]) * 300]
        h = AsconHash256.new()
        h.update(pieces[0]).update(pieces[1])
        assert h.digest() == AsconHash256.new(pieces[0] + pieces[1]).digest()

    def test_chunks(self):
        rng = random.Random(1)
        for _ in range(100):
            msg = rng.randbytes(rng.randrange(0, 100))
            h = AsconHash256.new()
            pos = 0
            while pos < len(msg):
                size = rng.randrange(0, 20)
                h.update(msg[pos : pos + size])
                pos += size
            assert h.digest() == AsconHash256.digest(msg)

    def test_hexdigest(self):
        h = AsconHash256.new(b"abc")
        assert bytes.fromhex(h.hexdigest()) == h.digest()

    def test_update_after_digest(self):
        h = AsconHash256.new(b"abc")
        h.digest()
        with pytest.raises(TypeError):
            h.update(b"def")

        h = AsconHash256.new(b"abc", update_after_digest=True)
        d1 = h.digest()
        assert h.digest() == d1
        h.update(b"def")
        assert h.digest() == AsconHash256.digest(b"abcdef")

    def test_copy(self):
        h = AsconHash256.new(b"abc")
        h2 = h.copy()
        h.update(b"x")
        h2.update(b"y")
        assert h.digest() == AsconHash256.digest(b"abcx")
        assert h2.digest() == AsconHash256.digest(b"abcy")

        # The copy keeps the restriction on update() after digest()
        h3 = h.copy()
        with pytest.raises(TypeError):
            h3.update(b"z")

    def test_new(self):
        h = AsconHash256.new(b"abc", update_after_digest=True)
        h2 = h.new(b"def")
        assert h2.digest() == AsconHash256.digest(b"def")
        h2.update(b"g")

    def test_types(self):
        for data in (bytearray(b"abc"), memoryview(b"abc")):
            assert AsconHash256.new(data).digest() == AsconHash256.digest(b"abc")
            assert AsconHash256.digest(data) == AsconHash256.digest(b"abc")
        with pytest.raises(TypeError):
            AsconHash256.new().update("abc")
        with pytest.raises(TypeError):
            AsconHash256.digest("abc")

    def test_not_xof(self):
        # Ascon-Hash256 is not the first 32 bytes of Ascon-XOF128
        assert AsconHash256.digest(b"abc") != AsconXOF128.new(b"abc").read(32)

    def test_no_hmac(self):
        # HMAC with Ascon-Hash256 is not approved (SP 800-232, Section 6)
        with pytest.raises(ValueError, match="incompatible to HMAC"):
            HMAC.new(b"key", digestmod=AsconHash256)


@pytest.mark.parametrize("xof", ["XOF128", "CXOF128"])
class TestXOF:
    def new(self, xof, data=None):
        if xof == "XOF128":
            return AsconXOF128.new(data)
        return AsconCXOF128.new(data, custom=b"custom")

    def test_new_positive(self, xof):
        xof1 = self.new(xof)
        xof2 = self.new(xof, b"90")
        xof3 = self.new(xof).update(b"90")
        assert xof1.read(10) != xof2.read(10)
        xof3.read(10)
        assert xof2.read(10) == xof3.read(10)

    def test_read_in_pieces(self, xof):
        rng = random.Random(2)
        expected = self.new(xof, b"msg").read(300)
        for _ in range(20):
            x = self.new(xof, b"msg")
            out = b""
            while len(out) < 300:
                out += x.read(min(rng.randrange(0, 20), 300 - len(out)))
            assert out == expected

    def test_chunks(self, xof):
        rng = random.Random(3)
        for _ in range(50):
            msg = rng.randbytes(rng.randrange(0, 100))
            x = self.new(xof)
            pos = 0
            while pos < len(msg):
                size = rng.randrange(0, 20)
                x.update(msg[pos : pos + size])
                pos += size
            assert x.read(40) == self.new(xof, msg).read(40)

    def test_update_after_read(self, xof):
        x = self.new(xof, b"rrrr")
        x.read(90)
        with pytest.raises(TypeError):
            x.update(b"ttt")

    def test_read_negative(self, xof):
        x = self.new(xof)
        for bad in (True, False, 1.0, "1", None):
            with pytest.raises(TypeError):
                x.read(bad)
        with pytest.raises(ValueError):
            x.read(-1)

        # A rejected read() does not start squeezing
        x.update(b"abc")
        assert x.read(10) == self.new(xof, b"abc").read(10)

    def test_read_zero(self, xof):
        x = self.new(xof, b"abc")
        assert x.read(0) == b""
        assert x.read(10) == self.new(xof, b"abc").read(10)

    def test_copy(self, xof):
        x = self.new(xof, b"rrrr")
        x2 = x.copy()
        assert x.read(90) == x2.read(90)

        # A copy while squeezing continues from the same point
        x3 = x.copy()
        assert x.read(13) == x3.read(13)
        with pytest.raises(TypeError):
            x3.update(b"a")

    def test_new_method(self, xof):
        x = self.new(xof, b"abc")
        x.read(5)
        assert x.new(b"def").read(20) == self.new(xof, b"def").read(20)

    def test_types(self, xof):
        for data in (bytearray(b"abc"), memoryview(b"abc")):
            assert self.new(xof, data).read(20) == self.new(xof, b"abc").read(20)
        with pytest.raises(TypeError):
            self.new(xof).update("abc")


class TestCXOF128:
    def test_custom_default(self):
        assert AsconCXOF128.new(b"abc").read(32) == AsconCXOF128.new(b"abc", custom=b"").read(32)

    def test_custom_matters(self):
        outputs = {AsconCXOF128.new(b"abc", custom=z).read(32) for z in (b"", b"\x00", b"a", b"b", b"ab")}
        assert len(outputs) == 5

        # The customization string is not a prefix of the message
        assert AsconCXOF128.new(b"bc", custom=b"a").read(32) != AsconCXOF128.new(b"abc").read(32)

    def test_not_xof128(self):
        # An empty customization string is not Ascon-XOF128 (different IV)
        assert AsconCXOF128.new(b"abc").read(32) != AsconXOF128.new(b"abc").read(32)

    def test_custom_length(self):
        for size in (0, 1, 8, 255, 256):
            AsconCXOF128.new(b"abc", custom=b"z" * size).read(16)
        for size in (257, 1000):
            with pytest.raises(ValueError, match="at most 256 bytes"):
                AsconCXOF128.new(b"abc", custom=b"z" * size)

    def test_custom_types(self):
        expected = AsconCXOF128.new(b"abc", custom=b"z").read(16)
        for z in (bytearray(b"z"), memoryview(b"z")):
            assert AsconCXOF128.new(b"abc", custom=z).read(16) == expected
        with pytest.raises(TypeError):
            AsconCXOF128.new(b"abc", custom="z")

    def test_new_keeps_custom(self):
        x = AsconCXOF128.new(b"abc", custom=b"z")
        assert x.new(b"def").read(16) == AsconCXOF128.new(b"def", custom=b"z").read(16)
