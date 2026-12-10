# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Self-test for Ascon-AEAD128 (NIST SP 800-232)"""

import random

import pytest

from Crypto.Cipher import Ascon
from Crypto.SelfTest.loader import load_test_vectors, load_test_vectors_wycheproof, wycheproof_id
from Crypto.SelfTest.st_common import mark_slow_except
from Crypto.Util.strxor import strxor

KEY = bytes(range(16))
NONCE = bytes(range(16, 32))

# (count, plaintext, associated data, ciphertext || tag), from LWC_AEAD_KAT_128_128.txt
# of the reference implementation (the key and nonce are KEY and NONCE),
# so that some vectors are tested even without the package pycryptodome-test-vectors
_kat_vectors = [
    (1, "", "", "4F9C278211BEC9316BF68F46EE8B2EC6"),
    (17, "", "303132333435363738393A3B3C3D3E3F", "E4230CDB8330EE9DC0CFD7C7B346E6DC"),
    (18, "", "303132333435363738393A3B3C3D3E3F40", "BD8851CD3AF9847844839A791DD70E8C"),
    (
        529,
        "202122232425262728292A2B2C2D2E2F",
        "",
        "E8C3DEEE246CC5EAE3E872313897A2BB9EAA915C9DD3245D77048F24D46D27A7",
    ),
    (
        562,
        "202122232425262728292A2B2C2D2E2F30",
        "",
        "E8C3DEEE246CC5EAE3E872313897A2BB60301002539D456275DD0B0CEAB3B23844",
    ),
    (
        1089,
        "202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F",
        "303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F",
        "CB34D04660A66DBFBE9C856601F5B8AA51A499B55AC8F7FBEFBC331A613EE9CDFD191750A47F211C0A15ED28173D7CAA",
    ),
]


class TestVectorsInline:
    @pytest.mark.parametrize("vector", _kat_vectors, ids=lambda v: str(v[0]))
    def test_kat(self, vector):
        _, pt, ad, ct_tag = (bytes.fromhex(x) if isinstance(x, str) else x for x in vector)
        ct, tag = ct_tag[:-16], ct_tag[-16:]

        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(ad)
        assert cipher.encrypt_and_digest(pt) == (ct, tag)

        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(ad)
        assert cipher.decrypt_and_verify(ct, tag) == pt

    # From the NIST ACVP sample vectors (tcId 4, 212):
    # nonce masking with a tag of 83 bits, and no masking with a tag of 39 bits,
    # where only the whole bytes of the tag are compared
    def test_acvp_nonce_masking(self):
        k1 = bytes.fromhex("A5F07783880899A92B679F65E294A440")
        k2 = bytes.fromhex("12790C59CEDACB0520B22438983A833C")
        key = k1 + k2
        cipher = Ascon.new(key, nonce=bytes.fromhex("A2C174F5EA0C641983EB3F2C8AE16649"), mac_len=10)
        cipher.update(bytes.fromhex("E35A3A2F"))
        ct, tag = cipher.encrypt_and_digest(bytes.fromhex("93A7"))
        assert ct.hex() == "8ac7"
        assert tag.hex() == "9f6965f2b6e743f55218"

    def test_acvp_short_tag(self):
        key = bytes.fromhex("50F811BDA3F55B32ACA7B101EF54F914")
        cipher = Ascon.new(key, nonce=bytes.fromhex("7EB0301287FE2F07931F9FA2B2364497"), mac_len=4)
        cipher.update(bytes.fromhex("5BB3"))
        ct, tag = cipher.encrypt_and_digest(bytes.fromhex("9B"))
        assert ct.hex() == "33"
        assert tag.hex() == "0c7476b1"


def _load_kat():
    tvs = load_test_vectors(
        ("Cipher", "Ascon"), "LWC_AEAD_KAT_128_128.txt", "Ascon-AEAD128 KAT", {"count": int}
    )
    # 1089 vectors: a sample of them when the slow tests are skipped
    return mark_slow_except(tvs or [], 33)


def _load_acvp():
    tvs = load_test_vectors(("Cipher", "Ascon"), "acvp_aead128.txt", "Ascon-AEAD128 ACVP", {"count": int})
    return tvs or []


def _tv_id(tv):
    return str(tv.count)


class TestVectorsFiles:
    @pytest.mark.parametrize("tv", _load_kat(), ids=_tv_id)
    def test_kat(self, tv):
        ct, tag = tv.ct[:-16], tv.ct[-16:]

        cipher = Ascon.new(tv.key, nonce=tv.nonce)
        cipher.update(tv.ad)
        assert cipher.encrypt_and_digest(tv.pt) == (ct, tag)

        cipher = Ascon.new(tv.key, nonce=tv.nonce)
        cipher.update(tv.ad)
        assert cipher.decrypt_and_verify(ct, tag) == tv.pt

    @pytest.mark.parametrize("tv", _load_acvp(), ids=_tv_id)
    def test_acvp(self, tv):
        key = tv.key + getattr(tv, "key2", b"")

        cipher = Ascon.new(key, nonce=tv.nonce, mac_len=len(tv.tag))
        cipher.update(tv.ad)
        assert cipher.encrypt_and_digest(tv.pt) == (tv.ct, tv.tag)

        cipher = Ascon.new(key, nonce=tv.nonce, mac_len=len(tv.tag))
        cipher.update(tv.ad)
        assert cipher.decrypt_and_verify(tv.ct, tv.tag) == tv.pt

        cipher = Ascon.new(key, nonce=tv.nonce, mac_len=len(tv.tag))
        cipher.update(tv.ad)
        with pytest.raises(ValueError):
            cipher.decrypt_and_verify(tv.ct, strxor(tv.tag, b"\x00" * (len(tv.tag) - 1) + b"\x01"))


def _load_wycheproof():
    return load_test_vectors_wycheproof(
        ("Cipher", "wycheproof"),
        "ascon_sp800_232_aead128_test.json",
        "Wycheproof Ascon-AEAD128",
    )


class TestVectorsWycheproof:
    """All vectors have a 16-byte key, nonce and tag. The invalid ones
    have one bit changed in the tag, ciphertext, key, nonce or AD."""

    @pytest.mark.parametrize("tv", _load_wycheproof(), ids=wycheproof_id)
    def test(self, tv):
        if tv.valid:
            cipher = Ascon.new(tv.key, nonce=tv.iv)
            cipher.update(tv.aad)
            assert cipher.encrypt_and_digest(tv.msg) == (tv.ct, tv.tag)

        cipher = Ascon.new(tv.key, nonce=tv.iv)
        cipher.update(tv.aad)
        try:
            pt = cipher.decrypt_and_verify(tv.ct, tv.tag)
        except ValueError:
            assert not tv.valid
        else:
            assert tv.valid
            assert pt == tv.msg


class TestNonceMasking:
    def test_definition(self):
        """E(K1 || K2, N, A, P) = Ascon-AEAD128.enc(K1, N ^ K2, A, P)  (Section 4.2.2)"""
        rng = random.Random(1)
        for size in (0, 1, 15, 16, 17, 100):
            k1, k2, nonce = rng.randbytes(16), rng.randbytes(16), rng.randbytes(16)
            ad, msg = rng.randbytes(size), rng.randbytes(size)

            cipher = Ascon.new(k1 + k2, nonce=nonce)
            cipher.update(ad)
            result = cipher.encrypt_and_digest(msg)

            cipher = Ascon.new(k1, nonce=strxor(nonce, k2))
            cipher.update(ad)
            assert cipher.encrypt_and_digest(msg) == result

    def test_nonce_attribute(self):
        # The nonce attribute is the nonce given, not the masked one
        key, nonce = bytes(range(32)), b"N" * 16
        cipher = Ascon.new(key, nonce=nonce)
        assert cipher.nonce == nonce

        cipher = Ascon.new(key)
        ct, tag = cipher.encrypt_and_digest(b"data")
        assert Ascon.new(key, nonce=cipher.nonce).decrypt_and_verify(ct, tag) == b"data"

    def test_different_from_plain(self):
        key, nonce = bytes(range(32)), b"N" * 16
        assert Ascon.new(key, nonce=nonce).digest() != Ascon.new(key[:16], nonce=nonce).digest()


@pytest.mark.parametrize("key_len", [16, 32])
class TestChunks:
    """The associated data and the message can be split in any way"""

    def test_chunks(self, key_len):
        rng = random.Random(key_len)
        key = rng.randbytes(key_len)
        nonce = rng.randbytes(16)

        def pieces(data):
            result, pos = [], 0
            while pos < len(data):
                size = rng.randrange(0, 40)
                result.append(data[pos : pos + size])
                pos += size
            return result

        for _ in range(200):
            ad = rng.randbytes(rng.randrange(0, 150))
            msg = rng.randbytes(rng.randrange(0, 150))

            cipher = Ascon.new(key, nonce=nonce)
            cipher.update(ad)
            ct, tag = cipher.encrypt_and_digest(msg)

            cipher = Ascon.new(key, nonce=nonce)
            for piece in pieces(ad):
                cipher.update(piece)
            assert b"".join(cipher.encrypt(piece) for piece in pieces(msg)) == ct
            assert cipher.digest() == tag

            cipher = Ascon.new(key, nonce=nonce)
            for piece in pieces(ad):
                cipher.update(piece)
            assert b"".join(cipher.decrypt(piece) for piece in pieces(ct)) == msg
            cipher.verify(tag)

    def test_truncated_tags(self, key_len):
        key = b"K" * key_len
        full = Ascon.new(key, nonce=NONCE).digest()
        for mac_len in range(4, 17):
            # A truncated tag is the beginning of the full tag (Section 4.2.1)
            assert Ascon.new(key, nonce=NONCE, mac_len=mac_len).digest() == full[:mac_len]


class TestAPI:
    def test_loopback(self):
        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"header")
        ct, tag = cipher.encrypt_and_digest(b"message" * 10)
        assert len(ct) == 70 and len(tag) == 16

        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"header")
        assert cipher.decrypt_and_verify(ct, tag) == b"message" * 10

    def test_key_length(self):
        for size in (0, 15, 17, 24, 31, 33, 64):
            with pytest.raises(ValueError, match="key of 16 bytes"):
                Ascon.new(b"K" * size, nonce=NONCE)

    def test_nonce_length(self):
        for size in (0, 12, 15, 17, 32):
            with pytest.raises(ValueError, match="nonce of 16 bytes"):
                Ascon.new(KEY, nonce=b"N" * size)

    def test_random_nonce(self):
        cipher1 = Ascon.new(KEY)
        cipher2 = Ascon.new(KEY)
        assert len(cipher1.nonce) == 16
        assert cipher1.nonce != cipher2.nonce

        # The nonce attribute is the one used
        ct, tag = cipher1.encrypt_and_digest(b"data")
        cipher = Ascon.new(KEY, nonce=cipher1.nonce)
        assert cipher.decrypt_and_verify(ct, tag) == b"data"

    def test_nonce_attribute(self):
        nonce = bytearray(NONCE)
        cipher = Ascon.new(KEY, nonce=nonce)
        assert cipher.nonce == NONCE and isinstance(cipher.nonce, bytes)

    def test_types(self):
        with pytest.raises(TypeError):
            Ascon.new("K" * 16)
        with pytest.raises(TypeError):
            Ascon.new(KEY, nonce="N" * 16)
        with pytest.raises(TypeError):
            Ascon.new(KEY, NONCE)  # type: ignore[misc]
        cipher = Ascon.new(KEY)
        with pytest.raises(TypeError):
            cipher.update("text")
        with pytest.raises(TypeError):
            cipher.encrypt("text")

    def test_mac_len(self):
        for mac_len in (0, 1, 3, 17, 32):
            with pytest.raises(ValueError, match="between 4 and 16"):
                Ascon.new(KEY, nonce=NONCE, mac_len=mac_len)
        for mac_len in (True, 8.0, "8", None):
            with pytest.raises(TypeError):
                Ascon.new(KEY, nonce=NONCE, mac_len=mac_len)
        for mac_len in range(4, 17):
            cipher = Ascon.new(KEY, nonce=NONCE, mac_len=mac_len)
            ct, tag = cipher.encrypt_and_digest(b"data")
            assert len(tag) == mac_len
            assert Ascon.new(KEY, nonce=NONCE, mac_len=mac_len).decrypt_and_verify(ct, tag) == b"data"

    def test_invalid_mac(self):
        cipher = Ascon.new(KEY, nonce=NONCE)
        ct, tag = cipher.encrypt_and_digest(b"data")
        for bad_tag in (tag[:-1] + bytes([tag[-1] ^ 1]), tag[:15], tag[:8], tag + b"\x00", b""):
            cipher = Ascon.new(KEY, nonce=NONCE)
            with pytest.raises(ValueError, match="MAC check failed"):
                cipher.decrypt_and_verify(ct, bad_tag)

        # Any modification of the key, nonce, associated data or ciphertext
        for key, nonce, ad, data in (
            (b"k" + KEY[1:], NONCE, b"", ct),
            (KEY, b"n" + NONCE[1:], b"", ct),
            (KEY, NONCE, b"\x00", ct),
            (KEY, NONCE, b"", ct[:-1] + bytes([ct[-1] ^ 0x80])),
            (KEY, NONCE, b"", ct[:-1]),
        ):
            cipher = Ascon.new(key, nonce=nonce)
            cipher.update(ad)
            with pytest.raises(ValueError, match="MAC check failed"):
                cipher.decrypt_and_verify(data, tag)

    def test_hex_mac(self):
        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.encrypt(b"data")
        hex_tag = cipher.hexdigest()
        assert bytes.fromhex(hex_tag) == cipher.digest()

        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.decrypt(Ascon.new(KEY, nonce=NONCE).encrypt(b"data"))
        cipher.hexverify(hex_tag)

    def test_buffer_types(self):
        msg = b"x" * 50
        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"ad")
        ct, tag = cipher.encrypt_and_digest(msg)

        for conv in (bytearray, memoryview):
            cipher = Ascon.new(conv(KEY), nonce=conv(NONCE))
            cipher.update(conv(b"ad"))
            assert cipher.encrypt_and_digest(conv(msg)) == (ct, tag)

            cipher = Ascon.new(conv(KEY), nonce=conv(NONCE))
            cipher.update(conv(b"ad"))
            assert cipher.decrypt_and_verify(conv(ct), conv(tag)) == msg

    def test_output(self):
        msg = bytes(range(100))
        ct, tag = Ascon.new(KEY, nonce=NONCE).encrypt_and_digest(msg)

        output = bytearray(100)
        cipher = Ascon.new(KEY, nonce=NONCE)
        assert cipher.encrypt(msg, output=output) is None
        assert output == ct and cipher.digest() == tag

        output = memoryview(bytearray(100))
        cipher = Ascon.new(KEY, nonce=NONCE)
        assert cipher.decrypt(ct, output=output) is None
        assert output == msg
        cipher.verify(tag)

        # In place, also with pieces that are not whole blocks
        for split in (0, 7, 16, 33):
            buf = bytearray(msg)
            cipher = Ascon.new(KEY, nonce=NONCE)
            cipher.encrypt(memoryview(buf)[:split], output=memoryview(buf)[:split])
            cipher.encrypt(memoryview(buf)[split:], output=memoryview(buf)[split:])
            assert buf == ct
            cipher = Ascon.new(KEY, nonce=NONCE)
            cipher.decrypt(memoryview(buf)[:split], output=memoryview(buf)[:split])
            cipher.decrypt(memoryview(buf)[split:], output=memoryview(buf)[split:])
            assert buf == msg

        cipher = Ascon.new(KEY, nonce=NONCE)
        with pytest.raises(TypeError):
            cipher.encrypt(msg, output=b"x" * 100)
        with pytest.raises(ValueError):
            cipher.encrypt(msg, output=bytearray(99))

    @pytest.mark.parametrize("wrap", [bytearray, memoryview])
    def test_output_one_step(self, wrap):
        msg = bytes(range(100))
        ct, tag = Ascon.new(KEY, nonce=NONCE).encrypt_and_digest(msg)

        output = wrap(bytearray(100))
        cipher = Ascon.new(KEY, nonce=NONCE)
        assert cipher.encrypt_and_digest(msg, output=output) == (None, tag)
        assert output == ct

        output = wrap(bytearray(100))
        cipher = Ascon.new(KEY, nonce=NONCE)
        assert cipher.decrypt_and_verify(ct, tag, output=output) is None
        assert output == msg

    @pytest.mark.parametrize("wrap", [bytearray, memoryview])
    def test_no_unauthenticated_plaintext(self, wrap):
        msg = bytes(range(100))
        ct, tag = Ascon.new(KEY, nonce=NONCE).encrypt_and_digest(msg)
        bad_tag = bytes([tag[0] ^ 1]) + tag[1:]

        output = wrap(bytearray(b"\xaa" * len(ct)))
        cipher = Ascon.new(KEY, nonce=NONCE)
        with pytest.raises(ValueError):
            cipher.decrypt_and_verify(ct, bad_tag, output=output)
        assert bytes(output) == bytes(len(ct))

        # Also when the tag is not even a byte string
        output = wrap(bytearray(b"\xaa" * len(ct)))
        cipher = Ascon.new(KEY, nonce=NONCE)
        with pytest.raises(TypeError):
            cipher.decrypt_and_verify(ct, tag.hex(), output=output)
        assert bytes(output) == bytes(len(ct))

    def test_empty(self):
        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"")
        assert cipher.encrypt(b"") == b""
        tag = cipher.digest()
        assert tag == Ascon.new(KEY, nonce=NONCE).digest()

    def test_ad_only(self):
        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"ad")
        tag = cipher.digest()

        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"ad")
        cipher.verify(tag)

        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"ae")
        with pytest.raises(ValueError):
            cipher.verify(tag)

    def test_ad_or_message(self):
        # The same bytes as associated data or as message give different tags
        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.update(b"data")
        tag1 = cipher.digest()
        cipher = Ascon.new(KEY, nonce=NONCE)
        cipher.encrypt(b"data")
        tag2 = cipher.digest()
        assert tag1 != tag2


class TestFSM:
    """The order in which the methods can be called"""

    def new(self):
        return Ascon.new(KEY, nonce=NONCE)

    def test_update_after_encrypt_or_decrypt(self):
        cipher = self.new()
        cipher.encrypt(b"a")
        with pytest.raises(TypeError):
            cipher.update(b"b")
        cipher = self.new()
        cipher.decrypt(b"a")
        with pytest.raises(TypeError):
            cipher.update(b"b")

    def test_mixing_encrypt_decrypt(self):
        cipher = self.new()
        cipher.encrypt(b"a")
        with pytest.raises(TypeError):
            cipher.decrypt(b"b")
        cipher = self.new()
        cipher.decrypt(b"a")
        with pytest.raises(TypeError):
            cipher.encrypt(b"b")

    def test_digest_or_verify(self):
        cipher = self.new()
        cipher.encrypt(b"a")
        with pytest.raises(TypeError):
            cipher.verify(b"x" * 16)
        cipher = self.new()
        cipher.decrypt(b"a")
        with pytest.raises(TypeError):
            cipher.digest()

    def test_after_digest(self):
        cipher = self.new()
        tag = cipher.digest()
        assert cipher.digest() == tag
        for method, arg in ((cipher.update, b"a"), (cipher.encrypt, b"a"), (cipher.decrypt, b"a")):
            with pytest.raises(TypeError):
                method(arg)

    @pytest.mark.parametrize("method", ["encrypt", "decrypt"])
    def test_failed_call(self, method):
        # A call rejected because of its output does not change what can be called next
        msg = b"message"
        ct, tag = self.new().encrypt_and_digest(msg)

        cipher = self.new()
        for output in (bytearray(len(msg) - 1), b"\x00" * len(msg)):
            with pytest.raises((ValueError, TypeError)):
                getattr(cipher, method)(msg, output=output)
        cipher.update(b"")
        if method == "encrypt":
            assert cipher.encrypt_and_digest(msg) == (ct, tag)
        else:
            assert cipher.decrypt_and_verify(ct, tag) == msg

    def test_after_verify(self):
        tag = self.new().digest()
        cipher = self.new()
        cipher.verify(tag)
        cipher.verify(tag)
        for method, arg in ((cipher.update, b"a"), (cipher.encrypt, b"a"), (cipher.decrypt, b"a")):
            with pytest.raises(TypeError):
                method(arg)
