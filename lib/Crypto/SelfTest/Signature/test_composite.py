# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

import pytest

from Crypto.Hash import SHA256, SHA384, SHA512, SHAKE128, SHAKE256
from Crypto.PublicKey import ECC, MLDSA, Hybrid
from Crypto.PublicKey.Hybrid import ParamSet
from Crypto.SelfTest.st_common import mark_slow
from Crypto.Signature import composite, mldsa

PREFIX = b"CompositeAlgorithmSignatures2025"

# Pre-hash, and whether the signature is deterministic anyway
SIG_PARAM_SETS = {
    ParamSet.MLDSA44_RSA2048_PSS_SHA256: (SHA256, False),
    ParamSet.MLDSA44_RSA2048_PKCS15_SHA256: (SHA256, True),
    ParamSet.MLDSA44_ED25519_SHA512: (SHA512, True),
    ParamSet.MLDSA44_ECDSA_P256_SHA256: (SHA256, False),
    ParamSet.MLDSA65_RSA3072_PSS_SHA512: (SHA512, False),
    ParamSet.MLDSA65_RSA3072_PKCS15_SHA512: (SHA512, True),
    ParamSet.MLDSA65_RSA4096_PSS_SHA512: (SHA512, False),
    ParamSet.MLDSA65_RSA4096_PKCS15_SHA512: (SHA512, True),
    ParamSet.MLDSA65_ECDSA_P256_SHA512: (SHA512, False),
    ParamSet.MLDSA65_ECDSA_P384_SHA512: (SHA512, False),
    ParamSet.MLDSA65_ED25519_SHA512: (SHA512, True),
    ParamSet.MLDSA87_ECDSA_P384_SHA512: (SHA512, False),
    ParamSet.MLDSA87_ED448_SHAKE256: (SHAKE256, True),
    ParamSet.MLDSA87_RSA3072_PSS_SHA512: (SHA512, False),
    ParamSet.MLDSA87_RSA4096_PSS_SHA512: (SHA512, False),
    ParamSet.MLDSA87_ECDSA_P521_SHA512: (SHA512, False),
}

# Generating RSA-3072 and RSA-4096 keys takes a while
_SLOW = [ps for ps in SIG_PARAM_SETS if "RSA3072" in ps.value or "RSA4096" in ps.value]
FAST_PARAM_SETS = [ps for ps in SIG_PARAM_SETS if ps not in _SLOW]
ALL_PARAM_SETS = FAST_PARAM_SETS + mark_slow(_SLOW)

MLDSA_SIG_LEN = {"MLDSA44": 2420, "MLDSA65": 3309, "MLDSA87": 4627}

_keys: dict[ParamSet, Hybrid.HybridKey] = {}


def get_key(param_set):
    if param_set not in _keys:
        _keys[param_set] = Hybrid.generate(param_set=param_set)
    return _keys[param_set]


def ph(param_set, msg):
    hash_mod = SIG_PARAM_SETS[param_set][0]
    if hash_mod is SHAKE256:
        return SHAKE256.new(msg).read(64)
    return hash_mod.new(msg).digest()


class TestMessageRepresentative:
    """The examples of RFC 10073, Appendix D"""

    M = bytes(range(10))
    PH = bytes.fromhex(
        "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f"
        "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
    )
    M_PRIME_NO_CTX = bytes.fromhex(
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
        "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
        "00"
        "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f"
        "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
    )
    M_PRIME_CTX = bytes.fromhex(
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
        "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
        "080813061205162623"
        "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f"
        "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
    )

    def test_examples(self):
        key = get_key(ParamSet.MLDSA65_ECDSA_P256_SHA512).public_key()
        assert SHA512.new(self.M).digest() == self.PH

        assert composite.new(key, "rfc10073")._message(self.M) == self.M_PRIME_NO_CTX
        assert composite.new(key, "rfc10073", context=b"")._message(self.M) == self.M_PRIME_NO_CTX
        ctx = bytes.fromhex("0813061205162623")
        assert composite.new(key, "rfc10073", context=ctx)._message(self.M) == self.M_PRIME_CTX

    @pytest.mark.parametrize("param_set", FAST_PARAM_SETS)
    def test_label(self, param_set):
        key = get_key(param_set)
        label = b"COMPSIG-" + param_set.value.encode()
        assert Hybrid._sig_configs[param_set].label == label
        assert composite.new(key, "rfc10073")._message(b"abc") == PREFIX + label + b"\x00" + ph(
            param_set, b"abc"
        )

    def test_components(self):
        """The ML-DSA signature is over M', with the label as its context"""

        param_set = ParamSet.MLDSA44_ED25519_SHA512
        key = get_key(param_set)
        signature = composite.new(key, "rfc10073").sign(b"abc")
        m_prime = composite.new(key, "rfc10073")._message(b"abc")
        label = Hybrid._sig_configs[param_set].label

        pq = MLDSA.construct(param_set=MLDSA.ML_DSA_44, seed=key.sk[:32])
        mldsa.new(pq, context=label).verify(m_prime, signature[:2420])
        with pytest.raises(ValueError):
            mldsa.new(pq).verify(m_prime, signature[:2420])

        from Crypto.Signature import eddsa

        ed = ECC.construct(curve="Ed25519", seed=key.sk[32:])
        eddsa.new(ed, "rfc8032").verify(m_prime, signature[2420:])
        assert len(signature) == 2420 + 64


class TestSignVerify:
    @pytest.mark.parametrize("param_set", ALL_PARAM_SETS)
    def test_sign_verify(self, param_set):
        key = get_key(param_set)
        pub_key = key.public_key()
        msg = b"The quick brown fox"

        signer = composite.new(key, "rfc10073")
        assert signer.can_sign()
        assert not composite.new(pub_key, "rfc10073").can_sign()

        signature = signer.sign(msg)
        assert len(signature) > MLDSA_SIG_LEN[param_set.value[:7]]
        composite.new(pub_key, "rfc10073").verify(msg, signature)
        composite.new(key, "rfc10073").verify(msg, signature)
        composite.new(pub_key, "rfc10073").verify(bytearray(msg), bytearray(signature))
        composite.new(pub_key, "rfc10073").verify(memoryview(msg), memoryview(signature))

        with pytest.raises(ValueError):
            composite.new(pub_key, "rfc10073").verify(msg + b"\x00", signature)
        with pytest.raises(ValueError):
            composite.new(pub_key, "rfc10073", context=b"x").verify(msg, signature)

        # Hedged (randomized) signatures
        assert signer.sign(msg) != signature

    @pytest.mark.parametrize("param_set", FAST_PARAM_SETS)
    def test_prehashed(self, param_set):
        key = get_key(param_set)
        hash_mod = SIG_PARAM_SETS[param_set][0]
        msg = b"abc" * 100

        h = hash_mod.new(msg)
        signature = composite.new(key, "rfc10073").sign(h)
        composite.new(key, "rfc10073").verify(msg, signature)
        composite.new(key, "rfc10073").verify(hash_mod.new(msg), signature)
        signature = composite.new(key, "rfc10073").sign(msg)
        composite.new(key, "rfc10073").verify(hash_mod.new(msg), signature)

        if hash_mod is SHAKE256:
            # The XOF is not consumed by sign()
            h = SHAKE256.new(msg)
            composite.new(key, "rfc10073").verify(h, signature)
            composite.new(key, "rfc10073").verify(h, signature)
            h.read(1)
            with pytest.raises(ValueError):
                composite.new(key, "rfc10073").verify(h, signature)

        # Only the pre-hash of the parameter set
        for other in (SHA256, SHA384, SHA512, SHAKE128, SHAKE256):
            if other is not hash_mod:
                with pytest.raises(TypeError):
                    composite.new(key, "rfc10073").sign(other.new(msg))
                with pytest.raises(TypeError):
                    composite.new(key, "rfc10073").verify(other.new(msg), signature)
        for bad in ("abc", 1, None):
            with pytest.raises(TypeError):
                composite.new(key, "rfc10073").sign(bad)

    @pytest.mark.parametrize("param_set", FAST_PARAM_SETS)
    def test_tampering(self, param_set):
        key = get_key(param_set)
        msg = b"message"
        signature = composite.new(key, "rfc10073").sign(msg)
        sig_len_pq = MLDSA_SIG_LEN[param_set.value[:7]]

        verifier = composite.new(key.public_key(), "rfc10073")
        for pos in (0, sig_len_pq - 1, sig_len_pq, len(signature) - 1):
            bad = bytearray(signature)
            bad[pos] ^= 1
            with pytest.raises(ValueError):
                verifier.verify(msg, bytes(bad))
        for bad in (signature[:sig_len_pq], signature[:-1], signature + b"\x00", b""):
            with pytest.raises(ValueError):
                verifier.verify(msg, bad)

        # Each half must sign the same message
        other = composite.new(key, "rfc10073").sign(b"other")
        with pytest.raises(ValueError):
            verifier.verify(msg, signature[:sig_len_pq] + other[sig_len_pq:])
        with pytest.raises(ValueError):
            verifier.verify(msg, other[:sig_len_pq] + signature[sig_len_pq:])

        # A signature with another key
        other_key = Hybrid.generate(param_set=param_set) if "RSA" not in param_set.value else None
        if other_key is not None:
            with pytest.raises(ValueError):
                composite.new(other_key, "rfc10073").verify(msg, signature)

        with pytest.raises(TypeError):
            verifier.verify(msg, "signature")

    def test_context(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        msg = b"message"

        for ctx in (b"", b"a", b"x" * 255, bytearray(b"ctx"), memoryview(b"ctx")):
            signature = composite.new(key, "rfc10073", context=ctx).sign(msg)
            composite.new(key, "rfc10073", context=ctx).verify(msg, signature)
            if ctx:
                with pytest.raises(ValueError):
                    composite.new(key, "rfc10073").verify(msg, signature)

        with pytest.raises(ValueError):
            composite.new(key, "rfc10073", context=b"x" * 256)
        with pytest.raises(TypeError):
            composite.new(key, "rfc10073", context="ctx")

    @pytest.mark.parametrize("param_set", FAST_PARAM_SETS)
    def test_deterministic(self, param_set):
        key = get_key(param_set)
        msg = b"message"

        # A verifier accepts any signing option, also the ones it could not sign with
        sig = composite.new(key, "rfc10073").sign(msg)
        for options in ({"deterministic": True}, {"deterministic": True, "randfunc": lambda n: bytes(n)}):
            composite.new(key.public_key(), "rfc10073", **options).verify(msg, sig)

        if "PSS" in param_set.value:
            with pytest.raises(ValueError):
                composite.new(key, "rfc10073", deterministic=True)
            return

        sig1 = composite.new(key, "rfc10073", deterministic=True).sign(msg)
        sig2 = composite.new(key, "rfc10073", deterministic=True).sign(msg)
        assert sig1 == sig2
        composite.new(key.public_key(), "rfc10073").verify(msg, sig1)
        assert composite.new(key, "rfc10073", deterministic=True).sign(b"other") != sig1

        sig_len_pq = MLDSA_SIG_LEN[param_set.value[:7]]
        hedged = composite.new(key, "rfc10073").sign(msg)
        assert hedged[:sig_len_pq] != sig1[:sig_len_pq]
        if SIG_PARAM_SETS[param_set][1]:
            # EdDSA and RSASSA-PKCS1-v1_5 are deterministic anyway
            assert hedged[sig_len_pq:] == sig1[sig_len_pq:]

        with pytest.raises(ValueError):
            composite.new(key, "rfc10073", deterministic=True, randfunc=lambda n: bytes(n))

    @pytest.mark.parametrize(
        "param_set",
        [
            ParamSet.MLDSA44_ECDSA_P256_SHA256,
            ParamSet.MLDSA44_RSA2048_PSS_SHA256,
            ParamSet.MLDSA44_ED25519_SHA512,
        ],
    )
    def test_randfunc(self, param_set):
        key = get_key(param_set)
        requests = []

        def randfunc(n):
            requests.append(n)
            return b"\x5a" * n

        sig1 = composite.new(key, "rfc10073", randfunc=randfunc).sign(b"message")
        sig2 = composite.new(key, "rfc10073", randfunc=randfunc).sign(b"message")
        assert requests[0] == 32  # rnd of ML-DSA
        # Only randfunc is the source of the randomness
        assert sig1 == sig2
        composite.new(key, "rfc10073").verify(b"message", sig1)

    def test_wrong_keys(self):
        with pytest.raises(TypeError):
            composite.new(Hybrid.generate(param_set=ParamSet.MLKEM768_X25519), "rfc10073")
        with pytest.raises(TypeError):
            composite.new(MLDSA.generate(param_set=MLDSA.ML_DSA_44), "rfc10073")
        with pytest.raises(TypeError):
            composite.new(ECC.generate(curve="Ed25519"), "rfc10073")

        pub_key = get_key(ParamSet.MLDSA44_ED25519_SHA512).public_key()
        with pytest.raises(TypeError):
            composite.new(pub_key, "rfc10073").sign(b"message")

    def test_mode(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)

        # The mode is mandatory
        with pytest.raises(TypeError):
            composite.new(key)
        for bad in ("RFC10073", "rfc10073 ", "", None, 10073):
            with pytest.raises(ValueError):
                composite.new(key, bad)

        signature = composite.new(key, mode="rfc10073").sign(b"message")
        composite.new(key, "rfc10073").verify(b"message", signature)
