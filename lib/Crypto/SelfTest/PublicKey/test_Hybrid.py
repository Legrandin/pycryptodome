# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

import copy
import json
import os
import pickle
from binascii import unhexlify
from math import gcd, lcm

import pytest

from Crypto.Hash import SHA3_256, SHAKE256
from Crypto.Protocol import HPKE
from Crypto.Protocol.DH import import_x25519_private_key
from Crypto.PublicKey import ECC, MLDSA, MLKEM, RSA, Hybrid
from Crypto.PublicKey.Hybrid import HybridKey, ParamSet
from Crypto.SelfTest.loader import warn_skipped_tests
from Crypto.SelfTest.st_common import mark_slow
from Crypto.Util.asn1 import DerSequence
from Crypto.Util.number import getPrime

try:
    import pycryptodome_test_vectors  # type: ignore

    test_vectors_available = True
except ImportError:
    test_vectors_available = False


KEM_PARAM_SETS = [ps for ps in ParamSet if ps.value.startswith("MLKEM")]
SIG_PARAM_SETS = [ps for ps in ParamSet if ps.value.startswith("MLDSA")]

# ML-KEM parameter set, length of the ECDH point (Nelem),
# and length of the randomness for the encapsulation (Nrandom)
CONFIGS = {
    ParamSet.MLKEM768_P256_DRAFT: (MLKEM.ML_KEM_768, 65, 32 + 128),
    ParamSet.MLKEM768_X25519: (MLKEM.ML_KEM_768, 32, 32 + 32),
    ParamSet.MLKEM1024_P384_DRAFT: (MLKEM.ML_KEM_1024, 97, 32 + 48),
}

# Sizes of the public key and of the ciphertext (draft-irtf-cfrg-concrete-hybrid-kems, Section 4)
SIZES = {
    ParamSet.MLKEM768_P256_DRAFT: (1249, 1153),
    ParamSet.MLKEM768_X25519: (1216, 1120),
    ParamSet.MLKEM1024_P384_DRAFT: (1665, 1665),
}


class TestHybridKey:
    @pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
    def test_pickle(self, protocol):
        key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)

        with pytest.raises(pickle.PicklingError):
            pickle.dumps(key, protocol)
        with pytest.raises(pickle.PicklingError):
            copy.deepcopy(key)

        pub_key = key.public_key()
        pub_key2 = pickle.loads(pickle.dumps(pub_key, protocol))
        assert pub_key2 == pub_key
        assert not pub_key2.has_private()
        ss, ct = pub_key2._encaps()
        assert key._decaps(ct) == ss

    @pytest.mark.parametrize("param_set", KEM_PARAM_SETS)
    def test_generate(self, param_set):
        key = Hybrid.generate(param_set=param_set)
        pk_len, _ = SIZES[param_set]

        assert isinstance(key, HybridKey)
        assert key.param_set == param_set
        assert key.has_private()
        assert len(key.sk) == 32
        assert len(key.pk) == pk_len

        key2 = Hybrid.generate(param_set=param_set)
        assert key2.sk != key.sk
        assert key2.pk != key.pk

    def test_generate_randfunc(self):
        seeds = []

        def randfunc(n):
            seeds.append(b"\xaa" * n)
            return seeds[-1]

        key = Hybrid.generate(param_set=ParamSet.MLKEM768_P256_DRAFT, randfunc=randfunc)
        assert seeds == [b"\xaa" * 32]
        assert key.sk == seeds[0]
        assert key == Hybrid.construct(param_set=ParamSet.MLKEM768_P256_DRAFT, sk=seeds[0])

    def test_param_set_enum(self):
        assert [ps.value for ps in ParamSet] == [
            "MLKEM768-P256",
            "MLKEM768-X25519",
            "MLKEM1024-P384",
            "MLDSA44-RSA2048-PSS-SHA256",
            "MLDSA44-RSA2048-PKCS15-SHA256",
            "MLDSA44-Ed25519-SHA512",
            "MLDSA44-ECDSA-P256-SHA256",
            "MLDSA65-RSA3072-PSS-SHA512",
            "MLDSA65-RSA3072-PKCS15-SHA512",
            "MLDSA65-RSA4096-PSS-SHA512",
            "MLDSA65-RSA4096-PKCS15-SHA512",
            "MLDSA65-ECDSA-P256-SHA512",
            "MLDSA65-ECDSA-P384-SHA512",
            "MLDSA65-Ed25519-SHA512",
            "MLDSA87-ECDSA-P384-SHA512",
            "MLDSA87-Ed448-SHAKE256",
            "MLDSA87-RSA3072-PSS-SHA512",
            "MLDSA87-RSA4096-PSS-SHA512",
            "MLDSA87-ECDSA-P521-SHA512",
        ]
        for ps in ParamSet:
            assert getattr(Hybrid, ps.name) is ps
            assert ps.name in Hybrid.__all__
        assert Hybrid.MLKEM768_P256_DRAFT is ParamSet.MLKEM768_P256_DRAFT
        assert Hybrid.MLKEM768_X25519 is ParamSet.MLKEM768_X25519
        assert Hybrid.MLKEM1024_P384_DRAFT is ParamSet.MLKEM1024_P384_DRAFT

        for bad in ("MLKEM768-X25519", MLKEM.ML_KEM_768, None):
            with pytest.raises(TypeError):
                Hybrid.generate(param_set=bad)
            with pytest.raises(TypeError):
                Hybrid.construct(param_set=bad, sk=bytes(32))

    @pytest.mark.parametrize("param_set", KEM_PARAM_SETS)
    def test_construct(self, param_set):
        key = Hybrid.generate(param_set=param_set)

        key2 = Hybrid.construct(param_set=param_set, sk=key.sk)
        assert key2 == key
        assert key2.pk == key.pk
        assert Hybrid.construct(param_set=param_set, sk=bytearray(key.sk)) == key
        assert Hybrid.construct(param_set=param_set, sk=key.sk, pk=key.pk) == key

        pub = Hybrid.construct(param_set=param_set, pk=key.pk)
        assert pub == key.public_key()
        assert not pub.has_private()
        assert pub != key
        assert Hybrid.construct(param_set=param_set, pk=memoryview(key.pk)) == pub
        with pytest.raises(ValueError):
            _ = pub.sk

    @pytest.mark.parametrize("param_set", KEM_PARAM_SETS)
    def test_export_import(self, param_set):
        """The seed and the public key are all it takes to store and restore the keys"""

        key = Hybrid.generate(param_set=param_set)
        seed, pk = key.sk, key.public_key().pk
        assert type(seed) is bytes and type(pk) is bytes
        assert pk == key.pk

        restored_pub = Hybrid.construct(param_set=param_set, pk=pk)
        ss, ct = restored_pub._encaps()
        restored = Hybrid.construct(param_set=param_set, sk=seed)
        assert restored._decaps(ct) == ss
        assert key._decaps(ct) == ss

    @pytest.mark.parametrize("param_set", KEM_PARAM_SETS)
    def test_construct_errors(self, param_set):
        _, elem_len, _ = CONFIGS[param_set]
        key = Hybrid.generate(param_set=param_set)
        other = Hybrid.generate(param_set=param_set)

        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set)
        for bad_seed in (bytes(31), bytes(33), bytes(64)):
            with pytest.raises(ValueError):
                Hybrid.construct(param_set=param_set, sk=bad_seed)
        for bad_pk in (key.pk[:-1], key.pk + b"\x00"):
            with pytest.raises(ValueError):
                Hybrid.construct(param_set=param_set, pk=bad_pk)
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, sk=key.sk, pk=other.pk)

        # The ML-KEM public key fails the modulus check
        bad_pk = bytearray(key.pk)
        bad_pk[0] = 0x01
        bad_pk[1] = (bad_pk[1] & 0xF0) | 0x0D
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, pk=bad_pk)

        # The ECDH public key is not valid
        ek_pq = key.pk[:-elem_len]
        if param_set == ParamSet.MLKEM768_X25519:
            bad_points = [bytes(32), b"\x01" + bytes(31)]  # low order
        else:
            # Not on the curve, and not an uncompressed point
            point = bytearray(key.pk[-elem_len:])
            point[-1] ^= 1
            bad_points = [bytes(point), b"\x05" + key.pk[-elem_len + 1 :], bytes(elem_len)]
        for bad_point in bad_points:
            with pytest.raises(ValueError):
                Hybrid.construct(param_set=param_set, pk=ek_pq + bad_point)

    def test_eq_repr(self):
        key = Hybrid.generate(param_set=ParamSet.MLKEM768_X25519)
        other = Hybrid.generate(param_set=ParamSet.MLKEM768_X25519)

        assert key == Hybrid.construct(param_set=ParamSet.MLKEM768_X25519, sk=key.sk)
        assert key != other
        assert key != key.public_key()
        assert key != key.pk
        assert repr(key) == "HybridKey(param_set=ParamSet.MLKEM768_X25519, private=True)"
        assert repr(key.public_key()) == "HybridKey(param_set=ParamSet.MLKEM768_X25519, private=False)"

    @pytest.mark.parametrize("param_set", KEM_PARAM_SETS)
    def test_encaps_decaps(self, param_set):
        _, ct_len = SIZES[param_set]
        _, _, rnd_len = CONFIGS[param_set]
        key = Hybrid.generate(param_set=param_set)

        ss, ct = key.public_key()._encaps()
        assert len(ss) == 32
        assert len(ct) == ct_len
        assert key._decaps(ct) == ss

        ss2, ct2 = key.public_key()._encaps()
        assert ss2 != ss
        assert ct2 != ct

        rnd = b"\x11" * rnd_len
        assert key._encaps(rnd) == key._encaps(rnd)

        # An invalid ML-KEM ciphertext: implicit rejection
        bad_ct = bytearray(ct)
        bad_ct[0] ^= 1
        ss_bad = key._decaps(bytes(bad_ct))
        assert ss_bad != ss

        # The ML-KEM ciphertext of one encapsulation, the ECDH point of another: another secret
        elem_len = CONFIGS[param_set][1]
        ss3, ct3 = key._encaps()
        mixed = ct[:-elem_len] + ct3[-elem_len:]
        assert key._decaps(mixed) not in (ss, ss3)

    @pytest.mark.parametrize("param_set", KEM_PARAM_SETS)
    def test_encaps_decaps_errors(self, param_set):
        _, elem_len, rnd_len = CONFIGS[param_set]
        key = Hybrid.generate(param_set=param_set)
        _, ct = key._encaps()

        for bad in (bytes(rnd_len - 1), bytes(rnd_len + 1)):
            with pytest.raises(ValueError):
                key._encaps(bad)
        for bad_ct in (ct[:-1], ct + b"\x00"):
            with pytest.raises(ValueError):
                key._decaps(bad_ct)
        with pytest.raises(TypeError):
            key.public_key()._decaps(ct)

        # An invalid ECDH point in the ciphertext
        with pytest.raises(ValueError):
            key._decaps(ct[:-elem_len] + bytes(elem_len))

    def test_x25519_is_xwing(self):
        """MLKEM768-X25519 is X-Wing: check the derivation of the keys and the combiner step by step"""

        key = Hybrid.generate(param_set=ParamSet.MLKEM768_X25519)

        expanded = SHAKE256.new(key.sk).read(96)
        pq = MLKEM.construct(param_set=MLKEM.ML_KEM_768, seed=expanded[:64])
        t = import_x25519_private_key(expanded[64:])
        pk_t = t.public_key().export_key(format="raw")
        assert key.pk == pq.ek + pk_t

        rnd = bytes(range(64))
        ss, ct = key._encaps(rnd)
        ss_pq, ct_pq = pq._encaps(rnd[:32])
        eph = import_x25519_private_key(rnd[32:])
        ct_t = eph.public_key().export_key(format="raw")
        assert ct == ct_pq + ct_t

        ss_t = (t.pointQ * eph._d).x.to_bytes(32, "little")
        expected = SHA3_256.new(ss_pq + ss_t + ct_t + pk_t + b"\\.//^\\").digest()
        assert ss == expected

    def test_p256_rejection_sampling(self):
        """The P-256 scalar comes from the first 32-byte chunk that is in [1, n-1]"""

        n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
        key = Hybrid.generate(param_set=ParamSet.MLKEM768_P256_DRAFT)
        good = (12345).to_bytes(32, "big")
        too_big = n.to_bytes(32, "big")
        zero = bytes(32)

        for chunks, expected in (
            ([good, zero, zero, zero], 12345),
            ([zero, good, zero, zero], 12345),
            ([too_big, zero, b"\xff" * 32, good], 12345),
        ):
            rnd = bytes(32) + b"".join(chunks)
            ss, ct = key._encaps(rnd)
            assert ct[-65:] == ECC.construct(curve="p256", d=expected).public_key().export_key(format="raw")
            assert key._decaps(ct) == ss

        with pytest.raises(ValueError):
            key._encaps(bytes(32) + zero * 3 + too_big)

    def test_p384_rejection_sampling(self):
        """The P-384 scalar is the 48-byte seed itself, if it is in [1, n-1]"""

        n = int(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            16,
        )
        key = Hybrid.generate(param_set=ParamSet.MLKEM1024_P384_DRAFT)
        for d in (1, 12345, n - 1):
            ss, ct = key._encaps(bytes(32) + d.to_bytes(48, "big"))
            assert ct[-97:] == ECC.construct(curve="p384", d=d).public_key().export_key(format="raw")
            assert key._decaps(ct) == ss
        for bad in (0, n, 2**384 - 1):
            with pytest.raises(ValueError):
                key._encaps(bytes(32) + bad.to_bytes(48, "big"))


def _load_cfrg_vectors():
    try:
        if not test_vectors_available:
            raise FileNotFoundError
        init_dir = os.path.dirname(pycryptodome_test_vectors.__file__)
        with open(os.path.join(init_dir, "PublicKey", "Hybrid", "test-vectors.json")) as file_in:
            vectors = json.load(file_in)
    except FileNotFoundError:
        warn_skipped_tests("Skipping the test vectors of the hybrid KEMs")
        return [
            pytest.param(None, None, id="missing", marks=pytest.mark.skip(reason="Missing test-vectors.json"))
        ]

    names = {
        "mlkem768_p256": ParamSet.MLKEM768_P256_DRAFT,
        "mlkem768_x25519": ParamSet.MLKEM768_X25519,
        "mlkem1024_p384": ParamSet.MLKEM1024_P384_DRAFT,
    }
    return [
        pytest.param(names[name], test, id="%s-%d" % (name, idx))
        for name, tests in vectors.items()
        if name in names
        for idx, test in enumerate(tests)
    ]


class TestCFRGVectors:
    """The test vectors of draft-irtf-cfrg-concrete-hybrid-kems"""

    @pytest.mark.parametrize("param_set,test", _load_cfrg_vectors())
    def test_vector(self, param_set, test):
        mlkem_ps, _, _ = CONFIGS[param_set]

        key = Hybrid.construct(param_set=param_set, sk=unhexlify(test["seed"]))
        assert key.sk == unhexlify(test["decapsulation_key"])
        assert key.pk == unhexlify(test["encapsulation_key"])

        # The keys of the components
        pq = MLKEM.construct(param_set=mlkem_ps, seed=unhexlify(test["decapsulation_key_pq"]))
        assert key.pk.startswith(pq.ek)
        dk_t = unhexlify(test["decapsulation_key_t"])
        if param_set == ParamSet.MLKEM768_X25519:
            t = import_x25519_private_key(dk_t)
        else:
            t = ECC.construct(curve=key._key_t.curve, d=int.from_bytes(dk_t, "big"))
        assert key.pk.endswith(t.public_key().export_key(format="raw"))

        shared_secret, ct = key.public_key()._encaps(unhexlify(test["randomness"]))
        assert ct == unhexlify(test["ciphertext"])
        assert shared_secret == unhexlify(test["shared_secret"])
        assert key._decaps(ct) == shared_secret


# The composite signatures (RFC 10073):
# ML-DSA parameter set, traditional algorithm, and length of the traditional public key
# (0 for RSA, whose RSAPublicKey has a variable length)
SIG_CONFIGS = {
    ParamSet.MLDSA44_RSA2048_PSS_SHA256: (MLDSA.ML_DSA_44, "RSA", 0),
    ParamSet.MLDSA44_RSA2048_PKCS15_SHA256: (MLDSA.ML_DSA_44, "RSA", 0),
    ParamSet.MLDSA44_ED25519_SHA512: (MLDSA.ML_DSA_44, "Ed25519", 32),
    ParamSet.MLDSA44_ECDSA_P256_SHA256: (MLDSA.ML_DSA_44, "NIST P-256", 65),
    ParamSet.MLDSA65_RSA3072_PSS_SHA512: (MLDSA.ML_DSA_65, "RSA", 0),
    ParamSet.MLDSA65_RSA3072_PKCS15_SHA512: (MLDSA.ML_DSA_65, "RSA", 0),
    ParamSet.MLDSA65_RSA4096_PSS_SHA512: (MLDSA.ML_DSA_65, "RSA", 0),
    ParamSet.MLDSA65_RSA4096_PKCS15_SHA512: (MLDSA.ML_DSA_65, "RSA", 0),
    ParamSet.MLDSA65_ECDSA_P256_SHA512: (MLDSA.ML_DSA_65, "NIST P-256", 65),
    ParamSet.MLDSA65_ECDSA_P384_SHA512: (MLDSA.ML_DSA_65, "NIST P-384", 97),
    ParamSet.MLDSA65_ED25519_SHA512: (MLDSA.ML_DSA_65, "Ed25519", 32),
    ParamSet.MLDSA87_ECDSA_P384_SHA512: (MLDSA.ML_DSA_87, "NIST P-384", 97),
    ParamSet.MLDSA87_ED448_SHAKE256: (MLDSA.ML_DSA_87, "Ed448", 57),
    ParamSet.MLDSA87_RSA3072_PSS_SHA512: (MLDSA.ML_DSA_87, "RSA", 0),
    ParamSet.MLDSA87_RSA4096_PSS_SHA512: (MLDSA.ML_DSA_87, "RSA", 0),
    ParamSet.MLDSA87_ECDSA_P521_SHA512: (MLDSA.ML_DSA_87, "NIST P-521", 133),
}

# Generating RSA-3072 and RSA-4096 keys takes a while
_SLOW_SIG_PARAM_SETS = [ps for ps in SIG_PARAM_SETS if "RSA3072" in ps.value or "RSA4096" in ps.value]
FAST_SIG_PARAM_SETS = [ps for ps in SIG_PARAM_SETS if ps not in _SLOW_SIG_PARAM_SETS]
ALL_SIG_PARAM_SETS = FAST_SIG_PARAM_SETS + mark_slow(_SLOW_SIG_PARAM_SETS)

_sig_keys: dict[ParamSet, HybridKey] = {}


def sig_key(param_set):
    """A private composite key for the parameter set (generated once)"""

    if param_set not in _sig_keys:
        _sig_keys[param_set] = Hybrid.generate(param_set=param_set)
    return _sig_keys[param_set]


class TestCompositeKey:
    def test_sig_configs(self):
        assert set(SIG_CONFIGS) == set(SIG_PARAM_SETS)

    @pytest.mark.parametrize("param_set", ALL_SIG_PARAM_SETS)
    def test_generate(self, param_set):
        mldsa_ps, trad, trad_pk_len = SIG_CONFIGS[param_set]
        key = sig_key(param_set)
        pk_len_pq = MLDSA._sizes[mldsa_ps].pk_len

        assert isinstance(key, HybridKey)
        assert key.param_set == param_set
        assert key.has_private()
        assert type(key.sk) is bytes and type(key.pk) is bytes

        # The ML-DSA key comes from the first 32 bytes of sk
        pq = MLDSA.construct(param_set=mldsa_ps, seed=key.sk[:32])
        assert key.pk[:pk_len_pq] == pq.pk

        # The traditional key
        sk_t, pk_t = key.sk[32:], key.pk[pk_len_pq:]
        if trad == "RSA":
            rsa_key = RSA.import_key(sk_t)
            assert rsa_key.n.bit_length() == int(param_set.value.split("-")[1][3:])
            assert rsa_key.e == 65537
            assert pk_t == DerSequence([rsa_key.n, rsa_key.e]).encode()
        elif trad.startswith("Ed"):
            assert len(sk_t) == trad_pk_len
            ecc_key = ECC.construct(curve=trad, seed=sk_t)
            assert pk_t == ecc_key.public_key().export_key(format="raw")
        else:
            ecc_key = ECC.import_key(sk_t)
            assert ecc_key.curve == trad
            assert len(pk_t) == trad_pk_len
            assert pk_t == ecc_key.public_key().export_key(format="raw", compress=False)

        key2 = Hybrid.generate(param_set=param_set) if trad != "RSA" else None
        if key2 is not None:
            assert key2.sk[:32] != key.sk[:32]
            assert key2.sk[32:] != key.sk[32:]

    def test_generate_randfunc(self):
        calls = []

        def randfunc(n):
            calls.append(bytes([len(calls) + 1]) * n)
            return calls[-1]

        param_set = ParamSet.MLDSA44_ED25519_SHA512
        key = Hybrid.generate(param_set=param_set, randfunc=randfunc)
        assert calls == [b"\x01" * 32, b"\x02" * 32]
        assert key.sk == b"\x01" * 32 + b"\x02" * 32

        with pytest.raises(ValueError):
            Hybrid.generate(param_set=param_set, randfunc=lambda n: bytes(n - 1))

    @pytest.mark.parametrize("param_set", ALL_SIG_PARAM_SETS)
    def test_construct(self, param_set):
        key = sig_key(param_set)

        key2 = Hybrid.construct(param_set=param_set, sk=key.sk)
        assert key2 == key
        assert key2.sk == key.sk
        assert key2.pk == key.pk
        assert Hybrid.construct(param_set=param_set, sk=bytearray(key.sk)) == key
        assert Hybrid.construct(param_set=param_set, sk=key.sk, pk=key.pk) == key

        pub = Hybrid.construct(param_set=param_set, pk=key.pk)
        assert pub == key.public_key()
        assert not pub.has_private()
        assert pub != key
        assert Hybrid.construct(param_set=param_set, pk=memoryview(key.pk)) == pub
        with pytest.raises(ValueError):
            _ = pub.sk

    def test_eq_private_part(self):
        # Two private keys with the same public key, but a different (valid) RSA d
        param_set = ParamSet.MLDSA44_RSA2048_PKCS15_SHA256
        key = sig_key(param_set)
        rsa = RSA.import_key(key.sk[32:])
        p, q, e, d = int(rsa.p), int(rsa.q), int(rsa.e), int(rsa.d)
        lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)
        rsa2 = RSA.construct((int(rsa.n), e, d + lam, p, q))
        key2 = Hybrid.construct(param_set=param_set, sk=key.sk[:32] + rsa2.export_key("DER"))

        assert key2.pk == key.pk
        assert key2.public_key() == key.public_key()
        assert key2 != key
        assert Hybrid.construct(param_set=param_set, sk=key.sk) == key

    @pytest.mark.parametrize("param_set", FAST_SIG_PARAM_SETS)
    def test_construct_errors(self, param_set):
        mldsa_ps, trad, _ = SIG_CONFIGS[param_set]
        pk_len_pq = MLDSA._sizes[mldsa_ps].pk_len
        key = sig_key(param_set)
        if trad == "RSA":
            # The key of the other RSA-2048 parameter set fits this one too (no new RSA key)
            (partner,) = [ps for ps in FAST_SIG_PARAM_SETS if "RSA" in ps.value and ps != param_set]
            other = Hybrid.construct(param_set=param_set, sk=sig_key(partner).sk)
        else:
            other = Hybrid.generate(param_set=param_set)

        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set)
        # A KEM private key (32 bytes) is too short
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, sk=key.sk[:32], pk=key.pk)

        for bad_sk in (key.sk[:32], key.sk[:-1], key.sk + b"\x00"):
            with pytest.raises(ValueError):
                Hybrid.construct(param_set=param_set, sk=bad_sk)
        for bad_pk in (key.pk[:pk_len_pq], key.pk[:-1], key.pk + b"\x00"):
            with pytest.raises(ValueError):
                Hybrid.construct(param_set=param_set, pk=bad_pk)
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, sk=key.sk, pk=other.pk)
        # Each half of the key must match
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, sk=key.sk, pk=key.pk[:pk_len_pq] + other.pk[pk_len_pq:])
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, sk=key.sk, pk=other.pk[:pk_len_pq] + key.pk[pk_len_pq:])

        # The keys of the other parameter sets with the same ML-DSA
        for ps in FAST_SIG_PARAM_SETS:
            if ps != param_set and SIG_CONFIGS[ps][0] == mldsa_ps and SIG_CONFIGS[ps][1] != trad:
                with pytest.raises(ValueError):
                    Hybrid.construct(param_set=ps, sk=key.sk)
                with pytest.raises(ValueError):
                    Hybrid.construct(param_set=ps, pk=key.pk)

    @pytest.mark.parametrize(
        "param_set",
        [
            ParamSet.MLDSA44_ECDSA_P256_SHA256,
            ParamSet.MLDSA65_ECDSA_P384_SHA512,
            ParamSet.MLDSA87_ECDSA_P521_SHA512,
        ],
    )
    def test_ecdsa_encodings(self, param_set):
        """Only the encodings of RFC 10073 are accepted for the ECDSA key"""

        mldsa_ps, curve, _ = SIG_CONFIGS[param_set]
        pk_len_pq = MLDSA._sizes[mldsa_ps].pk_len
        key = sig_key(param_set)
        seed, pk_pq = key.sk[:32], key.pk[:pk_len_pq]
        ecc_key = ECC.import_key(key.sk[32:])

        # ECPrivateKey with the public key, or without the curve
        for der in (
            ecc_key.export_key(format="DER", use_pkcs8=False),
            ecc_key._export_rfc5915_private_der(include_ec_params=False),
            ecc_key.export_key(format="DER"),  # PKCS#8
        ):
            with pytest.raises(ValueError):
                Hybrid.construct(param_set=param_set, sk=seed + der)

        # A compressed point
        compressed = ecc_key.public_key().export_key(format="raw", compress=True)
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, pk=pk_pq + compressed)

        # A point that is not on the curve
        bad = bytearray(key.pk[pk_len_pq:])
        bad[-1] ^= 1
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, pk=pk_pq + bytes(bad))

        # A key on another curve
        for other_curve in ("NIST P-256", "NIST P-384"):
            if other_curve != curve:
                other_ecc = ECC.generate(curve=other_curve)
                other_sk = Hybrid._export_trad_private(Hybrid._sig_configs[param_set], other_ecc)
                with pytest.raises(ValueError):
                    Hybrid.construct(param_set=param_set, sk=seed + other_sk)
                with pytest.raises(ValueError):
                    Hybrid.construct(
                        param_set=param_set, pk=pk_pq + other_ecc.public_key().export_key(format="raw")
                    )

    def test_rsa_encodings(self):
        """Only the encodings of RFC 10073 are accepted for the RSA key"""

        param_set = ParamSet.MLDSA44_RSA2048_PKCS15_SHA256
        key = sig_key(param_set)
        seed, pk_pq = key.sk[:32], key.pk[:1312]
        rsa_key = RSA.import_key(key.sk[32:])

        # PKCS#8 instead of PKCS#1, and SubjectPublicKeyInfo instead of RSAPublicKey
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, sk=seed + rsa_key.export_key(format="DER", pkcs=8))
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, pk=pk_pq + rsa_key.public_key().export_key(format="DER"))

        # A BER encoding that is not DER (a needlessly long form for the length)
        pk_t = key.pk[1312:]
        assert pk_t[:2] == b"\x30\x82"
        long_form = b"\x30\x83\x00" + pk_t[2:]
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, pk=pk_pq + long_form)

        # The wrong size of the modulus
        small = RSA.generate(1024)
        small_sk = Hybrid._export_trad_private(Hybrid._sig_configs[param_set], small)
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, sk=seed + small_sk)
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=param_set, pk=pk_pq + DerSequence([small.n, small.e]).encode())

    def test_rsa_private_encodings(self):
        """The RSAPrivateKey must have version 0, no otherPrimeInfos
        and the correct CRT components (RFC 10073, Section 4.2)"""

        param_set = ParamSet.MLDSA44_RSA2048_PKCS15_SHA256
        key = sig_key(param_set)
        seed = key.sk[:32]
        rsa_key = RSA.import_key(key.sk[32:])
        n, e, d, p, q = int(rsa_key.n), int(rsa_key.e), int(rsa_key.d), int(rsa_key.p), int(rsa_key.q)
        fields = [0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)]
        assert Hybrid.construct(param_set=param_set, sk=seed + DerSequence(fields).encode()) == key

        bad_keys = []
        for index, delta in ((6, p - 1), (7, q - 1), (8, p)):
            # A CRT component that is not reduced
            wrong = list(fields)
            wrong[index] += delta
            bad_keys.append(wrong)
        # Version 1 (multi-prime), without and with otherPrimeInfos
        bad_keys.append([1] + fields[1:])
        while True:
            p3, q3, r3 = getPrime(683), getPrime(683), getPrime(682)
            n3 = p3 * q3 * r3
            if n3.bit_length() == 2048 and gcd(e, (p3 - 1) * (q3 - 1) * (r3 - 1)) == 1:
                break
        d3 = pow(e, -1, lcm(p3 - 1, q3 - 1, r3 - 1))
        other_primes = DerSequence([DerSequence([r3, d3 % (r3 - 1), pow(p3 * q3, -1, r3)])])
        bad_keys.append([1, n3, e, d3, p3, q3, d3 % (p3 - 1), d3 % (q3 - 1), pow(q3, -1, p3), other_primes])
        # Version 0 with otherPrimeInfos
        bad_keys.append(fields + [other_primes])

        for bad in bad_keys:
            with pytest.raises(ValueError):
                Hybrid.construct(param_set=param_set, sk=seed + DerSequence(bad).encode())

    def test_eddsa_encodings(self):
        key = sig_key(ParamSet.MLDSA44_ED25519_SHA512)
        seed, pk_pq = key.sk[:32], key.pk[:1312]
        ed448 = ECC.generate(curve="Ed448")
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=ParamSet.MLDSA44_ED25519_SHA512, sk=seed + ed448.seed)
        with pytest.raises(ValueError):
            Hybrid.construct(
                param_set=ParamSet.MLDSA44_ED25519_SHA512,
                pk=pk_pq + ed448.public_key().export_key(format="raw"),
            )

    def test_kem_vs_signature(self):
        """The attributes and the operations of the two families of keys"""

        kem_key = Hybrid.generate(param_set=ParamSet.MLKEM768_X25519)
        sig = sig_key(ParamSet.MLDSA44_ED25519_SHA512)

        # The private key has the same name, but not the same content
        assert len(kem_key.sk) == 32
        assert len(sig.sk) == 32 + 32
        assert not hasattr(kem_key, "seed")
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=ParamSet.MLKEM768_X25519, sk=sig.sk)
        with pytest.raises(ValueError):
            Hybrid.construct(param_set=ParamSet.MLDSA44_ED25519_SHA512, sk=kem_key.sk)
        with pytest.raises(ValueError):
            kem_key.export_key()
        with pytest.raises(ValueError):
            kem_key.public_key().export_key(format="PEM")

        with pytest.raises(TypeError):
            sig._encaps()
        with pytest.raises(TypeError):
            sig._decaps(bytes(1120))

        # HPKE only accepts the KEMs
        with pytest.raises(ValueError):
            HPKE.new(receiver_key=sig.public_key(), aead_id=HPKE.AEAD.AES128_GCM)

    @pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
    def test_pickle(self, protocol):
        key = sig_key(ParamSet.MLDSA44_ECDSA_P256_SHA256)
        with pytest.raises(pickle.PicklingError):
            pickle.dumps(key, protocol)

        pub_key = key.public_key()
        pub_key2 = pickle.loads(pickle.dumps(pub_key, protocol))
        assert pub_key2 == pub_key
        assert not pub_key2.has_private()

    def test_eq_repr(self):
        key = sig_key(ParamSet.MLDSA87_ED448_SHAKE256)
        assert key == Hybrid.construct(param_set=ParamSet.MLDSA87_ED448_SHAKE256, sk=key.sk)
        assert key != key.public_key()
        assert key != Hybrid.generate(param_set=ParamSet.MLDSA87_ED448_SHAKE256)
        assert repr(key) == "HybridKey(param_set=ParamSet.MLDSA87_ED448_SHAKE256, private=True)"
