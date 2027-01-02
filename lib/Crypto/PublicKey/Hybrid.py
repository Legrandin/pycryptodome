# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Hybrid keys: a post-quantum key combined with a traditional one.

Currently:

* the keys of the hybrid KEMs of draft-irtf-cfrg-concrete-hybrid-kems
  (ML-KEM combined with ECDH): X-Wing (ML-KEM-768 with X25519),
  and, provisionally, ML-KEM-768 with P-256 and ML-KEM-1024 with P-384;
* the keys of the composite signatures of RFC 10073
  (ML-DSA combined with RSA, ECDSA or EdDSA).
"""

from __future__ import annotations

# From Python 3.15 (PEP 810), the modules of the traditional algorithms are
# imported only when first used: each family of keys needs only some of them.
# Older versions ignore this variable and import everything now.
__lazy_modules__ = [
    "Crypto.Math.Numbers",
    "Crypto.Protocol.DH",
    "Crypto.PublicKey",
    "Crypto.Signature",
]

import hmac
from enum import Enum
from types import ModuleType
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, Optional, Union, cast, overload

from Crypto.Hash import SHA3_256, SHA256, SHA384, SHA512, SHAKE256
from Crypto.Math.Numbers import Integer
from Crypto.Protocol.DH import import_x25519_public_key, key_agreement
from Crypto.PublicKey import (
    ECC,
    MLDSA,
    MLKEM,
    RSA,
    _create_subject_public_key_info,
    _extract_subject_public_key_info,
)
from Crypto.Random import get_random_bytes
from Crypto.Signature import DSS, eddsa, mldsa, pkcs1_15, pss
from Crypto.Util._bytes import tobytes
from Crypto.Util._typing import RNG, Buffer
from Crypto.Util.asn1 import DerBitString, DerInteger, DerObjectId, DerOctetString, DerSequence

if TYPE_CHECKING:
    from Crypto.IO._PBES import ProtParams
    from Crypto.PublicKey.ECC import EccKey
    from Crypto.PublicKey.RSA import RsaKey

    TradKey = Union[EccKey, RsaKey]

__all__ = [
    "ParamSet",
    "MLKEM768_P256_DRAFT",
    "MLKEM768_X25519",
    "MLKEM1024_P384_DRAFT",
    "MLDSA44_RSA2048_PSS_SHA256",
    "MLDSA44_RSA2048_PKCS15_SHA256",
    "MLDSA44_ED25519_SHA512",
    "MLDSA44_ECDSA_P256_SHA256",
    "MLDSA65_RSA3072_PSS_SHA512",
    "MLDSA65_RSA3072_PKCS15_SHA512",
    "MLDSA65_RSA4096_PSS_SHA512",
    "MLDSA65_RSA4096_PKCS15_SHA512",
    "MLDSA65_ECDSA_P256_SHA512",
    "MLDSA65_ECDSA_P384_SHA512",
    "MLDSA65_ED25519_SHA512",
    "MLDSA87_ECDSA_P384_SHA512",
    "MLDSA87_ED448_SHAKE256",
    "MLDSA87_RSA3072_PSS_SHA512",
    "MLDSA87_RSA4096_PSS_SHA512",
    "MLDSA87_ECDSA_P521_SHA512",
    "HybridKey",
    "generate",
    "construct",
    "import_key",
]


# Length of the seed of a private key (Nseed = Ndk), and of the shared secret (Nss)
_SEED_LEN = 32
_SS_LEN = 32

# The randomness of an ML-KEM encapsulation (Nrandom)
_MLKEM_COINS_LEN = 32

# The length of the ML-DSA seed at the start of a composite private key
_MLDSA_SEED_LEN = 32


class ParamSet(Enum):
    """The combinations of a post-quantum and a traditional algorithm.
    The value of each member is the name of the combination.

    The hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems, Section 4) are
    :attr:`MLKEM768_P256_DRAFT`, :attr:`MLKEM768_X25519` and :attr:`MLKEM1024_P384_DRAFT`.
    The members with the suffix ``_DRAFT`` are provisional: they follow revision 04
    of the draft, which is not final yet. Once it is, the final version will get
    the name without the suffix (the same member, if nothing changed).

    The composite signatures (RFC 10073, Section 6) are named after
    their algorithm identifiers (without the prefix ``id-``), for instance
    :attr:`MLDSA65_ED25519_SHA512`.

    Do not rely on the prefix of a name to tell the family.
    """

    MLKEM768_P256_DRAFT = "MLKEM768-P256"
    """ML-KEM-768 and ECDH on NIST P-256 (provisional)"""

    MLKEM768_X25519 = "MLKEM768-X25519"
    """ML-KEM-768 and X25519 (same as X-Wing)"""

    MLKEM1024_P384_DRAFT = "MLKEM1024-P384"
    """ML-KEM-1024 and ECDH on NIST P-384 (provisional)"""

    MLDSA44_RSA2048_PSS_SHA256 = "MLDSA44-RSA2048-PSS-SHA256"
    """ML-DSA-44 and RSASSA-PSS with a 2048-bit key"""

    MLDSA44_RSA2048_PKCS15_SHA256 = "MLDSA44-RSA2048-PKCS15-SHA256"
    """ML-DSA-44 and RSASSA-PKCS1-v1_5 with a 2048-bit key"""

    MLDSA44_ED25519_SHA512 = "MLDSA44-Ed25519-SHA512"
    """ML-DSA-44 and Ed25519"""

    MLDSA44_ECDSA_P256_SHA256 = "MLDSA44-ECDSA-P256-SHA256"
    """ML-DSA-44 and ECDSA on NIST P-256"""

    MLDSA65_RSA3072_PSS_SHA512 = "MLDSA65-RSA3072-PSS-SHA512"
    """ML-DSA-65 and RSASSA-PSS with a 3072-bit key"""

    MLDSA65_RSA3072_PKCS15_SHA512 = "MLDSA65-RSA3072-PKCS15-SHA512"
    """ML-DSA-65 and RSASSA-PKCS1-v1_5 with a 3072-bit key"""

    MLDSA65_RSA4096_PSS_SHA512 = "MLDSA65-RSA4096-PSS-SHA512"
    """ML-DSA-65 and RSASSA-PSS with a 4096-bit key"""

    MLDSA65_RSA4096_PKCS15_SHA512 = "MLDSA65-RSA4096-PKCS15-SHA512"
    """ML-DSA-65 and RSASSA-PKCS1-v1_5 with a 4096-bit key"""

    MLDSA65_ECDSA_P256_SHA512 = "MLDSA65-ECDSA-P256-SHA512"
    """ML-DSA-65 and ECDSA on NIST P-256"""

    MLDSA65_ECDSA_P384_SHA512 = "MLDSA65-ECDSA-P384-SHA512"
    """ML-DSA-65 and ECDSA on NIST P-384"""

    MLDSA65_ED25519_SHA512 = "MLDSA65-Ed25519-SHA512"
    """ML-DSA-65 and Ed25519"""

    MLDSA87_ECDSA_P384_SHA512 = "MLDSA87-ECDSA-P384-SHA512"
    """ML-DSA-87 and ECDSA on NIST P-384"""

    MLDSA87_ED448_SHAKE256 = "MLDSA87-Ed448-SHAKE256"
    """ML-DSA-87 and Ed448"""

    MLDSA87_RSA3072_PSS_SHA512 = "MLDSA87-RSA3072-PSS-SHA512"
    """ML-DSA-87 and RSASSA-PSS with a 3072-bit key"""

    MLDSA87_RSA4096_PSS_SHA512 = "MLDSA87-RSA4096-PSS-SHA512"
    """ML-DSA-87 and RSASSA-PSS with a 4096-bit key"""

    MLDSA87_ECDSA_P521_SHA512 = "MLDSA87-ECDSA-P521-SHA512"
    """ML-DSA-87 and ECDSA on NIST P-521"""


# The members of ParamSet, also at the module level (Hybrid.MLKEM768_X25519)

#: Same as :attr:`ParamSet.MLKEM768_P256_DRAFT`
MLKEM768_P256_DRAFT = ParamSet.MLKEM768_P256_DRAFT
#: Same as :attr:`ParamSet.MLKEM768_X25519`
MLKEM768_X25519 = ParamSet.MLKEM768_X25519
#: Same as :attr:`ParamSet.MLKEM1024_P384_DRAFT`
MLKEM1024_P384_DRAFT = ParamSet.MLKEM1024_P384_DRAFT
#: Same as :attr:`ParamSet.MLDSA44_RSA2048_PSS_SHA256`
MLDSA44_RSA2048_PSS_SHA256 = ParamSet.MLDSA44_RSA2048_PSS_SHA256
#: Same as :attr:`ParamSet.MLDSA44_RSA2048_PKCS15_SHA256`
MLDSA44_RSA2048_PKCS15_SHA256 = ParamSet.MLDSA44_RSA2048_PKCS15_SHA256
#: Same as :attr:`ParamSet.MLDSA44_ED25519_SHA512`
MLDSA44_ED25519_SHA512 = ParamSet.MLDSA44_ED25519_SHA512
#: Same as :attr:`ParamSet.MLDSA44_ECDSA_P256_SHA256`
MLDSA44_ECDSA_P256_SHA256 = ParamSet.MLDSA44_ECDSA_P256_SHA256
#: Same as :attr:`ParamSet.MLDSA65_RSA3072_PSS_SHA512`
MLDSA65_RSA3072_PSS_SHA512 = ParamSet.MLDSA65_RSA3072_PSS_SHA512
#: Same as :attr:`ParamSet.MLDSA65_RSA3072_PKCS15_SHA512`
MLDSA65_RSA3072_PKCS15_SHA512 = ParamSet.MLDSA65_RSA3072_PKCS15_SHA512
#: Same as :attr:`ParamSet.MLDSA65_RSA4096_PSS_SHA512`
MLDSA65_RSA4096_PSS_SHA512 = ParamSet.MLDSA65_RSA4096_PSS_SHA512
#: Same as :attr:`ParamSet.MLDSA65_RSA4096_PKCS15_SHA512`
MLDSA65_RSA4096_PKCS15_SHA512 = ParamSet.MLDSA65_RSA4096_PKCS15_SHA512
#: Same as :attr:`ParamSet.MLDSA65_ECDSA_P256_SHA512`
MLDSA65_ECDSA_P256_SHA512 = ParamSet.MLDSA65_ECDSA_P256_SHA512
#: Same as :attr:`ParamSet.MLDSA65_ECDSA_P384_SHA512`
MLDSA65_ECDSA_P384_SHA512 = ParamSet.MLDSA65_ECDSA_P384_SHA512
#: Same as :attr:`ParamSet.MLDSA65_ED25519_SHA512`
MLDSA65_ED25519_SHA512 = ParamSet.MLDSA65_ED25519_SHA512
#: Same as :attr:`ParamSet.MLDSA87_ECDSA_P384_SHA512`
MLDSA87_ECDSA_P384_SHA512 = ParamSet.MLDSA87_ECDSA_P384_SHA512
#: Same as :attr:`ParamSet.MLDSA87_ED448_SHAKE256`
MLDSA87_ED448_SHAKE256 = ParamSet.MLDSA87_ED448_SHAKE256
#: Same as :attr:`ParamSet.MLDSA87_RSA3072_PSS_SHA512`
MLDSA87_RSA3072_PSS_SHA512 = ParamSet.MLDSA87_RSA3072_PSS_SHA512
#: Same as :attr:`ParamSet.MLDSA87_RSA4096_PSS_SHA512`
MLDSA87_RSA4096_PSS_SHA512 = ParamSet.MLDSA87_RSA4096_PSS_SHA512
#: Same as :attr:`ParamSet.MLDSA87_ECDSA_P521_SHA512`
MLDSA87_ECDSA_P521_SHA512 = ParamSet.MLDSA87_ECDSA_P521_SHA512


class _KEMConfig(NamedTuple):
    pq: MLKEM.ParamSet
    # The traditional component (a nominal group)
    curve: str
    seed_len: int  # Nseed: the input of RandomScalar
    scalar_len: int  # Nscalar
    elem_len: int  # Nelem: the encoding of a point
    order: int  # 0 for Curve25519 (no rejection sampling)
    label: bytes


_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    16,
)

# Sections 3.1.1, 3.1.2 and 4 of draft-irtf-cfrg-concrete-hybrid-kems (revision 04)
_kem_configs = {
    ParamSet.MLKEM768_P256_DRAFT: _KEMConfig(
        MLKEM.ML_KEM_768, "NIST P-256", 128, 32, 65, _P256_ORDER, b"MLKEM768-P256"
    ),
    ParamSet.MLKEM768_X25519: _KEMConfig(MLKEM.ML_KEM_768, "Curve25519", 32, 32, 32, 0, b"\\.//^\\"),
    ParamSet.MLKEM1024_P384_DRAFT: _KEMConfig(
        MLKEM.ML_KEM_1024, "NIST P-384", 48, 48, 97, _P384_ORDER, b"MLKEM1024-P384"
    ),
}


class _TradAlg(Enum):
    """The traditional signature algorithms of the composites"""

    RSA_PSS = "RSASSA-PSS"
    RSA_PKCS15 = "RSASSA-PKCS1-v1_5"
    ECDSA = "ECDSA"
    EDDSA = "EdDSA"

    @property
    def is_rsa(self) -> bool:
        return self in (_TradAlg.RSA_PSS, _TradAlg.RSA_PKCS15)


class _SigConfig(NamedTuple):
    oid: str
    pq: MLDSA.ParamSet
    # The traditional component
    trad: _TradAlg
    curve: str  # For ECDSA and EdDSA ("" for RSA)
    rsa_bits: int  # For RSA (0 otherwise)
    trad_hash: Optional[ModuleType]  # The hash of ECDSA or RSA (None for EdDSA)
    # The pre-hash PH of the message (SHAKE256 with 64 bytes of output)
    ph: ModuleType
    label: bytes


# RFC 10073, Sections 6 and 6.1.
# The two composites with the brainpool curves (OIDs .47 and .50) are not supported.
_sig_configs = {
    ParamSet.MLDSA44_RSA2048_PSS_SHA256: _SigConfig(
        "1.3.6.1.5.5.7.6.37",
        MLDSA.ML_DSA_44,
        _TradAlg.RSA_PSS,
        "",
        2048,
        SHA256,
        SHA256,
        b"COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
    ),
    ParamSet.MLDSA44_RSA2048_PKCS15_SHA256: _SigConfig(
        "1.3.6.1.5.5.7.6.38",
        MLDSA.ML_DSA_44,
        _TradAlg.RSA_PKCS15,
        "",
        2048,
        SHA256,
        SHA256,
        b"COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
    ),
    ParamSet.MLDSA44_ED25519_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.39",
        MLDSA.ML_DSA_44,
        _TradAlg.EDDSA,
        "Ed25519",
        0,
        None,
        SHA512,
        b"COMPSIG-MLDSA44-Ed25519-SHA512",
    ),
    ParamSet.MLDSA44_ECDSA_P256_SHA256: _SigConfig(
        "1.3.6.1.5.5.7.6.40",
        MLDSA.ML_DSA_44,
        _TradAlg.ECDSA,
        "NIST P-256",
        0,
        SHA256,
        SHA256,
        b"COMPSIG-MLDSA44-ECDSA-P256-SHA256",
    ),
    ParamSet.MLDSA65_RSA3072_PSS_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.41",
        MLDSA.ML_DSA_65,
        _TradAlg.RSA_PSS,
        "",
        3072,
        SHA256,
        SHA512,
        b"COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
    ),
    ParamSet.MLDSA65_RSA3072_PKCS15_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.42",
        MLDSA.ML_DSA_65,
        _TradAlg.RSA_PKCS15,
        "",
        3072,
        SHA256,
        SHA512,
        b"COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
    ),
    ParamSet.MLDSA65_RSA4096_PSS_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.43",
        MLDSA.ML_DSA_65,
        _TradAlg.RSA_PSS,
        "",
        4096,
        SHA384,
        SHA512,
        b"COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
    ),
    ParamSet.MLDSA65_RSA4096_PKCS15_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.44",
        MLDSA.ML_DSA_65,
        _TradAlg.RSA_PKCS15,
        "",
        4096,
        SHA384,
        SHA512,
        b"COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
    ),
    ParamSet.MLDSA65_ECDSA_P256_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.45",
        MLDSA.ML_DSA_65,
        _TradAlg.ECDSA,
        "NIST P-256",
        0,
        SHA256,
        SHA512,
        b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
    ),
    ParamSet.MLDSA65_ECDSA_P384_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.46",
        MLDSA.ML_DSA_65,
        _TradAlg.ECDSA,
        "NIST P-384",
        0,
        SHA384,
        SHA512,
        b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
    ),
    ParamSet.MLDSA65_ED25519_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.48",
        MLDSA.ML_DSA_65,
        _TradAlg.EDDSA,
        "Ed25519",
        0,
        None,
        SHA512,
        b"COMPSIG-MLDSA65-Ed25519-SHA512",
    ),
    ParamSet.MLDSA87_ECDSA_P384_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.49",
        MLDSA.ML_DSA_87,
        _TradAlg.ECDSA,
        "NIST P-384",
        0,
        SHA384,
        SHA512,
        b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
    ),
    ParamSet.MLDSA87_ED448_SHAKE256: _SigConfig(
        "1.3.6.1.5.5.7.6.51",
        MLDSA.ML_DSA_87,
        _TradAlg.EDDSA,
        "Ed448",
        0,
        None,
        SHAKE256,
        b"COMPSIG-MLDSA87-Ed448-SHAKE256",
    ),
    ParamSet.MLDSA87_RSA3072_PSS_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.52",
        MLDSA.ML_DSA_87,
        _TradAlg.RSA_PSS,
        "",
        3072,
        SHA256,
        SHA512,
        b"COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
    ),
    ParamSet.MLDSA87_RSA4096_PSS_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.53",
        MLDSA.ML_DSA_87,
        _TradAlg.RSA_PSS,
        "",
        4096,
        SHA384,
        SHA512,
        b"COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
    ),
    ParamSet.MLDSA87_ECDSA_P521_SHA512: _SigConfig(
        "1.3.6.1.5.5.7.6.54",
        MLDSA.ML_DSA_87,
        _TradAlg.ECDSA,
        "NIST P-521",
        0,
        SHA512,
        SHA512,
        b"COMPSIG-MLDSA87-ECDSA-P521-SHA512",
    ),
}


# The OpenSSH key types of the composites (draft-ietf-sshm-composite-sigs):
# the raw public and private keys are the same as in RFC 10073
_openssh_types = {
    "ssh-mldsa44-ed25519": ParamSet.MLDSA44_ED25519_SHA512,
}


def _check_param_set(param_set: ParamSet) -> Union[_KEMConfig, _SigConfig]:
    if not isinstance(param_set, ParamSet):
        raise TypeError("The parameter set must be a member of Crypto.PublicKey.Hybrid.ParamSet")
    if param_set in _kem_configs:
        return _kem_configs[param_set]
    return _sig_configs[param_set]


def _random_scalar(cfg: _KEMConfig, seed: bytes) -> EccKey:
    """RandomScalar of the nominal group: return the private ECC key for a seed
    of Nseed bytes (rejection sampling for the NIST curves)."""

    if cfg.curve == "Curve25519":
        return ECC.construct(curve="Curve25519", seed=seed)

    for start in range(0, cfg.seed_len, cfg.scalar_len):
        d = int.from_bytes(seed[start : start + cfg.scalar_len], "big")
        if 0 < d < cfg.order:
            return ECC.construct(curve=cfg.curve, d=d)
    raise ValueError("Rejection sampling failed")


def _import_point(cfg: _KEMConfig, encoded: bytes) -> EccKey:
    """Decode a point (Nelem bytes, uncompressed for the NIST curves)."""

    if len(encoded) != cfg.elem_len:
        raise ValueError("Incorrect length of the ECDH point")
    if cfg.curve == "Curve25519":
        return import_x25519_public_key(encoded)
    return ECC.import_key(encoded, curve_name=cfg.curve)


def _element_to_shared_secret(priv: EccKey, pub: EccKey) -> bytes:
    """The shared secret of the nominal group, for Exp(pub, priv)"""

    return key_agreement(static_priv=priv, eph_pub=pub, kdf=bytes)


# The encodings of the traditional keys in a composite key (RFC 10073, Section 4)


def _export_trad_public(cfg: _SigConfig, key: TradKey) -> bytes:
    """Encode a traditional public key: RSAPublicKey (PKCS#1) for RSA,
    an uncompressed point for ECDSA, and the RFC 8032 encoding for EdDSA."""

    if cfg.trad.is_rsa:
        rsa_key = cast("RsaKey", key)
        return DerSequence([rsa_key.n, rsa_key.e]).encode()
    return cast("EccKey", key).public_key().export_key(format="raw")


def _export_trad_private(cfg: _SigConfig, key: TradKey) -> bytes:
    """Encode a traditional private key: RSAPrivateKey (PKCS#1, version 0) for RSA,
    ECPrivateKey (RFC 5915) with the curve but without the public key for ECDSA,
    and the 32- or 57-byte seed for EdDSA."""

    if cfg.trad.is_rsa:
        rsa_key = cast("RsaKey", key)
        return DerSequence(
            [
                0,
                rsa_key.n,
                rsa_key.e,
                rsa_key.d,
                rsa_key.p,
                rsa_key.q,
                rsa_key.d % (rsa_key.p - 1),
                rsa_key.d % (rsa_key.q - 1),
                int(Integer(rsa_key.q).inverse(rsa_key.p)),
            ]
        ).encode()
    ecc_key = cast("EccKey", key)
    if cfg.trad == _TradAlg.EDDSA:
        return ecc_key.seed
    d_len = (ecc_key._curve.order.size_in_bits() + 7) // 8
    return DerSequence(
        [
            1,
            DerOctetString(ecc_key._d.to_bytes(d_len)),
            DerObjectId(ecc_key._curve.oid, explicit=0),
        ]
    ).encode()


def _check_rsa_size(cfg: _SigConfig, key: TradKey) -> None:
    if cfg.trad.is_rsa and cast("RsaKey", key).n.bit_length() != cfg.rsa_bits:
        raise ValueError("The RSA modulus must be %d bits long" % cfg.rsa_bits)


def _import_trad_public(cfg: _SigConfig, encoded: bytes) -> TradKey:
    """Decode a traditional public key (only in the encoding of :func:`_export_trad_public`)."""

    key: TradKey
    try:
        if cfg.trad.is_rsa:
            key = RSA._import_pkcs1_public(encoded)
        elif cfg.trad == _TradAlg.EDDSA:
            key = eddsa.import_public_key(encoded)
            if key.curve != cfg.curve:
                raise ValueError("Incorrect length")
        else:
            if encoded[:1] != b"\x04":
                raise ValueError("The point must be uncompressed")
            key = ECC.import_key(encoded, curve_name=cfg.curve)
    except (ValueError, IndexError, TypeError) as e:
        raise ValueError("Invalid %s public key: %s" % (cfg.trad.value, e)) from e

    # Only the unique (DER) encoding is accepted
    if _export_trad_public(cfg, key) != encoded:
        raise ValueError("Invalid %s public key: not in the canonical encoding" % cfg.trad.value)
    _check_rsa_size(cfg, key)
    return key


def _import_trad_private(cfg: _SigConfig, encoded: bytes) -> TradKey:
    """Decode a traditional private key (only in the encoding of :func:`_export_trad_private`)."""

    key: TradKey
    try:
        if cfg.trad.is_rsa:
            key = RSA._import_pkcs1_private(encoded)
        elif cfg.trad == _TradAlg.EDDSA:
            seed_len = {"Ed25519": 32, "Ed448": 57}[cfg.curve]
            if len(encoded) != seed_len:
                raise ValueError("It must be %d bytes long" % seed_len)
            key = ECC.construct(curve=cfg.curve, seed=encoded)
        else:
            key = ECC._import_rfc5915_der(encoded, None, curve_oid=ECC._curves[cfg.curve].oid)
    except (ValueError, IndexError, TypeError) as e:
        raise ValueError("Invalid %s private key" % cfg.trad.value) from e

    # Only the unique (DER) encoding is accepted: for ECDSA, also without
    # the (forbidden) public key and with the (mandatory) curve
    if not hmac.compare_digest(_export_trad_private(cfg, key), encoded):
        raise ValueError("Invalid %s private key: not in the canonical encoding" % cfg.trad.value)
    _check_rsa_size(cfg, key)
    return key


def _generate_trad(cfg: _SigConfig, randfunc: RNG) -> TradKey:
    if cfg.trad.is_rsa:
        return RSA.generate(cfg.rsa_bits, randfunc=randfunc, e=65537)
    return ECC.generate(curve=cfg.curve, randfunc=randfunc)


class HybridKey:
    r"""Class defining a hybrid key (private or public):
    a post-quantum key and a traditional key, combined as defined
    by its parameter set:

    * for the hybrid KEMs, an ML-KEM key and an ECDH key,
      as in draft-irtf-cfrg-concrete-hybrid-kems;
    * for the composite signatures, an ML-DSA key and an RSA, ECDSA or EdDSA key,
      as in RFC 10073.

    Do not instantiate directly.
    Use :func:`generate`, :func:`construct` or :func:`import_key` instead.

    :ivar param_set: The combination of algorithms.
    :vartype param_set: ``ParamSet``
    """

    def __init__(
        self,
        *,
        param_set: ParamSet,
        sk: Optional[Buffer] = None,
        pk: Optional[Buffer] = None,
    ) -> None:
        """Create a new hybrid key.

        Keywords:
          param_set : ParamSet
            The combination of algorithms.
          sk : bytes
            The private key.
          pk : bytes
            The public key.

        At least one of ``sk`` and ``pk`` must be present.
        If both are present, they must match.
        """

        cfg = _check_param_set(param_set)
        self.param_set = param_set
        # The private key (sk): the seed for the KEMs
        self._secret: Optional[bytes] = None
        self._pk: bytes

        if isinstance(cfg, _KEMConfig):
            self._kem_cfg = cfg
            self._init_kem(sk, pk)
        else:
            self._sig_cfg = cfg
            self._init_sig(sk, pk)

    def _init_kem(self, sk: Optional[Buffer], pk: Optional[Buffer]) -> None:
        cfg = self._kem_cfg
        self._key_t: TradKey

        if sk is not None:
            seed = bytes(sk)
            if len(seed) != _SEED_LEN:
                raise ValueError("The private key must be %d bytes long" % _SEED_LEN)
            self._secret = seed

            # expandDecapsKeyG (draft-irtf-cfrg-hybrid-kems, Section 5.1.1)
            seed_full = SHAKE256.new(seed).read(64 + cfg.seed_len)
            self._key_kem = MLKEM.construct(param_set=cfg.pq, seed=seed_full[:64])
            self._key_t = _random_scalar(cfg, seed_full[64:])
            self._ek_t = self._key_t.public_key().export_key(format="raw")
            self._pk = self._key_kem.ek + self._ek_t
            if pk is not None and bytes(pk) != self._pk:
                raise ValueError("The private and the public keys do not match")
        elif pk is not None:
            pk = bytes(pk)
            pk_len = MLKEM._sizes[cfg.pq].ek_len + cfg.elem_len
            if len(pk) != pk_len:
                raise ValueError("The public key must be %d bytes long" % pk_len)
            ek_pq, self._ek_t = pk[: -cfg.elem_len], pk[-cfg.elem_len :]
            self._key_kem = MLKEM.construct(param_set=cfg.pq, ek=ek_pq)
            try:
                self._key_t = _import_point(cfg, self._ek_t)
            except ValueError as ve:
                raise ValueError("Invalid ECDH public key") from ve
            self._pk = pk
        else:
            raise ValueError("At least one of 'sk' and 'pk' must be specified")

    def _init_sig(self, sk: Optional[Buffer], pk: Optional[Buffer]) -> None:
        # Composite-ML-DSA.DeserializePrivateKey and DeserializePublicKey
        # (RFC 10073, Sections 4.1 and 4.2)
        cfg = self._sig_cfg

        if sk is not None:
            sk = bytes(sk)
            if len(sk) <= _MLDSA_SEED_LEN:
                raise ValueError("The private key is too short")
            self._key_sig = MLDSA.construct(param_set=cfg.pq, seed=sk[:_MLDSA_SEED_LEN])
            self._key_t = _import_trad_private(cfg, sk[_MLDSA_SEED_LEN:])
            self._secret = sk
            self._pk = self._key_sig.pk + _export_trad_public(cfg, self._key_t)
            if pk is not None and bytes(pk) != self._pk:
                raise ValueError("The private and the public keys do not match")
        elif pk is not None:
            pk = bytes(pk)
            pk_len_pq = MLDSA._sizes[cfg.pq].pk_len
            if len(pk) <= pk_len_pq:
                raise ValueError("The public key is too short")
            self._key_sig = MLDSA.construct(param_set=cfg.pq, pk=pk[:pk_len_pq])
            self._key_t = _import_trad_public(cfg, pk[pk_len_pq:])
            self._pk = pk
        else:
            raise ValueError("At least one of 'sk' and 'pk' must be specified")

    def _is_kem(self) -> bool:
        return self.param_set in _kem_configs

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HybridKey):
            return False

        if other.param_set != self.param_set or other.pk != self.pk:
            return False

        if self._secret is None or other._secret is None:
            # Two public keys, or a public and a private one
            return self._secret is None and other._secret is None

        # A public key can have more than one private key
        # (for instance, RSA with a different but valid d)
        return hmac.compare_digest(self._secret, other._secret)

    def __repr__(self) -> str:
        return "HybridKey(param_set=%s, private=%s)" % (self.param_set, self.has_private())

    def __getstate__(self) -> dict[str, Any]:
        # A private key must not end up in a pickle (unencrypted, and executable on load)
        if self.has_private():
            from pickle import PicklingError

            raise PicklingError("A private hybrid key cannot be pickled")
        # The ECC key cannot be pickled: only keep the encoding
        return {"param_set": self.param_set, "pk": self.pk}

    def __setstate__(self, state: dict[str, Any]) -> None:
        self.__init__(param_set=state["param_set"], pk=state["pk"])  # type: ignore[misc]

    def has_private(self) -> bool:
        """``True`` if this is a private key."""

        return self._secret is not None

    @property
    def sk(self) -> bytes:
        """The private key. Pass it to :func:`construct` to get the key back.

        For the hybrid KEMs, it is the 32-byte seed (the decapsulation key)
        from which all the components are derived.

        For the composite signatures (RFC 10073, Section 4.2), it is
        the 32-byte seed of the ML-DSA key, followed by the traditional private key,
        encoded as:

        * RSA: an ``RSAPrivateKey`` (PKCS#1, DER);
        * ECDSA: an ``ECPrivateKey`` (`RFC 5915`_, DER), with the curve but without the public key;
        * EdDSA: the raw private key of 32 bytes (Ed25519) or 57 bytes (Ed448).

        It is also the content of the private key in a PKCS#8 structure.

        .. _`RFC 5915`: https://www.rfc-editor.org/rfc/rfc5915.html
        """

        if self._secret is None:
            raise ValueError("This is not a private hybrid key")
        return self._secret

    @property
    def pk(self) -> bytes:
        """The public key, made of the post-quantum public key followed by the traditional one.

        For the hybrid KEMs, it is the encapsulation key: the ML-KEM public key,
        followed by the ECDH public key.

        For the composite signatures (RFC 10073, Section 4.1), the ML-DSA public key
        followed by the traditional public key:
        an ``RSAPublicKey`` (PKCS#1, DER) for RSA,
        an uncompressed point for ECDSA, and the raw public key for EdDSA.
        It is also the content of the public key in an X.509 ``SubjectPublicKeyInfo``.
        """

        return self._pk

    def public_key(self) -> HybridKey:
        """A matching hybrid public key.

        Returns:
            a new :class:`HybridKey` object
        """

        return HybridKey(param_set=self.param_set, pk=self.pk)

    @overload
    def export_key(
        self,
        *,
        format: Literal["DER"] = "DER",
        passphrase: Optional[Union[bytes, str]] = None,
        protection: Optional[str] = None,
        prot_params: Optional[ProtParams] = None,
        randfunc: Optional[RNG] = None,
        threads: int = 1,
    ) -> bytes: ...

    @overload
    def export_key(
        self,
        *,
        format: Literal["PEM", "OpenSSH"],
        passphrase: Optional[Union[bytes, str]] = None,
        protection: Optional[str] = None,
        prot_params: Optional[ProtParams] = None,
        randfunc: Optional[RNG] = None,
        threads: int = 1,
    ) -> str: ...

    @overload
    def export_key(
        self,
        *,
        format: str = "DER",
        passphrase: Optional[Union[bytes, str]] = None,
        protection: Optional[str] = None,
        prot_params: Optional[ProtParams] = None,
        randfunc: Optional[RNG] = None,
        threads: int = 1,
    ) -> Union[bytes, str]: ...

    def export_key(
        self,
        *,
        format: str = "DER",
        passphrase: Optional[Union[bytes, str]] = None,
        protection: Optional[str] = None,
        prot_params: Optional[ProtParams] = None,
        randfunc: Optional[RNG] = None,
        threads: int = 1,
    ) -> Union[bytes, str]:
        """Export this key in DER or PEM format (PKCS#8 or X.509).

        Currently, only the composite signature keys have such a format,
        as defined in `RFC 10073`_ (Section 5.3). The hybrid KEM keys have no final
        standard format yet (the provisional one of the X-Wing draft is not supported):
        store them in their raw form (:attr:`sk` and :attr:`pk`).

        A public key is encoded as an X.509 ``SubjectPublicKeyInfo``,
        which contains :attr:`pk`.

        A private key is encoded as a `PKCS#8`_ ``OneAsymmetricKey``
        (in the clear, or encrypted if ``passphrase`` is set),
        which contains :attr:`sk`.

        Args:
          format (string):
            - ``'DER'`` (default): binary encoding, as ``bytes``.
            - ``'PEM'``: textual encoding of `RFC 7468`_, as a string,
              with the label ``PUBLIC KEY``, ``PRIVATE KEY`` or
              ``ENCRYPTED PRIVATE KEY``.
            - ``'OpenSSH'``: (``MLDSA44_ED25519_SHA512`` *only*)
              a key of type ``ssh-mldsa44-ed25519`` (`draft-ietf-sshm-composite-sigs`_),
              as a string: a public key line (like ``~/.ssh/id_mldsa44_ed25519.pub``),
              or a private key (like ``~/.ssh/id_mldsa44_ed25519``, as written
              by ``ssh-keygen``) with an empty comment.

          passphrase (bytes or string):
            (*Private keys only*) The passphrase to protect the private key
            with PBES2 (`PKCS#8`_ ``EncryptedPrivateKeyInfo``), or with
            bcrypt_pbkdf and AES-256 in CTR mode (``'OpenSSH'``).

          protection (string):
            (*Private keys only*) The encryption scheme, when ``passphrase`` is set.
            For all possible protection schemes,
            refer to :ref:`the encryption parameters of PKCS#8<enc_params>`.
            The default is ``'PBKDF2WithHMAC-SHA256AndAES256-CBC'``.
            It must not be set with ``'OpenSSH'``.

          prot_params (dict):
            (*Private keys only*) The parameters to derive the encryption key
            from the passphrase, when ``passphrase`` is set.
            For all possible values,
            refer to :ref:`the encryption parameters of PKCS#8<enc_params>`.
            The defaults meet the OWASP recommendations (with the default
            ``protection``): there is no need to set them.
            With ``'OpenSSH'``, the only parameter is ``iteration_count``,
            the bcrypt_pbkdf rounds (default: 32, like ``ssh-keygen``;
            at most 16384, the limit of :func:`import_key` by default).

          randfunc (callable):
            (*Private keys only*) The RNG for the salt and the IV of the
            encryption (and, with ``'OpenSSH'``, the check value).
            If ``None``, :func:`Crypto.Random.get_random_bytes` is used.

          threads (integer):
            (*Private keys only*)
            The maximum number of threads used to derive the encryption key
            with scrypt (default: 1, no extra threads; 0 for all CPU cores).
            Only useful with a scrypt ``protection`` and a
            ``parallelization`` larger than 1 in ``prot_params``.
            The output does not depend on the number of threads.

        .. warning::
            If you don't provide a passphrase, the private key will be
            exported in the clear!

        Returns:
            ``bytes`` (for ``'DER'``), or a string (for ``'PEM'`` and ``'OpenSSH'``)
            with the encoded key.

        .. _`RFC 10073`: https://www.rfc-editor.org/rfc/rfc10073.html
        .. _`PKCS#8`: https://www.rfc-editor.org/rfc/rfc5958.html
        .. _`RFC 7468`: https://www.rfc-editor.org/rfc/rfc7468.html
        .. _`draft-ietf-sshm-composite-sigs`: https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
        """

        from Crypto.IO import PEM

        if self._is_kem():
            raise ValueError("A hybrid KEM key has no standard encoding: store its 'sk' or its 'pk'")
        if format == "OpenSSH" and self.has_private():
            from Crypto.IO import PKCS8

            PKCS8._check_kdf_params(threads=threads)
            if passphrase is not None:
                passphrase = tobytes(passphrase)
            return self._export_openssh_private(passphrase, protection, prot_params, randfunc)
        if format == "OpenSSH" and (
            passphrase is not None
            or protection is not None
            or prot_params is not None
            or randfunc is not None
            or threads != 1
        ):
            raise ValueError("A public key in the 'OpenSSH' format has no parameters")
        if format == "OpenSSH":
            return self._export_openssh()
        if format not in ("DER", "PEM"):
            raise ValueError("Unknown format '%s'" % format)

        der = self._export_der(
            passphrase=passphrase,
            protection=protection,
            prot_params=prot_params,
            randfunc=randfunc,
            threads=threads,
        )
        if format == "DER":
            return der

        # RFC 7468, Sections 10, 11 and 13
        if not self.has_private():
            label = "PUBLIC KEY"
        elif passphrase is not None:
            label = "ENCRYPTED PRIVATE KEY"
        else:
            label = "PRIVATE KEY"
        return PEM.encode(der, label) + "\n"

    def _openssh_type(self) -> str:
        for key_type, param_set in _openssh_types.items():
            if param_set == self.param_set:
                return key_type
        raise ValueError("There is no OpenSSH key type for %s" % self.param_set.value)

    def _export_openssh(self) -> str:
        from Crypto.PublicKey._openssh import encode_openssh_public

        # string key_type, string composite public key
        # (draft-ietf-sshm-composite-sigs-01, Section 4.1.3, "SSH Public Key Format")
        return encode_openssh_public(self._openssh_type(), [self._pk])

    def _export_openssh_private(
        self,
        passphrase: Optional[bytes],
        protection: Optional[str],
        prot_params: Optional[ProtParams],
        randfunc: Optional[RNG],
    ) -> str:
        from Crypto.PublicKey._openssh import encode_openssh_private, openssh_private_rounds

        key_type = self._openssh_type()
        rounds = openssh_private_rounds(passphrase, protection, prot_params)
        if randfunc is None:
            randfunc = get_random_bytes
        # The composite public key, then the composite private key
        # (draft-ietf-sshm-composite-sigs-01, Section 4.1.4, "SSH Private Key Format"):
        # the ML-DSA seed and the Ed25519 seed, the same as sk
        return encode_openssh_private(key_type, [self._pk], [self._pk, self.sk], passphrase, rounds, randfunc)

    def _export_der(
        self,
        *,
        passphrase: Optional[Union[bytes, str]] = None,
        protection: Optional[str] = None,
        prot_params: Optional[ProtParams] = None,
        randfunc: Optional[RNG] = None,
        threads: int = 1,
    ) -> bytes:
        from Crypto.IO import PKCS8

        oid = self._sig_cfg.oid

        if self._secret is None:
            if (
                passphrase is not None
                or protection is not None
                or prot_params is not None
                or randfunc is not None
                or threads != 1
            ):
                raise ValueError(
                    "The parameters of export_key() for private keys cannot be used with a public key"
                )
            # SubjectPublicKeyInfo, without parameters (RFC 10073, Section 5.3)
            return _create_subject_public_key_info(oid, self._pk, None)

        PKCS8._check_kdf_params(threads=threads)
        if passphrase is not None:
            passphrase = tobytes(passphrase)
            if not passphrase:
                raise ValueError("Empty passphrase")
        elif protection is not None or prot_params is not None:
            raise ValueError("'protection' and 'prot_params' require a passphrase")

        # The privateKey OCTET STRING contains sk, with no further wrapping
        # (RFC 10073, Sections 5.1 and 5.3)
        return PKCS8.wrap(
            self._secret,
            oid,
            passphrase,
            protection,
            prot_params,
            key_params=None,
            randfunc=randfunc,
            threads=threads,
        )

    def _encaps(self, randomness: Optional[bytes] = None) -> tuple[bytes, bytes]:
        """Generate a shared secret and encapsulate it.

        ``randomness`` (random if ``None``) is the input of ``EncapsDerand``:
        32 bytes for ML-KEM, followed by Nseed bytes for the ECDH key.
        Return the 32-byte shared secret and the ciphertext.
        """

        if not self._is_kem():
            raise TypeError("This is not a hybrid KEM key")
        cfg = self._kem_cfg

        if randomness is None:
            randomness = get_random_bytes(_MLKEM_COINS_LEN + cfg.seed_len)
        if len(randomness) != _MLKEM_COINS_LEN + cfg.seed_len:
            raise ValueError("The randomness must be %d bytes long" % (_MLKEM_COINS_LEN + cfg.seed_len))

        # prepareEncapsG (draft-irtf-cfrg-hybrid-kems, Section 5.1.1)
        ss_pq, ct_pq = self._key_kem._encaps(randomness[:_MLKEM_COINS_LEN])
        eph_key = _random_scalar(cfg, randomness[_MLKEM_COINS_LEN:])
        ct_t = eph_key.public_key().export_key(format="raw")
        ss_t = _element_to_shared_secret(eph_key, cast("EccKey", self._key_t))

        return self._combine(ss_pq, ss_t, ct_t), ct_pq + ct_t

    def _decaps(self, ct: bytes) -> bytes:
        """Decapsulate the shared secret from a ciphertext.

        An invalid ML-KEM ciphertext gives a pseudorandom shared secret
        (implicit rejection), but an invalid ECDH point raises :class:`ValueError`."""

        if not self._is_kem():
            raise TypeError("This is not a hybrid KEM key")
        if self._secret is None:
            raise TypeError("This is not a private hybrid key")
        cfg = self._kem_cfg

        ct_len = MLKEM._sizes[cfg.pq].ct_len + cfg.elem_len
        if len(ct) != ct_len:
            raise ValueError("The ciphertext must be %d bytes long" % ct_len)
        ct_pq, ct_t = ct[: -cfg.elem_len], ct[-cfg.elem_len :]

        # prepareDecapsG (draft-irtf-cfrg-hybrid-kems, Section 5.1.1)
        ss_pq = self._key_kem._decaps(ct_pq)
        try:
            ss_t = _element_to_shared_secret(cast("EccKey", self._key_t), _import_point(cfg, ct_t))
        except ValueError as ve:
            raise ValueError("Invalid ECDH point in the ciphertext") from ve

        return self._combine(ss_pq, ss_t, ct_t)

    def _combine(self, ss_pq: bytes, ss_t: bytes, ct_t: bytes) -> bytes:
        # C2PRICombiner, with SHA3-256 as KDF
        h = SHA3_256.new(ss_pq + ss_t + ct_t + self._ek_t + self._kem_cfg.label)
        return h.digest()

    def _sign(self, M_prime: bytes, deterministic: bool, randfunc: RNG) -> bytes:
        """Steps 4 to 6 of Composite-ML-DSA.Sign (RFC 10073, Section 3.2):
        sign the message representative M' with both keys."""

        cfg = self._sig_cfg
        if self._secret is None:
            raise TypeError("Private key is needed to sign")

        if deterministic:
            signer_pq = mldsa.new(self._key_sig, context=cfg.label, deterministic=True)
        else:
            signer_pq = mldsa.new(self._key_sig, context=cfg.label, randfunc=randfunc)
        sig_pq = signer_pq.sign(M_prime)

        if cfg.trad == _TradAlg.EDDSA:
            sig_t = eddsa.new(cast("EccKey", self._key_t), "rfc8032").sign(M_prime)
        else:
            h = cast("ModuleType", cfg.trad_hash).new(M_prime)
            if cfg.trad == _TradAlg.ECDSA:
                ecc_key = cast("EccKey", self._key_t)
                if deterministic:
                    sig_t = DSS.new(ecc_key, "deterministic-rfc6979", "der").sign(h)
                else:
                    sig_t = DSS.new(ecc_key, "fips-186-3", "der", randfunc=randfunc).sign(h)
            elif cfg.trad == _TradAlg.RSA_PKCS15:
                sig_t = pkcs1_15.new(cast("RsaKey", self._key_t)).sign(h)
            else:
                # MGF1 with the same hash, and a salt as long as the digest (Section 6.1).
                # It cannot be deterministic: composite.new() rejects that.
                sig_t = pss.new(cast("RsaKey", self._key_t), rand_func=randfunc).sign(h)

        # Composite-ML-DSA.SerializeSignatureValue (Section 4.3)
        return sig_pq + sig_t

    def _verify(self, M_prime: bytes, signature: bytes) -> bool:
        """Steps 2 and 4 of Composite-ML-DSA.Verify (RFC 10073, Section 3.3):
        both signatures of the message representative M' must be valid."""

        cfg = self._sig_cfg

        # Composite-ML-DSA.DeserializeSignatureValue (Section 4.3)
        sig_len_pq = MLDSA._sizes[cfg.pq].sig_len
        if len(signature) <= sig_len_pq:
            return False
        sig_pq, sig_t = signature[:sig_len_pq], signature[sig_len_pq:]

        try:
            mldsa.new(self._key_sig, context=cfg.label).verify(M_prime, sig_pq)
            if cfg.trad == _TradAlg.EDDSA:
                eddsa.new(cast("EccKey", self._key_t), "rfc8032").verify(M_prime, sig_t)
            else:
                h = cast("ModuleType", cfg.trad_hash).new(M_prime)
                if cfg.trad == _TradAlg.ECDSA:
                    DSS.new(cast("EccKey", self._key_t), "fips-186-3", "der").verify(h, sig_t)
                elif cfg.trad == _TradAlg.RSA_PKCS15:
                    pkcs1_15.new(cast("RsaKey", self._key_t)).verify(h, sig_t)
                else:
                    pss.new(cast("RsaKey", self._key_t)).verify(h, sig_t)
        except ValueError:
            return False
        return True


def generate(*, param_set: ParamSet, randfunc: Optional[RNG] = None) -> HybridKey:
    """Generate a new hybrid private key.

    Args:
      param_set (``ParamSet``):
        Mandatory. The combination of algorithms, for instance ``Hybrid.MLKEM768_X25519``.

      randfunc (callable):
        Optional. The RNG for the new key.
        If ``None``, :func:`Crypto.Random.get_random_bytes` is used.
        For the hybrid KEMs, it is the source of the 32-byte seed.
        For the composite signatures, it is the source of the 32-byte seed of ML-DSA
        and of the new traditional key.

    Returns:
      :class:`HybridKey` : a new private key
    """

    if randfunc is None:
        randfunc = get_random_bytes
    cfg = _check_param_set(param_set)
    if isinstance(cfg, _KEMConfig):
        return HybridKey(param_set=param_set, sk=randfunc(_SEED_LEN))

    # Composite-ML-DSA.KeyGen (RFC 10073, Section 3.1): two fresh keys
    seed_pq = randfunc(_MLDSA_SEED_LEN)
    if len(seed_pq) != _MLDSA_SEED_LEN:
        raise ValueError("randfunc must return %d bytes" % _MLDSA_SEED_LEN)
    key_t = _generate_trad(cfg, randfunc)
    return HybridKey(param_set=param_set, sk=seed_pq + _export_trad_private(cfg, key_t))


def construct(
    *,
    param_set: ParamSet,
    sk: Optional[Buffer] = None,
    pk: Optional[Buffer] = None,
) -> HybridKey:
    """Build a hybrid key (private or public) from its raw encodings,
    as returned by the attributes :attr:`HybridKey.sk` and :attr:`HybridKey.pk`.

    Args:
      param_set (``ParamSet``):
        Mandatory. The combination of algorithms, for instance ``Hybrid.MLKEM768_X25519``.

      sk (bytes):
        The private key, as described in :attr:`HybridKey.sk`.
        For the hybrid KEMs, it is the 32-byte seed.
        For the composite signatures (`RFC 10073`_, Section 4.2),
        the 32-byte ML-DSA seed followed by the traditional private key,
        which must be in that exact (DER) encoding.

      pk (bytes):
        The public key.
        For the hybrid KEMs, it is the encapsulation key:
        the ML-KEM public key, followed by the ECDH public key.
        The ML-KEM public key must pass the modulus check of FIPS 203 (Section 7.2),
        and the ECDH public key must be a valid point.
        For the composite signatures (`RFC 10073`_, Section 4.1),
        the ML-DSA public key followed by the traditional public key,
        as described in :attr:`HybridKey.pk`.

    At least one of ``sk`` and ``pk`` must be present.
    If both are present, they must match, otherwise :class:`ValueError` is raised.

    Returns:
      :class:`HybridKey` : a new hybrid key object

    .. _`RFC 10073`: https://www.rfc-editor.org/rfc/rfc10073.html
    """

    return HybridKey(param_set=param_set, sk=sk, pk=pk)


# The PEM labels for a certificate (RFC 7468, Section 5.1)
_CERTIFICATE_LABELS = ("CERTIFICATE", "X509 CERTIFICATE", "X.509 CERTIFICATE")


def _param_set_from_oid(oid: str) -> ParamSet:
    for param_set, cfg in _sig_configs.items():
        if cfg.oid == oid:
            return param_set
    raise ValueError("Not a supported composite ML-DSA key (OID %s)" % oid)


def _import_subject_public_key_info(encoded: bytes) -> HybridKey:
    # SubjectPublicKeyInfo ::= SEQUENCE {
    #   algorithm         AlgorithmIdentifier,
    #   subjectPublicKey  BIT STRING }
    spki = DerSequence().decode(encoded, nr_elements=2, strict=True)
    algo = spki.decode_item(0, DerSequence, nr_elements=(1, 2))
    param_set = _param_set_from_oid(algo.decode_item(0, DerObjectId))
    # The parameters must be absent (RFC 10073, Section 5.3), but we also accept NULL
    if len(algo) != 1 and algo[1] != b"\x05\x00":  # DER NULL
        raise ValueError("The parameters of a composite AlgorithmIdentifier must be absent")
    pk = spki.decode_item(1, DerBitString)
    return HybridKey(param_set=param_set, pk=pk)


def _import_pkcs8(
    encoded: bytes,
    passphrase: Optional[Union[bytes, str]],
    max_iteration_count: Optional[int],
    threads: int,
    max_memory: Optional[int],
) -> HybridKey:
    from Crypto.IO import PKCS8

    unwrapped = PKCS8.unwrap(encoded, passphrase, max_iteration_count, threads=threads, max_memory=max_memory)
    param_set = _param_set_from_oid(unwrapped.oid)
    # The parameters must be absent (RFC 10073, Section 5.3), but NULL is accepted too
    if unwrapped.params is not None:
        raise ValueError("The parameters of a composite AlgorithmIdentifier must be absent")

    # The privateKey OCTET STRING contains sk, and the optional publicKey
    # (OneAsymmetricKey version 2) must match it
    return HybridKey(param_set=param_set, sk=unwrapped.private_key, pk=unwrapped.public_key)


def _import_der(
    encoded: bytes,
    passphrase: Optional[Union[bytes, str]],
    max_iteration_count: Optional[int],
    threads: int,
    max_memory: Optional[int],
) -> tuple[HybridKey, str]:
    """Import a DER-encoded key. Return the key, and the PEM label (RFC 7468)
    for that structure."""

    # Tell the formats apart from the first elements of the outer SEQUENCE:
    #
    #   SubjectPublicKeyInfo    SEQUENCE { SEQUENCE, BIT STRING }
    #   Certificate             SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }
    #   OneAsymmetricKey        SEQUENCE { INTEGER, ... }
    #   EncryptedPrivateKeyInfo SEQUENCE { SEQUENCE, OCTET STRING }
    types = DerSequence().decode(encoded, nr_elements=(2, 3, 4, 5), strict=True).item_types()

    if types[0] == DerInteger:
        key = _import_pkcs8(encoded, passphrase, max_iteration_count, threads, max_memory)
        return key, "PRIVATE KEY"

    if types == [DerSequence, DerBitString]:
        return _import_subject_public_key_info(encoded), "PUBLIC KEY"

    if types == [DerSequence, DerOctetString]:
        key = _import_pkcs8(encoded, passphrase, max_iteration_count, threads, max_memory)
        return key, "ENCRYPTED PRIVATE KEY"

    if types == [DerSequence, DerSequence, DerBitString]:
        return _import_subject_public_key_info(_extract_subject_public_key_info(encoded)), "CERTIFICATE"

    raise ValueError("Not a DER-encoded composite ML-DSA key")


def _import_openssh(
    data: bytes, passphrase: Optional[Union[bytes, str]], max_iteration_count: Optional[int]
) -> Optional[HybridKey]:
    """Import an OpenSSH public key, certificate or private key,
    or return ``None`` if the data is in none of those formats."""

    from Crypto.IO import PEM
    from Crypto.PublicKey._openssh import (
        check_padding,
        decode_openssh_public,
        import_openssh_private_generic,
        is_openssh_certificate,
        openssh_certificate_to_public_key,
        read_bytes,
        read_public_key_fields,
        read_string,
    )

    # Certificate: only the certified public key is used
    if is_openssh_certificate(data):
        data = openssh_certificate_to_public_key(data)

    # Public key: string key_type, string composite public key
    first = data.split(b" ", 1)[0].decode("latin-1")
    if first in _openssh_types:
        key_type, (pk,) = decode_openssh_public(data, 1)
        return HybridKey(param_set=_openssh_types[key_type], pk=pk)
    if first.startswith(("ssh-", "ecdsa-", "sk-")):
        raise ValueError("Unsupported OpenSSH key type: %r" % first[:64])

    # Private key (PROTOCOL.key in OpenSSH): string key_type, string composite public key,
    # string composite private key, string comment, padding
    # (draft-ietf-sshm-composite-sigs-01, Section 4.1.4, "SSH Private Key Format")
    if data.lstrip().startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
        blob, _, _ = PEM.decode(data.decode("latin-1"))
        password = tobytes(passphrase) if passphrase is not None else b""
        key_type, decrypted, public_blob = import_openssh_private_generic(blob, password, max_iteration_count)
        if key_type not in _openssh_types:
            raise ValueError("Unsupported OpenSSH key type: %r" % key_type[:64])
        pk, decrypted = read_bytes(decrypted)
        sk, decrypted = read_bytes(decrypted)
        _, padding = read_string(decrypted)
        check_padding(padding)
        # The public key outside of the private section must be the same
        if read_public_key_fields(public_blob, tobytes(key_type), 1) != [pk]:
            raise ValueError("The private and the public keys do not match")
        return HybridKey(param_set=_openssh_types[key_type], sk=sk, pk=pk)

    return None


def import_key(
    encoded: Union[Buffer, str],
    passphrase: Optional[Union[bytes, str]] = None,
    *,
    max_iteration_count: Optional[int] = None,
    threads: int = 1,
    max_memory: Optional[int] = None,
) -> HybridKey:
    """Import a hybrid key (public or private) in DER or PEM format (PKCS#8 or X.509).

    Currently, only the composite signature keys have such a format,
    as defined in `RFC 10073`_. The hybrid KEM keys have no final standard format yet
    (the provisional one of the X-Wing draft is not supported): use :func:`construct`.

    The encoding selects the parameter set: check the ``param_set`` of the new key
    if a specific kind of key is expected.

    Args:
      encoded (bytes or string):
        The key to import, in DER format (``bytes``), or in PEM format
        (`RFC 7468`_, as a string or as ``bytes``). It can be:

        * For a **public** key: an X.509 ``SubjectPublicKeyInfo``,
          or an X.509 certificate (the signature of the certificate is not checked).
        * For a **private** key: a `PKCS#8`_ ``OneAsymmetricKey``
          (version 1 or 2, in the clear or encrypted).

        Or, for the keys of OpenSSH (`draft-ietf-sshm-composite-sigs`_),
        only of type ``ssh-mldsa44-ed25519`` (``MLDSA44_ED25519_SHA512``):

        * A public key line, such as the content of ``~/.ssh/id_mldsa44_ed25519.pub``,
          or a certificate line, such as the content of ``~/.ssh/id_mldsa44_ed25519-cert.pub``
          (the certificate is not verified: only the public key is used).
        * A private key (``OPENSSH PRIVATE KEY``), in the clear or encrypted.

        The OID (or the OpenSSH key type) selects the parameter set.
        The parameters of the ``AlgorithmIdentifier`` must be absent
        (or ``NULL``, which is tolerated).

        In PEM format, the label must match the content: ``PUBLIC KEY``,
        ``CERTIFICATE`` (or ``X509 CERTIFICATE``, ``X.509 CERTIFICATE``),
        ``PRIVATE KEY`` or ``ENCRYPTED PRIVATE KEY``.
        The legacy PEM encryption (with the ``Proc-Type`` header) is not supported.

        If the private key also contains the public key (in the ``publicKey`` field
        of a ``OneAsymmetricKey`` version 2), they must match.

      passphrase (bytes or string):
        The passphrase to decrypt an encrypted private key
        (`PKCS#8`_ ``EncryptedPrivateKeyInfo``, or OpenSSH).
        It is ignored if the key is not encrypted.

      max_iteration_count (integer):
        The maximum value allowed for the PBKDF2 iteration count,
        the scrypt cost *N·r·p/8* (that is, *N* for the usual *r=8* and *p=1*),
        or the bcrypt rounds (OpenSSH) of an encrypted private key.
        A malicious key could require an extremely high number of
        iterations, tying up the CPU for hours.
        The default value is None: a limit for each KDF, which keeps
        the key derivation to about one minute at most
        (see :ref:`the limits for decryption<pkcs8_limits>`).
        Set it to ``0`` to disable the check.

      threads (integer):
        The maximum number of threads used to derive the decryption key
        with scrypt (default: 1, no extra threads; 0 for all CPU cores).
        Only a private key protected with scrypt and a parallelization
        parameter larger than 1 can use them.

      max_memory (integer):
        The maximum memory (in bytes) for the key derivation of an encrypted
        private key, as a limit on the **total** of all threads together.
        The default value is None (a limit of 256 MiB).
        Set it to ``0`` to disable the check.

    Returns:
      :class:`HybridKey` : a new hybrid key object

    Raises:
      PassphraseRequiredError:
        (a ``ValueError``) when the private key is encrypted,
        but no passphrase was provided.
      IncorrectPassphraseError:
        (a ``ValueError``) when the private key cannot be decrypted
        with the passphrase (most likely, the passphrase is wrong).
      ValueError: when the key cannot be parsed, it is not a supported
        composite key, or its components do not match.

    .. _`RFC 10073`: https://www.rfc-editor.org/rfc/rfc10073.html
    .. _`PKCS#8`: https://www.rfc-editor.org/rfc/rfc5958.html
    .. _`RFC 7468`: https://www.rfc-editor.org/rfc/rfc7468.html
    .. _`draft-ietf-sshm-composite-sigs`: https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
    """

    from Crypto import PassphraseRequiredError
    from Crypto.IO import PEM, PKCS8

    PKCS8._check_kdf_params(max_iteration_count, threads, max_memory)

    data = encoded.encode("ascii", "replace") if isinstance(encoded, str) else bytes(encoded)
    openssh_key = _import_openssh(data, passphrase, max_iteration_count)
    if openssh_key is not None:
        return openssh_key

    if isinstance(encoded, str):
        text = encoded
    else:
        encoded = bytes(encoded)
        if not encoded.lstrip().startswith(b"-----BEGIN "):
            key, _ = _import_der(encoded, passphrase, max_iteration_count, threads, max_memory)
            return key
        try:
            text = encoded.decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("Not a valid PEM block") from None

    # PEM (RFC 7468). Without a passphrase, PEM.decode() rejects
    # the legacy encryption (the Proc-Type header).
    try:
        der, label, _ = PEM.decode(text)
    except PassphraseRequiredError:
        raise ValueError("The legacy PEM encryption is not supported: encrypt the key with PKCS#8") from None
    if label in _CERTIFICATE_LABELS:
        label = "CERTIFICATE"
    if label not in ("PUBLIC KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "CERTIFICATE"):
        raise ValueError("Unsupported PEM label '%s'" % label)

    key, der_label = _import_der(der, passphrase, max_iteration_count, threads, max_memory)
    if der_label != label:
        raise ValueError("The PEM label '%s' does not match its content (%s)" % (label, der_label))
    return key
