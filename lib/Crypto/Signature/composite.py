# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Composite ML-DSA signatures (RFC 10073): ML-DSA combined with RSA, ECDSA or EdDSA"""

from __future__ import annotations

from typing import Literal, Optional, Protocol, Union, cast

from Crypto.PublicKey.Hybrid import HybridKey, _SigConfig, _TradAlg
from Crypto.Random import get_random_bytes
from Crypto.Util._raw_api import is_buffer
from Crypto.Util._typing import RNG, Buffer

__all__ = ["CompositeSigScheme", "new"]


# The prefix of the message representative M' (RFC 10073, Section 2.2):
# "CompositeAlgorithmSignatures2025"
_PREFIX = bytes.fromhex("436F6D706F73697465416C676F726974686D5369676E61747572657332303235")

# The modes of new(): the standard that defines the encoding of the signature
_MODES = ("rfc10073",)

# The maximum length of the application context (RFC 10073, Section 3.2)
_MAX_CONTEXT_LEN = 255

# The length of the output of SHAKE256 as the pre-hash (RFC 10073, Section 6)
_SHAKE256_PH_LEN = 64


class Hash(Protocol):
    oid: str

    def digest(self) -> bytes: ...


class XOF(Protocol):
    oid: str

    def copy(self) -> XOF: ...

    def read(self, length: int) -> bytes: ...


class CompositeSigScheme:
    """A composite ML-DSA signature object.
    Do not instantiate directly.
    Use :func:`Crypto.Signature.composite.new`.
    """

    def __init__(self, key: HybridKey, mode: str, context: bytes, deterministic: bool, randfunc: RNG) -> None:
        self._key = key
        self._mode = mode
        self._cfg: _SigConfig = key._sig_cfg
        self._context = context
        self._deterministic = deterministic
        self._randfunc = randfunc

    def can_sign(self) -> bool:
        """Return ``True`` if this signature object can be used
        for signing messages."""

        return self._key.has_private()

    def _message(self, msg_or_hash: Union[Buffer, Hash, XOF]) -> bytes:
        """The message representative M' (RFC 10073, Section 2.2):
        Prefix || Label || len(ctx) || ctx || PH(M)"""

        ph = self._cfg.ph
        ph_oid = ph.new().oid

        if is_buffer(msg_or_hash):
            h = ph.new(msg_or_hash)
        elif getattr(msg_or_hash, "oid", None) == ph_oid:
            h = msg_or_hash
        else:
            raise TypeError("'msg_or_hash' must be bytes, or a %s object (the pre-hash)" % ph.__name__)

        if hasattr(h, "read"):
            # SHAKE256 with 64 bytes of output
            if getattr(h, "_is_squeezing", False):
                raise ValueError("The output of the XOF has already been read")
            digest = cast(XOF, h).copy().read(_SHAKE256_PH_LEN)
        else:
            digest = cast(Hash, h).digest()

        context = self._context
        return _PREFIX + self._cfg.label + bytes([len(context)]) + context + digest

    def sign(self, msg_or_hash: Union[Buffer, Hash, XOF]) -> bytes:
        """Compute the composite signature of a message (RFC 10073, Section 3.2).

        Args:
          msg_or_hash (bytes or a hash object):
            The message to sign, as ``bytes``, or a hash object that has processed it
            (the pre-hash of the parameter set: :mod:`Crypto.Hash.SHA256`,
            :mod:`Crypto.Hash.SHA512`, or :mod:`Crypto.Hash.SHAKE256` for
            ``MLDSA87_ED448_SHAKE256``, whose output must not have been read yet).
            The signature is the same in both cases.

        Returns:
            The signature as ``bytes``: the ML-DSA signature (2420, 3309 or 4627 bytes),
            followed by the traditional one.

        Raises:
            TypeError: if the key is not a private key.
        """

        if not self._key.has_private():
            raise TypeError("Private key is needed to sign")

        return self._key._sign(self._message(msg_or_hash), self._deterministic, self._randfunc)

    def verify(self, msg_or_hash: Union[Buffer, Hash, XOF], signature: Buffer) -> None:
        """Check if a composite signature is authentic (RFC 10073, Section 3.3):
        both the ML-DSA signature and the traditional one must be valid.

        Args:
          msg_or_hash (bytes or a hash object):
            The message that was signed, as for :meth:`sign`.

          signature (``bytes``):
            The signature to verify.

        Raises:
            ValueError: if the signature is not authentic.
        """

        if not is_buffer(signature):
            raise TypeError("The signature must be bytes")

        if not self._key._verify(self._message(msg_or_hash), bytes(signature)):
            raise ValueError("The signature is not authentic")


def new(
    key: HybridKey,
    mode: Literal["rfc10073"],
    *,
    context: Optional[Buffer] = None,
    deterministic: bool = False,
    randfunc: Optional[RNG] = None,
) -> CompositeSigScheme:
    """Create a signature object :class:`CompositeSigScheme` that
    can perform or verify a composite ML-DSA signature (RFC 10073).

    Args:
        key (:class:`Crypto.PublicKey.Hybrid.HybridKey`):
            The composite key to use for computing the signature (*private* keys only)
            or for verifying one. Its parameter set must be one of
            the composite signatures (``Hybrid.MLDSA*``).

        mode (string):
            Mandatory. The standard that defines the signature:

            - ``'rfc10073'``: `RFC 10073`_. The traditional signature is encoded
              as in X.509 (for ECDSA, a DER ``Ecdsa-Sig-Value``).

        context (bytes):
            Up to 255 bytes of application context, a constant byte string
            to separate different protocols or different applications of the same key.
            The default is an empty context.

    Keyword Args:
        deterministic (boolean):
            If ``False`` (default), the signature is randomized:
            ML-DSA is *hedged*, and ECDSA and RSASSA-PSS use random nonces and salts.
            If ``True``, the signature only depends on the key, the context and
            the message: ML-DSA is deterministic, and ECDSA follows `RFC 6979`_.
            It cannot be used to sign with RSASSA-PSS.
            Ed25519, Ed448 and RSASSA-PKCS1-v1_5 are always deterministic.
            Verification is the same in all cases (with a public key,
            this option and ``randfunc`` are ignored).

        randfunc (callable):
            The RNG for the randomized signatures: a function that returns
            the requested number of random bytes.
            If ``None``, :func:`Crypto.Random.get_random_bytes` is used.
            It cannot be combined with ``deterministic=True`` (to sign).

    .. _`RFC 10073`: https://www.rfc-editor.org/rfc/rfc10073.html
    .. _`RFC 6979`: https://www.rfc-editor.org/rfc/rfc6979.html
    """

    if not isinstance(key, HybridKey) or key._is_kem():
        raise TypeError("Composite signatures can only be used with composite signature keys (Hybrid.MLDSA*)")
    if mode not in _MODES:
        raise ValueError("Unknown mode '%s'" % (mode,))

    if context is None:
        context = b""
    if not is_buffer(context):
        raise TypeError("The context must be bytes")
    context = bytes(context)
    if len(context) > _MAX_CONTEXT_LEN:
        raise ValueError("The context must not be longer than %d bytes" % _MAX_CONTEXT_LEN)

    # Only signing depends on these options: a verifier accepts any of them
    if deterministic and key.has_private():
        if randfunc is not None:
            raise ValueError("'randfunc' cannot be used for deterministic signatures")
        if key._sig_cfg.trad == _TradAlg.RSA_PSS:
            raise ValueError("RSASSA-PSS signatures cannot be deterministic")
    if randfunc is None:
        randfunc = get_random_bytes

    return CompositeSigScheme(key, mode, context, bool(deterministic), randfunc)
