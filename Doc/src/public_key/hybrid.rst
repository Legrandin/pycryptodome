Hybrid keys
===========

.. module:: Crypto.PublicKey.Hybrid

A hybrid key combines a post-quantum key with a traditional one:
the result stays secure as long as at least one of the two algorithms is secure.
It protects against quantum computers (thanks to the post-quantum algorithm)
without relying only on an algorithm that is still relatively new
(the traditional one is still there, should the post-quantum one fail).

The combination is selected by the ``param_set`` argument, one of the members of
the enum :class:`Crypto.PublicKey.Hybrid.ParamSet`
(also available as constants at the module level, for instance ``Hybrid.MLKEM768_X25519``).
The parameter set also decides what the key can be used for.

The hybrid KEM keys are used with :ref:`HPKE <hpke>`, and the composite signature keys
with :doc:`Composite ML-DSA <../signature/composite>`.
They can be stored and exchanged in their raw form (see :ref:`below <hybrid_raw>`),
and the composite signature keys also in PKCS#8 and X.509.

Hybrid KEMs
-----------

A hybrid KEM combines a post-quantum KEM (:doc:`ML-KEM <mlkem>`) with
a traditional one (ECDH), to agree on a shared secret.
This module implements the hybrid KEMs of `draft-irtf-cfrg-concrete-hybrid-kems`_,
which are the ones used by HPKE (`draft-ietf-hpke-pq`_):

.. csv-table::
   :header: Hybrid KEM, Constant, Components, Public key, Ciphertext
   :widths: 20, 30, 20, 15, 15

   "MLKEM768-P256", "``Hybrid.MLKEM768_P256_DRAFT``", "ML-KEM-768 and NIST P-256", "1249 bytes", "1153 bytes"
   "MLKEM768-X25519", "``Hybrid.MLKEM768_X25519``", "ML-KEM-768 and X25519", "1216 bytes", "1120 bytes"
   "MLKEM1024-P384", "``Hybrid.MLKEM1024_P384_DRAFT``", "ML-KEM-1024 and NIST P-384", "1665 bytes", "1665 bytes"

MLKEM768-X25519 is the same as X-Wing, which is stable.

.. warning::
    MLKEM768-P256 and MLKEM1024-P384 are **provisional**, hence the suffix ``_DRAFT``
    of their constants. Their definition comes from drafts that are not final yet:
    revision 04 of `draft-irtf-cfrg-concrete-hybrid-kems`_
    and revision 05 of `draft-ietf-hpke-pq`_.

    Once the drafts are final, the constants without the suffix
    (``Hybrid.MLKEM768_P256`` and ``Hybrid.MLKEM1024_P384``) will be added.

A private key is a **seed** of 32 random bytes:
the ML-KEM key and the ECDH key are both derived from it.
The two private keys are never used on their own.
The public key is the ML-KEM public key, followed by the ECDH public key
(32 bytes for X25519, an uncompressed SEC1 point for P-256 and P-384).

With this module you can generate a new hybrid KEM key, and get its public key::

    >>> from Crypto.PublicKey import Hybrid
    >>>
    >>> key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)
    >>> pub_key = key.public_key()

To encrypt data with these keys, use :ref:`HPKE <hpke>` (:mod:`Crypto.Protocol.HPKE`).

.. _hybrid_raw:

Storing and exchanging the keys
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A key is fully described by its parameter set and by one of two byte strings:

* :attr:`HybridKey.seed`: the 32-byte **private** key,
  from which all the components are derived;
* :attr:`HybridKey.pk`: the **public**.

:func:`construct` rebuilds the key from either of them::

    >>> from Crypto.PublicKey import Hybrid
    >>>
    >>> key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)
    >>> seed = key.seed            # Keep it secret!
    >>> pk = key.pk                # Give it to the senders
    >>>
    >>> key2 = Hybrid.construct(param_set=Hybrid.MLKEM768_X25519, seed=seed)
    >>> pub_key = Hybrid.construct(param_set=Hybrid.MLKEM768_X25519, pk=pk)

.. warning::
    The seed is the private key, in the clear: protect it as such.
    The byte strings do not say which parameter set they belong to:
    store or agree on it separately.

.. _hybrid_composite:

Composite signatures
--------------------

The parameter sets ``Hybrid.MLDSA*`` are the composite ML-DSA signatures of `RFC 10073`_
(see :doc:`../signature/composite` for signing):

.. csv-table::
   :header: Constant, Components, "Public key (bytes)", "Signature (bytes)"
   :class: compact-table

   "``Hybrid.MLDSA44_RSA2048_PSS_SHA256``", "ML-DSA-44 + RSA-PSS 2048", "1582", "2676"
   "``Hybrid.MLDSA44_RSA2048_PKCS15_SHA256``", "ML-DSA-44 + RSA PKCS#1 v1.5 2048", "1582", "2676"
   "``Hybrid.MLDSA44_ED25519_SHA512``", "ML-DSA-44 + Ed25519", "1344", "2484"
   "``Hybrid.MLDSA44_ECDSA_P256_SHA256``", "ML-DSA-44 + ECDSA P-256", "1377", "up to 2492"
   "``Hybrid.MLDSA65_RSA3072_PSS_SHA512``", "ML-DSA-65 + RSA-PSS 3072", "2350", "3693"
   "``Hybrid.MLDSA65_RSA3072_PKCS15_SHA512``", "ML-DSA-65 + RSA PKCS#1 v1.5 3072", "2350", "3693"
   "``Hybrid.MLDSA65_RSA4096_PSS_SHA512``", "ML-DSA-65 + RSA-PSS 4096", "2478", "3821"
   "``Hybrid.MLDSA65_RSA4096_PKCS15_SHA512``", "ML-DSA-65 + RSA PKCS#1 v1.5 4096", "2478", "3821"
   "``Hybrid.MLDSA65_ECDSA_P256_SHA512``", "ML-DSA-65 + ECDSA P-256", "2017", "up to 3381"
   "``Hybrid.MLDSA65_ECDSA_P384_SHA512``", "ML-DSA-65 + ECDSA P-384", "2049", "up to 3413"
   "``Hybrid.MLDSA65_ED25519_SHA512``", "ML-DSA-65 + Ed25519", "1984", "3373"
   "``Hybrid.MLDSA87_ECDSA_P384_SHA512``", "ML-DSA-87 + ECDSA P-384", "2689", "up to 4731"
   "``Hybrid.MLDSA87_ED448_SHAKE256``", "ML-DSA-87 + Ed448", "2649", "4741"
   "``Hybrid.MLDSA87_RSA3072_PSS_SHA512``", "ML-DSA-87 + RSA-PSS 3072", "2990", "5011"
   "``Hybrid.MLDSA87_RSA4096_PSS_SHA512``", "ML-DSA-87 + RSA-PSS 4096", "3118", "5139"
   "``Hybrid.MLDSA87_ECDSA_P521_SHA512``", "ML-DSA-87 + ECDSA P-521", "2725", "up to 4766"

For RSA, the size of the public key assumes the usual public exponent (65537).

A private key is :attr:`HybridKey.sk`: the 32-byte ML-DSA seed followed by
the traditional private key; the public key is :attr:`HybridKey.pk`.
Both can be rebuilt with :func:`construct`, and the keys can be exported
with :meth:`HybridKey.export_key` and imported with :func:`import_key`
(PKCS#8, X.509 ``SubjectPublicKeyInfo`` and certificates)::

    >>> from Crypto.PublicKey import Hybrid
    >>>
    >>> key = Hybrid.generate(param_set=Hybrid.MLDSA65_ED25519_SHA512)
    >>> pem = key.export_key(format="PEM", passphrase="secret")
    >>> key2 = Hybrid.import_key(pem, "secret")

.. _`RFC 10073`: https://www.rfc-editor.org/rfc/rfc10073.html
.. _`draft-irtf-cfrg-concrete-hybrid-kems`: https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/
.. _`draft-ietf-hpke-pq`: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/

API
---

.. autoclass:: ParamSet
    :members: MLKEM768_P256_DRAFT, MLKEM768_X25519, MLKEM1024_P384_DRAFT
    :member-order: bysource

.. autodata:: MLKEM768_P256_DRAFT
.. autodata:: MLKEM768_X25519
.. autodata:: MLKEM1024_P384_DRAFT

.. autofunction:: generate

.. autofunction:: construct

.. autofunction:: import_key

.. autoclass:: HybridKey
    :members:
    :member-order: bysource
