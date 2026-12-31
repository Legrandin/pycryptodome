Hybrid keys
===========

.. module:: Crypto.PublicKey.Hybrid

A hybrid key combines a post-quantum key with a traditional one:
the result stays secure as long as at least one of the two algorithms is secure.
It protects against quantum computers (thanks to the post-quantum algorithm)
without relying only on an algorithm that is still relatively new
(the traditional one is still there, should the post-quantum one fail).

The combination is selected by the ``param_set`` argument: one of the constants
in the tables below (the members of the enum ``Hybrid.ParamSet``).
It also decides what the key is for: a hybrid KEM key is used with :ref:`HPKE <hpke>`,
and a composite signature key with :doc:`Composite ML-DSA <../signature/composite>`.

Hybrid KEMs
-----------

A hybrid KEM combines a post-quantum KEM (:doc:`ML-KEM <mlkem>`) with
a traditional one (ECDH), to agree on a shared secret.
This module implements the hybrid KEMs of `draft-irtf-cfrg-concrete-hybrid-kems`_,
which are the ones used by HPKE (`draft-ietf-hpke-pq`_):

.. csv-table::
   :header: Constant, Components, "Public key (bytes)", "Ciphertext (bytes)"
   :class: compact-table

   "``Hybrid.MLKEM768_P256_DRAFT``", "ML-KEM-768 + ECDH P-256", "1249", "1153"
   "``Hybrid.MLKEM768_X25519``", "ML-KEM-768 + X25519", "1216", "1120"
   "``Hybrid.MLKEM1024_P384_DRAFT``", "ML-KEM-1024 + ECDH P-384", "1665", "1665"


``Hybrid.MLKEM768_X25519`` is the same as X-Wing, and it is stable.

.. warning::
    ``Hybrid.MLKEM768_P256_DRAFT`` and ``Hybrid.MLKEM1024_P384_DRAFT`` are **provisional**:
    they follow drafts that are not final yet (revision 04 of `draft-irtf-cfrg-concrete-hybrid-kems`_
    and revision 05 of `draft-ietf-hpke-pq`_), so their keys and ciphertexts may not work
    with the final standard. Once it is published, the constants without the suffix ``_DRAFT``
    will be added, and the ``_DRAFT`` ones kept.

The private key is a 32-byte **seed**, from which both the ML-KEM and the ECDH private keys
are derived (neither is available on its own).
The public key is the ML-KEM public key, followed by the ECDH public key
(32 bytes for X25519, an uncompressed SEC1 point for P-256 and P-384)::

    >>> from Crypto.PublicKey import Hybrid
    >>>
    >>> key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)
    >>> pub_key = key.public_key()

To encrypt data with these keys, use :ref:`HPKE <hpke_pq>` (:mod:`Crypto.Protocol.HPKE`).

.. note::
    The composite ML-KEM keys of `draft-ietf-lamps-pq-composite-kem`_ (for X.509 and CMS)
    are not supported yet: they will be added once the draft is published as an RFC.
    They are different KEMs from the ones above, and their keys are not interchangeable.

.. _hybrid_composite:

Composite signatures
--------------------

The parameter sets ``Hybrid.MLDSA*`` are the composite ML-DSA signatures of `RFC 10073`_:
an ML-DSA signature and a traditional one (RSA, ECDSA or EdDSA), over the same message:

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


For RSA, the size of the public key assumes the usual exponent (65537),
and generating a key takes longer (up to a few seconds).

The private key is the 32-byte ML-DSA seed, followed by the traditional private key.
The public key is the ML-DSA public key, followed by the traditional public key::

    >>> from Crypto.PublicKey import Hybrid
    >>>
    >>> key = Hybrid.generate(param_set=Hybrid.MLDSA65_ED25519_SHA512)
    >>> pub_key = key.public_key()

To sign and verify messages with these keys, use :doc:`Composite ML-DSA <../signature/composite>`
(:mod:`Crypto.Signature.composite`).

.. _hybrid_raw:

Storing and exchanging the keys
-------------------------------

Any hybrid key is fully described by its parameter set and by one of its raw byte strings:
:attr:`HybridKey.sk` (the **private** key) or :attr:`HybridKey.pk` (the **public** key).

:func:`construct` rebuilds the key from either of them::

    >>> key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)
    >>> sk, pk = key.sk, key.pk
    >>>
    >>> key2 = Hybrid.construct(param_set=Hybrid.MLKEM768_X25519, sk=sk)
    >>> pub_key = Hybrid.construct(param_set=Hybrid.MLKEM768_X25519, pk=pk)

.. warning::
    The private byte strings are the private key in the clear: protect them.
    No byte string says which parameter set it belongs to: store or agree on it separately.

Composite signature keys can also be exported with :meth:`HybridKey.export_key`
and imported with :func:`import_key`, in DER or PEM: PKCS#8 for the private key
(optionally encrypted with a passphrase), X.509 ``SubjectPublicKeyInfo`` for the public key.
:func:`import_key` also reads the public key from an X.509 certificate::

    >>> key = Hybrid.generate(param_set=Hybrid.MLDSA65_ED25519_SHA512)
    >>> priv_pem = key.export_key(format="PEM", passphrase="secret")
    >>> pub_pem = key.public_key().export_key(format="PEM")
    >>>
    >>> key2 = Hybrid.import_key(priv_pem, "secret")
    >>> pub_key = Hybrid.import_key(pub_pem)

There is no final standard format for hybrid KEM keys yet, so :meth:`HybridKey.export_key` raises :class:`ValueError` for them.
The `X-Wing draft`_ (Section 5.8) defines a provisional PKCS#8 and *SubjectPublicKeyInfo* format
for ``Hybrid.MLKEM768_X25519``, which this library does not support yet.

.. _X-Wing draft: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/

OpenSSH 10.6 and later support the key type ``ssh-mldsa44-ed25519``
(`draft-ietf-sshm-composite-sigs`_), which is ``Hybrid.MLDSA44_ED25519_SHA512``.
:func:`import_key` reads its keys as written by ``ssh-keygen``:
public key lines, certificates (only the public key is used) and private keys,
also encrypted. :meth:`HybridKey.export_key` writes public key lines and private keys
with ``format="OpenSSH"``::

    key = Hybrid.import_key(open("id_mldsa44_ed25519").read(), "passphrase")
    line = key.public_key().export_key(format="OpenSSH")

    new_key = Hybrid.generate(param_set=Hybrid.MLDSA44_ED25519_SHA512)
    private = new_key.export_key(format="OpenSSH", passphrase="passphrase")

An SSH signature of type ``ssh-mldsa44-ed25519`` is a composite signature
with an empty context (:mod:`Crypto.Signature.composite`).
The draft also defines ``ssh-mldsa87-p384`` (``Hybrid.MLDSA87_ECDSA_P384_SHA512``),
which is not supported yet in the OpenSSH formats.

.. _`RFC 10073`: https://www.rfc-editor.org/rfc/rfc10073.html
.. _`draft-ietf-sshm-composite-sigs`: https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
.. _`draft-irtf-cfrg-concrete-hybrid-kems`: https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/
.. _`draft-ietf-hpke-pq`: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
.. _`draft-ietf-lamps-pq-composite-kem`: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/

API
---

.. autofunction:: generate

.. autofunction:: construct

.. autofunction:: import_key

.. autoclass:: HybridKey
    :members:
    :member-order: bysource
