Hybrid keys
===========

.. currentmodule:: Crypto.PublicKey.Hybrid

A hybrid key combines a post-quantum key with a traditional one:
the result stays secure as long as at least one of the two algorithms is secure.
It protects against quantum computers (thanks to the post-quantum algorithm)
without relying only on an algorithm that is still relatively new
(the traditional one is still there, should the post-quantum one fail).

The combination is selected by the ``param_set`` argument, one of the members of
the enum :class:`Crypto.PublicKey.Hybrid.ParamSet`
(also available as constants at the module level, for instance ``Hybrid.MLKEM768_X25519``).
The parameter set also decides what the key can be used for.

Currently, hybrid keys are used with :ref:`HPKE <hpke>`.
They can be stored and exchanged in their raw form (see :ref:`below <hybrid_raw>`),
but not yet in an ASN.1 format such as PKCS#8 or X.509.

Hybrid KEMs (ML-KEM + ECDH)
---------------------------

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
    (which passed the last call of the CFRG, but still needs revisions)
    and revision 05 of `draft-ietf-hpke-pq`_.
    They are compatible with other implementations of the same drafts,
    such as Go's ``crypto/hpke``.

    Once the drafts are final, the constants without the suffix
    (``Hybrid.MLKEM768_P256`` and ``Hybrid.MLKEM1024_P384``) will be added.
    If nothing changed, they will be the same as the ``_DRAFT`` ones.
    If something changed, they will implement the final version,
    and the ``_DRAFT`` constants will keep the behaviour of the draft, at least for a while,
    so that you can migrate your keys and data.
    The part most likely to change is how the private ECDH key is derived from the seed:
    the same seed could then give a different key pair.

A private key is a **seed** of 32 random bytes:
the ML-KEM key and the ECDH key are both derived from it.
The two private keys are never used on their own, or with another algorithm.
The public key is the ML-KEM public key, followed by the ECDH public key
(32 bytes for X25519, an uncompressed point for P-256 and P-384).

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

* :attr:`HybridKey.seed`: the 32-byte **private** key (the decapsulation key of the hybrid KEM),
  from which all the components are derived;
* :attr:`HybridKey.pk`: the **public** key (the encapsulation key of the hybrid KEM).

They are the same encodings as in X-Wing and in other implementations, for instance
Go's ``crypto/hpke`` (``PrivateKey.Bytes()`` and ``PublicKey.Bytes()``).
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

.. _`draft-irtf-cfrg-concrete-hybrid-kems`: https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/
.. _`draft-ietf-hpke-pq`: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/

API
---

.. automodule:: Crypto.PublicKey.Hybrid
    :members:
    :member-order: bysource
