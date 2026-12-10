Ascon-Hash256
=============

.. module:: Crypto.Hash.AsconHash256

Ascon-Hash256 is a cryptographic hash of the Ascon family, specified in
`NIST SP 800-232`_ together with :doc:`../cipher/ascon`, and designed for
constrained devices. It produces a 32-byte digest, and offers 128 bits of security
against collisions, preimages and second preimages (note that SHA-256 offers
256 bits of security against preimages and second preimages).

Ascon-Hash256 is slower than SHA-256, especially on desktop and server CPUs.
Its advantages are size and simplicity, not speed.

    >>> from Crypto.Hash import AsconHash256
    >>>
    >>> h_obj = AsconHash256.new()
    >>> h_obj.update(b'Some data')
    >>> print(h_obj.hexdigest())

If the whole message is available at once, :func:`Crypto.Hash.AsconHash256.digest`
returns the digest with a single call, which is faster for short messages::

    >>> print(AsconHash256.digest(b'Some data').hex())

.. note::

    The use of Ascon-Hash256 within HMAC is not approved (Section 6 of `NIST SP 800-232`_):
    :mod:`Crypto.Hash.HMAC` rejects it.

.. _NIST SP 800-232: https://doi.org/10.6028/NIST.SP.800-232

API
---

.. autofunction:: new

.. autofunction:: digest

.. autoclass:: AsconHash256_Hash
    :members:
