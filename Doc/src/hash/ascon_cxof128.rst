Ascon-CXOF128
=============

.. module:: Crypto.Hash.AsconCXOF128

Ascon-CXOF128 is an *extendable-output function* (XOF) of the Ascon family,
specified in `NIST SP 800-232`_ and designed for constrained devices.

It is a customizable version of :doc:`ascon_xof128`, which allows for additional
domain separation via a customization string, up to 256 bytes long
(``custom`` parameter to :func:`Crypto.Hash.AsconCXOF128.new`).

.. hint::

  For instance, if you are using Ascon-CXOF128 in two applications,
  by picking different customization strings you can ensure
  that they will never end up using the same digest in practice.
  The important factor is that the strings are different;
  what the strings say does not matter.

Unlike :doc:`cshake128`, Ascon-CXOF128 with an empty customization string
is **not** the same as Ascon-XOF128: the two functions always give different outputs.

In the following example, we extract 26 bytes (208 bits) from the XOF::

    >>> from Crypto.Hash import AsconCXOF128
    >>>
    >>> xof = AsconCXOF128.new(custom=b'Email Signature')
    >>> xof.update(b'Some data')
    >>> print(xof.read(26).hex())

The object is a :class:`Crypto.Hash.AsconXOF128.AsconXOF`, as for Ascon-XOF128.

.. _NIST SP 800-232: https://doi.org/10.6028/NIST.SP.800-232

API
---

.. autofunction:: new
