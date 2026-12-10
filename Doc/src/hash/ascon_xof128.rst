Ascon-XOF128
============

.. module:: Crypto.Hash.AsconXOF128

Ascon-XOF128 is an *extendable-output function* (XOF) of the Ascon family,
specified in `NIST SP 800-232`_ and designed for constrained devices.

As a XOF, it is a generalization of a cryptographic hash function:
it can produce outputs of any desired length.
Output bits do **not** depend on the output length.

The *128* in its name is its security level (in bits),
for outputs of 32 bytes or longer (Section 5.5 of `NIST SP 800-232`_).

In the following example, the output is 26 bytes (208 bits) long::

    >>> from Crypto.Hash import AsconXOF128
    >>>
    >>> xof = AsconXOF128.new()
    >>> xof.update(b'Some data')
    >>> print(xof.read(26).hex())

See also :doc:`ascon_cxof128`, with a customization string.

.. _NIST SP 800-232: https://doi.org/10.6028/NIST.SP.800-232

API
---

.. autofunction:: new

.. autoclass:: AsconXOF
    :members:
