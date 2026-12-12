:mod:`Crypto.Util.asn1` module
==============================

.. module:: Crypto.Util.asn1

This module encodes and decodes the ASN.1 types most used in cryptography,
in DER (see `A Warm Welcome to ASN.1 and DER`_).

Invalid data (when decoding) and invalid values (when encoding) raise ``ValueError``,
and no other exception.

Encoding
--------

Build the structure with the objects of the types, and call ``encode()``.
An item of a :class:`DerSequence` can also be a Python integer (for an INTEGER),
or bytes with a complete DER element.

.. code-block:: python

    >>> from Crypto.Util.asn1 import DerSequence, DerObjectId, DerNull
    >>>
    >>> # AlgorithmIdentifier of rsaEncryption
    >>> algo = DerSequence([DerObjectId("1.2.840.113549.1.1.1"), DerNull()])
    >>> algo.encode().hex()
    '300d06092a864886f70d0101010500'

Decoding
--------

Decode the outer element, then each item of a :class:`DerSequence`
with :meth:`~DerSequence.decode_item`, or all of them with :meth:`~DerSequence.decode_items`.
They return the value of the item: an ``int``, ``str``, ``bytes``, ``bool`` or ``None``,
or a :class:`DerSequence` to decode further.

.. code-block:: python

    >>> from Crypto.Util.asn1 import DerSequence, DerObjectId, DerBitString
    >>>
    >>> # SubjectPublicKeyInfo ::= SEQUENCE {
    >>> #     algorithm         AlgorithmIdentifier,
    >>> #     subjectPublicKey  BIT STRING }
    >>> spki = DerSequence().decode(data, strict=True)
    >>> algo, public_key = spki.decode_items(DerSequence, DerBitString)
    >>> oid = algo.decode_item(0, DerObjectId)

The INTEGERs in a :class:`DerSequence` are already decoded:
``seq[i]`` is a Python integer.

With ``strict=True``, the INTEGERs must also be in their shortest encoding,
as required by DER.
The items decoded with :meth:`~DerSequence.decode_item`
and :meth:`~DerSequence.decode_items` get the same ``strict`` mode as their sequence.

Tagged and optional items
-------------------------

An element with a context-specific tag (like ``[0]``) needs that tag, ``implicit``
or ``explicit``, both when encoding and when decoding:

.. code-block:: python

    >>> from Crypto.Util.asn1 import DerInteger
    >>>
    >>> DerInteger(5, explicit=0).encode().hex()
    'a003020105'
    >>> seq.decode_item(2, DerInteger, explicit=0)
    5

To tell apart the items of a :class:`DerSequence` with optional members,
:meth:`~DerSequence.item_types` returns the type of each item from its tag,
without decoding it.

API
---

.. autoclass:: DerSequence
    :members:

.. autoclass:: DerSetOf
    :members:

.. autoclass:: DerInteger
    :members:

.. autoclass:: DerBoolean
    :members:

.. autoclass:: DerOctetString
    :members:
    :inherited-members:

.. autoclass:: DerBitString
    :members:

.. autoclass:: DerObjectId
    :members:

.. autoclass:: DerNull
    :members:
    :inherited-members:

.. autoclass:: ContextTag

.. autoclass:: DerObject
    :members:

.. _`A Warm Welcome to ASN.1 and DER`: https://letsencrypt.org/docs/a-warm-welcome-to-asn1-and-der/
