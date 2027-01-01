Digital Signature Algorithm (DSA and ECDSA)
===========================================

DSA and ECDSA are U.S. federal standards for digital signatures, specified in `FIPS PUB 186-4`__.

Their security relies on the discrete logarithm problem in a prime finite field (the original DSA)
or in an elliptic curve field (ECDSA, faster and with smaller keys).

.. danger::
    DSA (with a :doc:`DSA key <../public_key/dsa>`) is insecure: a `joint statement`_
    of the U.S. government lists it among the most vulnerable algorithms, to be replaced *immediately*.
    Use it only to verify existing signatures.

.. _joint statement: https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography

.. note::
    In December 2026, NIST deprecated ECDSA on P-224 and P-256, and it disallows new signatures
    with those curves after 2027. ECDSA on P-384 and P-521 remains acceptable until the end of 2028.
    See :ref:`nist_transition`.

A sender can use a *private* key (loaded from a file) to sign a message::

        >>> from Crypto.Hash import SHA256
        >>> from Crypto.PublicKey import ECC
        >>> from Crypto.Signature import DSS
        >>>
        >>> message = b'I give my permission to order #4355'
        >>> key = ECC.import_key(open('privkey.der').read())
        >>> h = SHA256.new(message)
        >>> signer = DSS.new(key, 'fips-186-3')
        >>> signature = signer.sign(h)

The receiver can use the matching *public* key to verify authenticity of the received message::

        >>> from Crypto.Hash import SHA256
        >>> from Crypto.PublicKey import ECC
        >>> from Crypto.Signature import DSS
        >>>
        >>> key = ECC.import_key(open('pubkey.der').read())
        >>> h = SHA256.new(received_message)
        >>> verifier = DSS.new(key, 'fips-186-3')
        >>> try:
        ...     verifier.verify(h, signature)
        ...     print("The message is authentic.")
        ... except ValueError:
        ...     print("The message is not authentic.")

.. __: http://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf

.. automodule:: Crypto.Signature.DSS
    :members:
