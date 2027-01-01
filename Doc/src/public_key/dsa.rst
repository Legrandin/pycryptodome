DSA
===

.. danger::
    DSA is insecure. In December 2026, a `joint statement`_ of the U.S. government
    listed it among the most vulnerable algorithms, to be replaced *immediately*.
    NIST disallows it for new signatures: only verifying existing signatures is allowed.
    Do not use DSA in new designs: see :ref:`guide_signatures` for the alternatives.

DSA_ is a public key signature algorithm. Its security is
based on the discrete logarithm problem (DLP_). Given a cyclic
group, a generator *g*, and an element *h*, it is hard
to find an integer *x* such that :math:`g^x = h`.

The group is actually a sub-group over the integers modulo *p*, with *p* prime.
The sub-group order is *q*, which is prime too; it always holds that *(p-1)* is a multiple of *q*.
The cryptographic strength is linked to the magnitude of *p* and *q*.
The signer holds a value *x* (*0<x<q-1*) as private key, and its public
key (*y* where :math:`y=g^x \text{ mod } p`) is distributed.

The algorithm can only be used for authentication (digital signature).
DSA cannot be used for confidentiality (encryption).

The values *(p,q,g)* are called *domain parameters*;
they are not sensitive but must be shared by both parties (the signer and the verifier).
Different signers can share the same domain parameters with no security
concerns.

The DSA signature is twice as big as the size of *q* (64 bytes if *q* is 256 bit
long).

This module provides facilities for generating new DSA keys and for constructing
them from known components.

As an example, this is how you generate a new DSA key pair, save the public
key in a file called ``public_key.pem``, sign a message (with
:mod:`Crypto.Signature.DSS`), and verify it::

    >>> from Crypto.PublicKey import DSA
    >>> from Crypto.Signature import DSS
    >>> from Crypto.Hash import SHA256
    >>>
    >>> # Create a new DSA key
    >>> key = DSA.generate(2048)
    >>> f = open("public_key.pem", "w")
    >>> f.write(key.publickey().export_key())
    >>> f.close()
    >>>
    >>> # Sign a message
    >>> message = b"Hello"
    >>> hash_obj = SHA256.new(message)
    >>> signer = DSS.new(key, 'fips-186-3')
    >>> signature = signer.sign(hash_obj)
    >>> 
    >>> # Load the public key
    >>> f = open("public_key.pem", "r")
    >>> hash_obj = SHA256.new(message)
    >>> pub_key = DSA.import_key(f.read())
    >>> verifier = DSS.new(pub_key, 'fips-186-3')
    >>>
    >>> # Verify the authenticity of the message
    >>> try:
    ...     verifier.verify(hash_obj, signature)
    ...     print("The message is authentic.")
    ... except ValueError:
    ...     print("The message is not authentic.")

.. _DSA: http://en.wikipedia.org/wiki/Digital_Signature_Algorithm
.. _DLP: http://www.cosic.esat.kuleuven.be/publications/talk-78.pdf
.. _joint statement: https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography

.. automodule:: Crypto.PublicKey.DSA
    :members:
