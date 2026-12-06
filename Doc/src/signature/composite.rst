Composite ML-DSA
================

Composite ML-DSA (`RFC 10073`_) is a hybrid signature scheme:
each signature is made of an :doc:`ML-DSA <mldsa>` signature and
a traditional one (RSA, ECDSA or EdDSA), over the same message.
A signature is valid only if **both** are valid, so it stays secure
as long as at least one of the two algorithms is secure.

The keys are :ref:`hybrid keys <hybrid_composite>` (:mod:`Crypto.PublicKey.Hybrid`),
and their parameter set selects the combination:

.. csv-table::
   :header: Parameter set, Traditional signature, Pre-hash, "Signature (bytes)"
   :class: compact-table

   "``Hybrid.MLDSA44_RSA2048_PSS_SHA256``", "RSASSA-PSS, SHA-256, 2048-bit key", "SHA-256", "2676"
   "``Hybrid.MLDSA44_RSA2048_PKCS15_SHA256``", "RSASSA-PKCS1-v1_5, SHA-256, 2048-bit key", "SHA-256", "2676"
   "``Hybrid.MLDSA44_ED25519_SHA512``", "Ed25519", "SHA-512", "2484"
   "``Hybrid.MLDSA44_ECDSA_P256_SHA256``", "ECDSA, SHA-256, NIST P-256", "SHA-256", "up to 2492"
   "``Hybrid.MLDSA65_RSA3072_PSS_SHA512``", "RSASSA-PSS, SHA-256, 3072-bit key", "SHA-512", "3693"
   "``Hybrid.MLDSA65_RSA3072_PKCS15_SHA512``", "RSASSA-PKCS1-v1_5, SHA-256, 3072-bit key", "SHA-512", "3693"
   "``Hybrid.MLDSA65_RSA4096_PSS_SHA512``", "RSASSA-PSS, SHA-384, 4096-bit key", "SHA-512", "3821"
   "``Hybrid.MLDSA65_RSA4096_PKCS15_SHA512``", "RSASSA-PKCS1-v1_5, SHA-384, 4096-bit key", "SHA-512", "3821"
   "``Hybrid.MLDSA65_ECDSA_P256_SHA512``", "ECDSA, SHA-256, NIST P-256", "SHA-512", "up to 3381"
   "``Hybrid.MLDSA65_ECDSA_P384_SHA512``", "ECDSA, SHA-384, NIST P-384", "SHA-512", "up to 3413"
   "``Hybrid.MLDSA65_ED25519_SHA512``", "Ed25519", "SHA-512", "3373"
   "``Hybrid.MLDSA87_ECDSA_P384_SHA512``", "ECDSA, SHA-384, NIST P-384", "SHA-512", "up to 4731"
   "``Hybrid.MLDSA87_ED448_SHAKE256``", "Ed448", "SHAKE256 (64 bytes)", "4741"
   "``Hybrid.MLDSA87_RSA3072_PSS_SHA512``", "RSASSA-PSS, SHA-256, 3072-bit key", "SHA-512", "5011"
   "``Hybrid.MLDSA87_RSA4096_PSS_SHA512``", "RSASSA-PSS, SHA-384, 4096-bit key", "SHA-512", "5139"
   "``Hybrid.MLDSA87_ECDSA_P521_SHA512``", "ECDSA, SHA-512, NIST P-521", "SHA-512", "up to 4766"

The two combinations of RFC 10073 with the brainpool curves are not supported.

The message is first hashed with the *pre-hash* function of the parameter set.
Its digest is then signed by both algorithms, together with a fixed prefix,
a label specific to the parameter set, and the application *context*:
up to 255 bytes that separate different protocols or applications
using the same key (empty by default).
The same context must be used to sign and to verify.

By default, the signature is randomized: ML-DSA is *hedged*, and ECDSA and RSASSA-PSS use
random nonces and salts.
With ``deterministic=True``, the signature only depends on the key, the context and
the message (this is not possible with RSASSA-PSS).
Both kinds of signatures are verified in the same way.

The second argument of :func:`~Crypto.Signature.composite.new`, the *mode*, is mandatory: it names the standard
that defines the signature. ``'rfc10073'`` is the signature of `RFC 10073`_,
as used in X.509 certificates.

A sender can use a *private* key (loaded from a file) to sign a message::

        from Crypto.PublicKey import Hybrid
        from Crypto.Signature import composite

        message = b'I give my permission to order #4355'
        key = Hybrid.import_key(open("private_composite.pem").read())
        signer = composite.new(key, 'rfc10073')
        signature = signer.sign(message)

The receiver can use the matching *public* key to verify the authenticity of the received message::

        from Crypto.PublicKey import Hybrid
        from Crypto.Signature import composite

        message = b'I give my permission to order #4355'
        key = Hybrid.import_key(open("public_composite.pem").read())
        verifier = composite.new(key, 'rfc10073')
        try:
            verifier.verify(message, signature)
            print("The message is authentic")
        except ValueError:
            print("The message is not authentic")

Instead of the message, you can also pass a hash object of the pre-hash function
that has processed it (for instance, a large message read in pieces).
The signature is the same::

        from Crypto.Hash import SHA512

        h = SHA512.new()
        for chunk in message_chunks:
            h.update(chunk)
        signature = composite.new(key, 'rfc10073').sign(h)

.. _`RFC 10073`: https://www.rfc-editor.org/rfc/rfc10073.html

.. automodule:: Crypto.Signature.composite

.. autofunction:: new

.. autoclass:: CompositeSigScheme
    :members:
