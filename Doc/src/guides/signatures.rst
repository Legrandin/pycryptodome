.. _guide_signatures:

Sign data and verify signatures
===============================

A digital signature proves that a message was created by the owner of a *private key*,
and that it was not modified afterwards.
Anybody with the matching *public key* can verify the signature.

Signatures do not hide the message: if it must also be confidential,
encrypt it too (see :doc:`public_key_encryption`).

If the two parties share a secret key, a :doc:`MAC <hashing>` is simpler and faster.

The recommended way: RSA PKCS#1 v1.5 with a 3072-bit key
--------------------------------------------------------

:doc:`RSA <../public_key/rsa>` signatures with the :doc:`PKCS#1 v1.5 <../signature/pkcs1_v1_5>` scheme
are supported virtually everywhere (X.509 certificates, TLS, JWT as ``RS384``),
and they are deterministic: the same key and message always produce the same signature.
A 3072-bit key provides 128 bits of security, and NIST considers it acceptable
until the end of 2028 (see :ref:`nist_transition`).
Signatures are 384 bytes long.

The signer generates a key pair once, and publishes the public key.
The RSA method ``export_key()`` returns ``bytes``, so write the file in binary mode:

.. code-block:: python

    from Crypto.PublicKey import RSA

    private_key = RSA.generate(3072)
    with open("public.pem", "wb") as f:
        f.write(private_key.public_key().export_key(format="PEM"))

See :doc:`keys` for how to save the private key too.

The signer computes a :doc:`SHA-384 <../hash/sha384>` hash of the message,
and signs it with the private key:

.. code-block:: python

    from Crypto.Hash import SHA384
    from Crypto.Signature import pkcs1_15

    message = b"I give my permission to order #4355"
    signature = pkcs1_15.new(private_key).sign(SHA384.new(message))

The verifier checks the signature with the public key.
``verify()`` raises ``ValueError`` if the signature is not valid:

.. code-block:: python

    with open("public.pem", "rb") as f:
        public_key = RSA.import_key(f.read())

    try:
        pkcs1_15.new(public_key).verify(SHA384.new(message), signature)
        print("The message is authentic")
    except ValueError:
        print("The message is not authentic")

Both PKCS#1 v1.5 and :doc:`PSS <../signature/pkcs1_pss>` are approved by NIST (FIPS 186-5).
Use PSS (module :mod:`Crypto.Signature.pss`, same API) if a protocol requires it:
RFC 8017 requires it in new applications, as a more robust design,
even though no attack against PKCS#1 v1.5 signatures is known.

RSA, like ECC, will be broken by a large quantum computer.
If signatures must remain valid for many years, use ML-DSA (below).

Alternatives
------------

Choose a different algorithm if a protocol or a standard requires it:

* **ML-DSA**, a post-quantum signature scheme standardized in FIPS 204,
  if signatures must remain secure against future quantum computers,
  or must be acceptable for NIST after 2028.
  Keys and signatures are much larger (several kilobytes):

  .. code-block:: python

      from Crypto.PublicKey import MLDSA
      from Crypto.Signature import mldsa

      mldsa_key = MLDSA.generate(param_set=MLDSA.ML_DSA_65)
      signature = mldsa.new(mldsa_key).sign(message)

      mldsa.new(mldsa_key.public_key()).verify(message, signature)  # ValueError if invalid

  See :doc:`../signature/mldsa`, and :doc:`../signature/composite`
  to combine ML-DSA with a traditional algorithm.

* :doc:`ECDSA <../signature/dsa>` with the NIST curve **P-384**, for much smaller keys
  and signatures (96 bytes) and faster signing, with the same NIST status as RSA.
  The mode ``"deterministic-rfc6979"`` derives the per-signature secret from the key and the message,
  so a weak random generator cannot leak the private key:

  .. code-block:: python

      from Crypto.PublicKey import ECC
      from Crypto.Signature import DSS

      p384_key = ECC.generate(curve="p384")
      signature = DSS.new(p384_key, "deterministic-rfc6979").sign(SHA384.new(message))

      verifier = DSS.new(p384_key.public_key(), "deterministic-rfc6979")
      verifier.verify(SHA384.new(message), signature)       # ValueError if invalid

* :doc:`EdDSA <../signature/eddsa>` with the curve **Ed25519**, which has small keys (32 bytes)
  and signatures (64 bytes), and is used by SSH, for instance.
  NIST deprecated it in December 2026, and disallows new Ed25519 signatures after 2027:

  .. code-block:: python

      from Crypto.Signature import eddsa

      ed25519_key = ECC.generate(curve="ed25519")
      signature = eddsa.new(ed25519_key, "rfc8032").sign(message)

      verifier = eddsa.new(ed25519_key.public_key(), "rfc8032")
      verifier.verify(message, signature)       # ValueError if invalid

* **ECDSA** with the NIST P-256 curve, when a protocol requires it,
  for instance JWT (``ES256``) and many TLS certificates.
  Like Ed25519, NIST deprecated it in December 2026, and disallows new P-256 signatures after 2027:

  .. code-block:: python

      from Crypto.Hash import SHA256

      p256_key = ECC.generate(curve="p256")
      signature = DSS.new(p256_key, "fips-186-3").sign(SHA256.new(message))

      verifier = DSS.new(p256_key.public_key(), "fips-186-3")
      verifier.verify(SHA256.new(message), signature)       # ValueError if invalid

* **ECDSA** with the curve ``secp256k1``, only for the blockchain protocols that require it
  (like Bitcoin). The mode ``"fips-186-3"`` is not valid with this curve:
  use ``"deterministic-rfc6979"`` (as below) or ``"sec1"``, which is the randomized equivalent.
  Those protocols often have additional rules. Bitcoin, for instance,
  only accepts a signature if ``s`` is at most half of the curve order:
  without the parameter ``low_s=True``, about half of the signatures would be refused.

  .. code-block:: python

      bitcoin_key = ECC.generate(curve="secp256k1")
      signature = DSS.new(bitcoin_key, "deterministic-rfc6979", low_s=True).sign(SHA256.new(message))

      verifier = DSS.new(bitcoin_key.public_key(), "deterministic-rfc6979", low_s=True)
      verifier.verify(SHA256.new(message), signature)       # ValueError if invalid or high-S

Sign a large file
-----------------

ECDSA and RSA sign a hash object, so you can hash a large file in chunks first:

.. code-block:: python

    with open("large_file.bin", "rb") as f:
        h = SHA384.new()
        while chunk := f.read(1024 * 1024):
            h.update(chunk)

    signature = pkcs1_15.new(private_key).sign(h)

With Ed25519, pass a :doc:`SHA-512 <../hash/sha512>` object instead of the message
(this variant is called *HashEdDSA*, and it produces a different signature,
so the verifier must do the same).
