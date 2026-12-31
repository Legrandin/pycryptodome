.. _guide_keys:

Generate, save, and load keys
=============================

Secret keys
-----------

A secret key for a symmetric cipher or a MAC is just a string of random bytes.
Generate it with :func:`Crypto.Random.get_random_bytes`, which uses the random
generator of the operating system:

.. code-block:: python

    from Crypto.Random import get_random_bytes

    key = get_random_bytes(32)

32 bytes (256 bits) are enough for any algorithm. Do not use the module :mod:`random`
of the Python standard library: it is not secure.

Store secret keys outside the source code and the database they protect:
for instance in a key management service, in a secret store, or
in a file readable only by the application.

Derive several keys from one secret
-----------------------------------

If you have one secret (for instance a key, or the output of a key agreement)
but you need several independent keys, for instance one for encryption and one for a MAC,
use :ref:`HKDF <hkdf>`:

.. code-block:: python

    from Crypto.Hash import SHA256
    from Crypto.Protocol.KDF import HKDF

    master_secret = get_random_bytes(32)
    enc_key, mac_key = HKDF(master_secret, 32, salt=b"", hashmod=SHA256,
                            num_keys=2, context=b"my app, v1")

Different values of ``context`` produce unrelated keys.
HKDF is not suitable for passwords: see :doc:`passwords`.

Public and private keys
-----------------------

For signatures and public key encryption you need a *key pair*.
Generate it once, keep the private key secret, and distribute the public key.
The type of key depends on what you will use it for:

.. code-block:: python

    from Crypto.PublicKey import ECC, Hybrid, MLDSA, RSA

    rsa_key = RSA.generate(3072)                       # for signatures (RSA PKCS#1 v1.5)
    p384_key = ECC.generate(curve="p384")              # for smaller signatures (ECDSA)
    mldsa_key = MLDSA.generate(param_set=MLDSA.ML_DSA_65)  # for post-quantum signatures
    hybrid_key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)  # for encryption (HPKE)
                                                       # and key agreement

See :ref:`nist_transition` for how long NIST considers each type of key acceptable.

Save the key in a **PEM** file: a text format that virtually
every other tool and library can read (OpenSSL, and the cryptographic libraries
of Java, Go, .NET, Node.js, and so on).

Encrypt the private key with a password. ``export_key()`` produces
a PKCS#8 structure, protected by default with PBKDF2 and AES-256:

.. code-block:: python

    with open("private.pem", "wt") as f:
        f.write(p384_key.export_key(format="PEM", passphrase="my secret password"))

The public key is not secret, and it does not need a password
(the PEM file contains a standard *SubjectPublicKeyInfo* structure):

.. code-block:: python

    with open("public.pem", "wt") as f:
        f.write(p384_key.public_key().export_key(format="PEM"))

To load the keys back, use ``import_key()``. It accepts PEM, DER, and other common formats:

.. code-block:: python

    with open("private.pem", "rt") as f:
        private_key = ECC.import_key(f.read(), passphrase="my secret password")

    with open("public.pem", "rt") as f:
        public_key = ECC.import_key(f.read())

An incorrect password raises :class:`~Crypto.IncorrectPassphraseError`.
RSA keys work the same way, with :func:`Crypto.PublicKey.RSA.import_key`,
except that the RSA method ``export_key()`` returns ``bytes``,
so write the file in binary mode (``"wb"``).

ML-DSA keys work the same way too, with :func:`Crypto.PublicKey.MLDSA.import_key`.

There is no final standard file format for the hybrid KEM keys (like ``Hybrid.MLKEM768_X25519``) yet.
The `X-Wing draft`_ defines a provisional PKCS#8 and *SubjectPublicKeyInfo* format,
which this library does not support. Store their raw encodings instead: the private key
is a 32-byte seed (:attr:`~Crypto.PublicKey.Hybrid.HybridKey.sk`), to protect like
a secret key, and the public key is :attr:`~Crypto.PublicKey.Hybrid.HybridKey.pk`.
:func:`Crypto.PublicKey.Hybrid.construct` builds the key back from either one:

.. code-block:: python

    seed = hybrid_key.sk
    public_bytes = hybrid_key.public_key().pk

    private_key = Hybrid.construct(param_set=Hybrid.MLKEM768_X25519, sk=seed)
    public_key = Hybrid.construct(param_set=Hybrid.MLKEM768_X25519, pk=public_bytes)

If you need a binary encoding instead of text, pass ``format="DER"``:
it contains the same PKCS#8 and *SubjectPublicKeyInfo* structures.

The keys are interoperable with other tools: for instance,
``openssl pkey -in private.pem`` can read the private key.

Agree on a secret key over an insecure channel
----------------------------------------------

Two parties can agree on a secret key without ever transmitting it,
with a *key encapsulation mechanism* (KEM).
Use a hybrid KEM, which combines ML-KEM-768 (post-quantum) with X25519,
so that the key stays secret even against a future quantum computer.

Only one party (Bob) needs a key pair. The other party (Alice)
uses Bob's public key to create a fresh secret, together with an *encapsulated key*
``enc`` that she sends to Bob. From ``enc`` and his private key, Bob recovers the same secret.
:ref:`HPKE <hpke>` does all of this, and its ``export()`` method derives the key,
in place of a separate KDF:

.. code-block:: python

    from Crypto.Protocol import HPKE

    # Bob, once
    bob_key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)
    bob_public_key = bob_key.public_key()

    # Alice
    alice = HPKE.new(receiver_key=bob_public_key, aead_id=HPKE.AEAD.EXPORT_ONLY)
    alice_secret = alice.export(b"my app, v1", 32)
    enc = alice.enc                             # 1120 bytes, sent to Bob

    # Bob
    bob = HPKE.new(receiver_key=bob_key, aead_id=HPKE.AEAD.EXPORT_ONLY, enc=enc)
    bob_secret = bob.export(b"my app, v1", 32)
    assert alice_secret == bob_secret

Both parties must use the same context (``b"my app, v1"``) and length.
Different contexts produce unrelated keys, so you can export more than one.

Alice must receive Bob's public key in an authenticated way (for instance,
it is signed, or pinned in advance): otherwise, an attacker in the middle
can replace it with its own. Bob does not learn who created ``enc``:
if that matters, Alice must also sign it (see :doc:`signatures`).

The result is a key for :doc:`symmetric encryption <symmetric>`.
To simply encrypt data for a recipient, use :doc:`HPKE <public_key_encryption>` directly.

If a protocol requires *Elliptic Curve Diffie-Hellman* (ECDH), where both parties
have a key pair, use :func:`Crypto.Protocol.DH.key_agreement` with keys on P-384,
which NIST considers acceptable until the end of 2028 (P-256 is deprecated).
ECDH is not secure against quantum computers.
See :doc:`../protocol/dh`.

See also
--------

* :doc:`../public_key/public_key`, for all key types and formats.
* :doc:`../io/pkcs8`, for the encryption algorithms of private keys.

.. _X-Wing draft: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
