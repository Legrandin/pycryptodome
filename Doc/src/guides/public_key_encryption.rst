.. _guide_public_key_encryption:

Encrypt data for a recipient's public key
=========================================

Use this when anybody who knows the recipient's *public key* must be able
to encrypt data, but only the recipient, who has the matching *private key*,
can decrypt it. The two parties don't need to share a secret in advance.

The recommended way: HPKE
-------------------------

:ref:`HPKE <hpke>` (Hybrid Public Key Encryption, RFC 9180) is a standard
that combines a public key algorithm, to agree on a fresh secret key,
with authenticated symmetric encryption (like AES-GCM), to encrypt messages
of any size.

The recommended key is a :doc:`hybrid key <../public_key/hybrid>` that combines
ML-KEM-768 (post-quantum, FIPS 203) with X25519 (the same as X-Wing):
the data stays confidential even if one day a quantum computer breaks X25519,
or if ML-KEM turns out to be weaker than expected.
Data encrypted today with a traditional ECC or RSA key could be recorded now
and decrypted later by a quantum computer.

First, the recipient generates a key pair, keeps the private key,
and publishes the public key.
There is no final standard file format for hybrid KEM keys yet
(the X-Wing draft defines a provisional one, which this library does not support): the public key
is a string of 1216 bytes (:attr:`~Crypto.PublicKey.Hybrid.HybridKey.pk`),
and the private key a 32-byte seed (:attr:`~Crypto.PublicKey.Hybrid.HybridKey.sk`),
to protect like any :ref:`secret key <guide_keys>`:

.. code-block:: python

    from Crypto.PublicKey import Hybrid

    private_key = Hybrid.generate(param_set=Hybrid.MLKEM768_X25519)
    with open("public.bin", "wb") as f:
        f.write(private_key.public_key().pk)

The sender encrypts a message with the recipient's public key.
It must deliver two items to the recipient:
the *encapsulated key* ``enc`` (1120 bytes) and the ciphertext:

.. code-block:: python

    from Crypto.Protocol import HPKE

    with open("public.bin", "rb") as f:
        recipient_key = Hybrid.construct(param_set=Hybrid.MLKEM768_X25519, pk=f.read())

    encryptor = HPKE.new(receiver_key=recipient_key,
                         aead_id=HPKE.AEAD.AES256_GCM)
    ciphertext = encryptor.seal(b"Attack at dawn")
    data = encryptor.enc + ciphertext

The recipient decrypts with its private key:

.. code-block:: python

    enc, ciphertext = data[:1120], data[1120:]
    decryptor = HPKE.new(receiver_key=private_key,
                         aead_id=HPKE.AEAD.AES256_GCM,
                         enc=enc)
    plaintext = decryptor.unseal(ciphertext)    # ValueError if invalid
    assert plaintext == b"Attack at dawn"

The sender and the recipient must agree in advance on the AEAD algorithm
(here, ``AES256_GCM``). ``unseal()`` raises ``ValueError`` if the data was modified
or if it was not encrypted for this private key.

Things to know
~~~~~~~~~~~~~~

* With one ``encryptor``, the sender can ``seal()`` several messages: they share
  the same ``enc``, and the recipient must ``unseal()`` them in the same order.
* The recipient does not learn *who* encrypted the message: anybody can use a public key.
  If the recipient must also know that the message comes from a specific sender,
  the sender must also sign it (see :doc:`signatures`).
  The authenticated modes of :ref:`HPKE <hpke>` are not available with hybrid keys.
* HPKE with post-quantum keys is defined in `draft-ietf-hpke-pq`_, which is not final yet.
  The hybrid KEM ``MLKEM768_X25519`` itself is stable.

.. _draft-ietf-hpke-pq: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/

Alternative: X25519 only
------------------------

If the size of the keys and of ``enc`` matters more than protection
against quantum computers, use a traditional ECC key on Curve25519 (X25519),
with the same HPKE API. The public key fits in a PEM file and ``enc`` is only 32 bytes:

.. code-block:: python

    from Crypto.PublicKey import ECC

    x25519_key = ECC.generate(curve="curve25519")

    encryptor = HPKE.new(receiver_key=x25519_key.public_key(),
                         aead_id=HPKE.AEAD.AES256_GCM)
    ciphertext = encryptor.seal(b"Attack at dawn")

    decryptor = HPKE.new(receiver_key=x25519_key,
                         aead_id=HPKE.AEAD.AES256_GCM,
                         enc=encryptor.enc)          # enc is 32 bytes long
    assert decryptor.unseal(ciphertext) == b"Attack at dawn"

X25519 is not a NIST-approved algorithm: if you need one, use a P-384 key
(``ECC.generate(curve="p384")``, with a 97-byte ``enc``),
which NIST considers acceptable until the end of 2028 (see :ref:`nist_transition`).

Alternative: RSA
----------------

If the recipient already has an RSA key, or you must interoperate with a system based on RSA,
encrypt a random AES key with :ref:`RSA-OAEP <rsa_oaep>`,
and the data with the AES key:

.. code-block:: python

    from Crypto.Cipher import AES, PKCS1_OAEP
    from Crypto.PublicKey import RSA
    from Crypto.Random import get_random_bytes

    rsa_private_key = RSA.generate(3072)      # the recipient's key
    rsa_public_key = rsa_private_key.public_key()

    # The sender
    session_key = get_random_bytes(16)
    enc_session_key = PKCS1_OAEP.new(rsa_public_key).encrypt(session_key)
    nonce = get_random_bytes(12)
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(b"Attack at dawn")
    data = enc_session_key + nonce + ciphertext + tag

    # The recipient
    key_len = rsa_private_key.size_in_bytes()          # 384 bytes for RSA-3072
    enc_session_key, nonce = data[:key_len], data[key_len:key_len + 12]
    ciphertext, tag = data[key_len + 12:-16], data[-16:]
    session_key = PKCS1_OAEP.new(rsa_private_key).decrypt(enc_session_key)
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    assert cipher.decrypt_and_verify(ciphertext, tag) == b"Attack at dawn"

RSA-OAEP alone can only encrypt short data (at most 342 bytes with a 3072-bit key),
which is why it is only used for the AES key.
Do not use :doc:`PKCS#1 v1.5 encryption <../cipher/pkcs1_v1_5>` in new designs.

RSA is not secure against quantum computers either, and NIST deprecates it after 2028.
