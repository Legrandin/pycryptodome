Ascon-AEAD128
=============

.. currentmodule:: Crypto.Cipher.Ascon

Ascon-AEAD128 is an authenticated cipher with associated data (AEAD),
specified in `NIST SP 800-232`_, together with the hash functions of
the Ascon family (:doc:`../hash/ascon_hash256`, :doc:`../hash/ascon_xof128`
and :doc:`../hash/ascon_cxof128`).
It is designed for constrained devices (small microcontrollers, RFID tags, sensors):
it is small in hardware and in software, and it needs no table lookups,
so it runs in constant time.

On desktop and server CPUs, it is slower than AES-GCM (with AES instructions)
and :doc:`chacha20_poly1305`: use Ascon-AEAD128 to talk to devices that use it.

The key is 16 bytes long, and so are the nonce and the authentication tag.

.. warning::

    A nonce **must never** be reused with the same key: it reveals the XOR of the
    plaintexts. Ascon-AEAD128 offers some resilience against accidental nonce reuse
    (Section 4.4.3 of `NIST SP 800-232`_), but it is not a nonce-misuse resistant cipher.

The tag can be truncated to 4 bytes (parameter ``mac_len``, Section 4.2.1):
a forgery attempt succeeds with probability 2\ :sup:`-8·mac_len`.
The standard requires:

* a careful risk analysis before using tags shorter than 8 bytes;
* the same tag length for the whole lifetime of the key;
* that the number of failed decryptions with a key is limited to
  2\ :sup:`8·mac_len-32` (with tags of 8 bytes or longer), and to one with shorter tags
  (unless a risk analysis allows more): the key must be replaced after that.

At most 2\ :sup:`54` bytes can be processed with a key (Section 4.3, R6),
counting the nonces, the associated data and the messages, encrypted or decrypted.
This module only checks the limit for a single message
(it raises :exc:`Crypto.MessageTooLongError`):
the application must replace the key before the total is reached.

Nonce masking
-------------

With a 32-byte key, the nonce-masking option of Section 4.2.2 is used:
the first 16 bytes are the Ascon-AEAD128 key, and the last 16 bytes
are XORed into the nonce, which keeps it secret. Without it, an attacker that sees
messages encrypted with the same nonce under *u* different keys can find one
of the keys with 2\ :sup:`128`/*u* operations; with it, the security
stays at 128 bits whatever the number of keys.

The price is that the same ciphertext and tag are valid for two different keys
and nonces that the attacker chooses (Ascon-AEAD128 with nonce masking is not
*committing*): do not use it when the ciphertext must not be valid under several keys,
for instance when the key is derived from a password.

The ``nonce`` attribute of the cipher object (the value to send along with the
ciphertext) is the nonce before masking.

Example
-------

The API of the cipher and its finite state machine are the same as for the
:doc:`modern modes of operation of block ciphers <modern>`.
As with GCM and ChaCha20-Poly1305, :meth:`AsconCipher.decrypt` returns the plaintext
*before* the tag is checked: do not use it until :meth:`AsconCipher.verify` succeeds,
or use :meth:`AsconCipher.decrypt_and_verify`.

This is an example of encryption::

    >>> from Crypto.Cipher import Ascon
    >>> from Crypto.Random import get_random_bytes
    >>>
    >>> header = b"header"
    >>> data = b"secret"
    >>> key = get_random_bytes(16)
    >>> cipher = Ascon.new(key)
    >>> cipher.update(header)
    >>> ciphertext, tag = cipher.encrypt_and_digest(data)
    >>> nonce = cipher.nonce

The 16-byte nonce is generated randomly, and it is in the ``nonce`` attribute:
it must be sent along with the ciphertext and the tag.

This is how the receiver decrypts the data and checks its authenticity::

    >>> from Crypto.Cipher import Ascon
    >>>
    >>> # We assume that the key was securely shared beforehand
    >>> cipher = Ascon.new(key, nonce=nonce)
    >>> cipher.update(header)
    >>> try:
    ...     plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    ...     print("The message was: " + plaintext.decode())
    ... except ValueError:
    ...     print("Incorrect decryption")

.. _NIST SP 800-232: https://doi.org/10.6028/NIST.SP.800-232

.. automodule:: Crypto.Cipher.Ascon

.. autofunction:: new

.. autoclass:: AsconCipher
    :members:
