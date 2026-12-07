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
and :doc:`chacha20_poly1305`.

The key is 16 bytes long, and so are the nonce and the authentication tag.

.. warning::

    A nonce **must never** be reused with the same key: it reveals the XOR of the
    plaintexts. Ascon-AEAD128 offers some resilience against accidental nonce reuse
    (Section 4.4.3 of `NIST SP 800-232`_), but it is not a nonce-misuse resistant cipher.

At most 2\ :sup:`54` bytes can be processed with a key (Section 4.3, R6),
counting the nonces, the associated data and the messages, encrypted or decrypted.
This module only checks the limit for a single message
(it raises :exc:`Crypto.MessageTooLongError`):
the application must replace the key before the total is reached.

Tag length
----------

The tag is what allows the receiver to detect a message that was modified or forged.
By default, it is 16 bytes long. An attacker who sends made-up messages
has to guess the right tag, and with 16 bytes the chance that a guess is
accepted is so small (1 in 2\ :sup:`128`) that it will never happen,
however many messages are sent.

A shorter tag saves bandwidth and storage: you can select it with the parameter
``mac_len``, from 4 to 16 bytes. The shortened tag is simply the first ``mac_len`` bytes
of the full one (Section 4.2.1 of `NIST SP 800-232`_).
The price is that guessing becomes easier: each byte removed makes a guess
256 times more likely to succeed. A forged message that gets accepted
can also leak information about the encrypted data (Section 4.4.1).

For this reason, the standard sets some rules (Section 4.3, R4, R5 and R7):

* Do not use tags shorter than 8 bytes, unless a careful risk analysis
  shows that it is safe for your system.
* Choose one tag length for each key, and never change it while the key is in use.
  Both sides must know the length in advance: never read it from the message
  itself (for instance, from a header field), otherwise an attacker can simply
  pick the shortest one.
* Count the messages that fail to decrypt with each key, and replace the key
  when the count reaches the limit in the table below.

.. csv-table::
    :header: "``mac_len`` (bytes)", "Failed decryptions allowed with one key", "In practice"

    "16 (default)", "2\ :sup:`96`", "Never reached"
    "12 to 15", "2\ :sup:`64` to 2\ :sup:`88`", "Never reached"
    "9 to 11", "2\ :sup:`40` to 2\ :sup:`56`", "Hard to reach (2\ :sup:`40` takes 35 years at 1000 failures per second)"
    8, "2\ :sup:`32` (about 4 billion)", "Reachable: about 50 days at 1000 failures per second"
    "5 to 7", "1 (or up to 2\ :sup:`8`, 2\ :sup:`16` and 2\ :sup:`24`, if a careful risk analysis allows it)", "Replace the key after the first failure"
    4, 1, "Replace the key after the first failure"

The general rule is: up to 2\ :sup:`8·mac_len-32` failures for tags of 8 bytes or longer,
and only one failure for shorter tags, unless a risk analysis allows more (up to the same bound).
Within these limits, the chance that an attacker ever gets a forged message accepted
is at most 1 in 2\ :sup:`32` (about 1 in 4 billion).

This module does not count the failures for you: :meth:`AsconCipher.verify`
raises ``ValueError`` every time, and the counting is up to the application.
Keep in mind that:

* The limit is for the key, not for a single receiver. If several devices share
  the same key, their failures add up. A different key for each device,
  or a longer tag, avoids the problem.
* The count must survive restarts: if a reboot resets it to zero,
  the limit is not enforced.
* When only one failure is allowed, a single bogus message is enough to force a key change.
  If an attacker can inject messages, short tags make a denial of service very easy.

Nonce masking
-------------

With a 32-byte key, the nonce masking option is enabled (Section 4.2.2):
the first 16 bytes are the Ascon-AEAD128 key, and the last 16 bytes are XORed
into the nonce before use. The nonce sent with the message (the ``nonce`` attribute)
does not change, but the value Ascon actually uses stays secret.

This helps when many keys are in use, for instance one per device.
Without masking, if all devices send the same predictable message with the same nonce
(say, a "hello" packet with a counter starting at zero), an attacker who records it
from a million (2\ :sup:`20`) devices can test each guessed key against all of them at once,
and recover one key with 2\ :sup:`108` guesses instead of 2\ :sup:`128`.
With masking, each device uses a different secret nonce value, so a guess tests a single key,
as salting does for password hashes (Section 4.4.2).
2\ :sup:`108` is still out of reach: masking is extra margin, not a fix for a practical attack.

The costs:

* 16 more bytes of secret key to store and provision, on both sides.
* A ciphertext and tag can be valid for two keys with the same first 16 bytes
  and different nonces (masking is not *committing*).
  This matters only if an attacker can choose or knows some of the keys.
* Keys must be generated as a whole from a good random source:
  changing the second half of a key is the same as changing the nonce,
  so related keys (one derived from another, or incremented) weaken the protection.

A nonce must still never be reused with the same key.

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
