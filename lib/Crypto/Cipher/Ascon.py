# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Ascon-AEAD128 authenticated encryption (NIST SP 800-232)"""

from __future__ import annotations

from binascii import unhexlify
from hmac import compare_digest
from typing import Optional, Union, overload

from Crypto import MessageTooLongError
from Crypto.Cipher._state_machine import Method
from Crypto.Random import get_random_bytes
from Crypto.Util._raw_api import (
    SmartPointer,
    VoidPointer,
    c_size_t,
    c_uint8_ptr_len,
    c_uint8_ptr_out,
    create_output_buffer,
    create_string_buffer,
    get_raw_buffer,
    is_buffer,
    is_writeable_buffer,
    load_pycryptodome_raw_lib,
)
from Crypto.Util._typing import Buffer

__all__ = ["AsconCipher", "new"]

_raw_ascon_lib = load_pycryptodome_raw_lib(
    "Crypto.Cipher._raw_ascon",
    """
    int ascon_aead_init(const uint8_t *key, size_t key_len,
                        const uint8_t *nonce, size_t nonce_len,
                        void **pState);
    int ascon_aead_destroy(void *state);
    int ascon_aead_update_ad(void *state, const uint8_t *in, size_t len);
    int ascon_aead_encrypt(void *state, const uint8_t *in, uint8_t *out, size_t len);
    int ascon_aead_decrypt(void *state, const uint8_t *in, uint8_t *out, size_t len);
    int ascon_aead_digest(void *state, uint8_t *tag, size_t tag_len);
    """,
)


class AsconCipher:
    """Ascon-AEAD128 cipher object.
    Do not create it directly. Use :func:`new` instead.

    :var nonce: The nonce (16 bytes)
    :vartype nonce: bytes
    """

    nonce: bytes

    def __init__(self, key: Buffer, nonce: Buffer, mac_len: int) -> None:
        self._mac_len = mac_len
        self._mac_tag: Optional[bytes] = None
        self.nonce = bytes(nonce)

        self._next: tuple[Method, ...] = (
            Method.UPDATE,
            Method.ENCRYPT,
            Method.DECRYPT,
            Method.DIGEST,
            Method.VERIFY,
        )

        state = VoidPointer()
        key_ptr, key_len = c_uint8_ptr_len(key)
        nonce_ptr, nonce_len = c_uint8_ptr_len(nonce)
        result = _raw_ascon_lib.ascon_aead_init(
            key_ptr, c_size_t(key_len), nonce_ptr, c_size_t(nonce_len), state.address_of()
        )
        if result:
            raise ValueError("Error %d while initializing Ascon-AEAD128" % result)
        self._state = SmartPointer(state.get(), _raw_ascon_lib.ascon_aead_destroy)

    def update(self, assoc_data: Buffer) -> AsconCipher:
        """Protect the associated data.

        Associated data (also known as *additional authenticated data* - AAD)
        is the piece of the message that must stay in the clear, while
        still allowing the receiver to verify its integrity.
        An example is packet headers.

        The associated data (possibly split into multiple segments) is
        fed into :meth:`update` before any call to :meth:`decrypt` or :meth:`encrypt`.
        If there is no associated data, :meth:`update` is not called.

        :param bytes/bytearray/memoryview assoc_data:
            A piece of associated data. There are no restrictions on its size.
        """

        if Method.UPDATE not in self._next:
            raise TypeError("update() can only be called immediately after initialization")

        self._next = (Method.UPDATE, Method.ENCRYPT, Method.DECRYPT, Method.DIGEST, Method.VERIFY)

        data_ptr, data_len = c_uint8_ptr_len(assoc_data)
        result = _raw_ascon_lib.ascon_aead_update_ad(self._state.get(), data_ptr, c_size_t(data_len))
        if result == 10:  # ERR_MAX_DATA
            raise MessageTooLongError("Too much data for one Ascon-AEAD128 key")
        if result:
            raise ValueError("Error %d while processing the associated data" % result)
        return self

    def _crypt(self, func, data, output, what):
        if output is None:
            out = create_output_buffer(len(data))
        else:
            out = output
            if not is_writeable_buffer(output):
                raise TypeError("output must be a bytearray or a writeable memoryview")

        with c_uint8_ptr_out(out) as out_ptr:
            data_ptr, data_len = c_uint8_ptr_len(data)
            if len(out_ptr) != data_len:
                raise ValueError("output must have the same length as the input (%d bytes)" % data_len)
            result = func(self._state.get(), data_ptr, out_ptr, c_size_t(data_len))
        if result == 10:  # ERR_MAX_DATA
            raise MessageTooLongError("Too much data for one Ascon-AEAD128 key")
        if result:
            raise ValueError("Error %d while processing the %s" % (result, what))

        if output is None:
            return get_raw_buffer(out)
        return None

    @overload
    def encrypt(self, plaintext: Buffer) -> bytes: ...

    @overload
    def encrypt(self, plaintext: Buffer, output: Union[bytearray, memoryview]) -> None: ...

    @overload
    def encrypt(
        self, plaintext: Buffer, output: Optional[Union[bytearray, memoryview]] = None
    ) -> Optional[bytes]: ...

    def encrypt(
        self, plaintext: Buffer, output: Optional[Union[bytearray, memoryview]] = None
    ) -> Optional[bytes]:
        """Encrypt a piece of data.

        The message can be passed in pieces of any size, with several calls.

        Args:
          plaintext(bytes/bytearray/memoryview): The data to encrypt, of any size.
        Keyword Args:
          output(bytearray/memoryview): The location where the ciphertext
            is written to. If ``None``, the ciphertext is returned.
        Returns:
          If ``output`` is ``None``, the ciphertext is returned as ``bytes``.
          Otherwise, ``None``.
        """

        if Method.ENCRYPT not in self._next:
            raise TypeError("encrypt() can only be called after initialization or an update()")
        # A call that fails leaves the state (and what can be called next) unchanged
        ciphertext = self._crypt(_raw_ascon_lib.ascon_aead_encrypt, plaintext, output, "plaintext")
        self._next = (Method.ENCRYPT, Method.DIGEST)
        return ciphertext

    @overload
    def decrypt(self, ciphertext: Buffer) -> bytes: ...

    @overload
    def decrypt(self, ciphertext: Buffer, output: Union[bytearray, memoryview]) -> None: ...

    @overload
    def decrypt(
        self, ciphertext: Buffer, output: Optional[Union[bytearray, memoryview]] = None
    ) -> Optional[bytes]: ...

    def decrypt(
        self, ciphertext: Buffer, output: Optional[Union[bytearray, memoryview]] = None
    ) -> Optional[bytes]:
        """Decrypt a piece of data.

        The message can be passed in pieces of any size, with several calls.
        The plaintext must not be used before :meth:`verify` succeeds:
        prefer :meth:`decrypt_and_verify`.

        Args:
          ciphertext(bytes/bytearray/memoryview): The data to decrypt, of any size.
        Keyword Args:
          output(bytearray/memoryview): The location where the plaintext
            is written to. If ``None``, the plaintext is returned.
        Returns:
          If ``output`` is ``None``, the plaintext is returned as ``bytes``.
          Otherwise, ``None``.
        """

        if Method.DECRYPT not in self._next:
            raise TypeError("decrypt() can only be called after initialization or an update()")
        # A call that fails leaves the state (and what can be called next) unchanged
        plaintext = self._crypt(_raw_ascon_lib.ascon_aead_decrypt, ciphertext, output, "ciphertext")
        self._next = (Method.DECRYPT, Method.VERIFY)
        return plaintext

    def _compute_mac(self) -> bytes:
        if self._mac_tag is None:
            tag = create_string_buffer(self._mac_len)
            result = _raw_ascon_lib.ascon_aead_digest(self._state.get(), tag, c_size_t(self._mac_len))
            if result:
                raise ValueError("Error %d while computing the tag" % result)
            self._mac_tag = get_raw_buffer(tag)
        return self._mac_tag

    def digest(self) -> bytes:
        """Compute the *binary* authentication tag (MAC).

        :Return: the MAC tag, as ``bytes`` (``mac_len`` bytes, see :func:`new`).
        """

        if Method.DIGEST not in self._next:
            raise TypeError("digest() cannot be called when decrypting or validating a message")
        self._next = (Method.DIGEST,)
        return self._compute_mac()

    def hexdigest(self) -> str:
        """Compute the *printable* authentication tag (MAC).

        This method is like :meth:`digest`.

        :Return: the MAC tag, as a hexadecimal string.
        """

        return self.digest().hex()

    def verify(self, received_mac_tag: Buffer) -> None:
        """Validate the *binary* authentication tag (MAC).

        The receiver invokes this method at the very end, to
        check if the associated data (if any) and the decrypted
        messages are valid.

        :param bytes/bytearray/memoryview received_mac_tag:
            This is the *binary* MAC, as received from the sender.
        :Raises ValueError:
            if the MAC does not match. The message has been tampered with
            or the key is incorrect.
        """

        if Method.VERIFY not in self._next:
            raise TypeError("verify() cannot be called when encrypting a message")
        self._next = (Method.VERIFY,)

        if not is_buffer(received_mac_tag):
            raise TypeError("The MAC tag must be bytes, bytearray or memoryview")
        if not compare_digest(self._compute_mac(), bytes(received_mac_tag)):
            raise ValueError("MAC check failed")

    def hexverify(self, hex_mac_tag: str) -> None:
        """Validate the *printable* authentication tag (MAC).

        This method is like :meth:`verify`.

        :param string hex_mac_tag:
            This is the *printable* MAC.
        :Raises ValueError:
            if the MAC does not match. The message has been tampered with
            or the key is incorrect.
        """

        self.verify(unhexlify(hex_mac_tag))

    @overload
    def encrypt_and_digest(self, plaintext: Buffer) -> tuple[bytes, bytes]: ...

    @overload
    def encrypt_and_digest(
        self, plaintext: Buffer, output: Union[bytearray, memoryview]
    ) -> tuple[None, bytes]: ...

    def encrypt_and_digest(
        self, plaintext: Buffer, output: Optional[Union[bytearray, memoryview]] = None
    ) -> tuple[Optional[bytes], bytes]:
        """Perform :meth:`encrypt` and :meth:`digest` in one step.

        Args:
          plaintext(bytes/bytearray/memoryview): The data to encrypt, of any size.
        Keyword Args:
          output(bytearray/memoryview): The location where the ciphertext
            is written to. If ``None``, the ciphertext is returned.
        Returns:
          a tuple with the ciphertext (as ``bytes``, or ``None`` if ``output``
          is given) and the MAC tag.
        """

        return self.encrypt(plaintext, output=output), self.digest()

    @overload
    def decrypt_and_verify(self, ciphertext: Buffer, received_mac_tag: Buffer) -> bytes: ...

    @overload
    def decrypt_and_verify(
        self, ciphertext: Buffer, received_mac_tag: Buffer, output: Union[bytearray, memoryview]
    ) -> None: ...

    def decrypt_and_verify(
        self,
        ciphertext: Buffer,
        received_mac_tag: Buffer,
        output: Optional[Union[bytearray, memoryview]] = None,
    ) -> Optional[bytes]:
        """Perform :meth:`decrypt` and :meth:`verify` in one step.

        Args:
          ciphertext(bytes/bytearray/memoryview): The data to decrypt, of any size.
          received_mac_tag(bytes/bytearray/memoryview): The *binary* MAC,
            as received from the sender.
        Keyword Args:
          output(bytearray/memoryview): The location where the plaintext
            is written to. If ``None``, the plaintext is returned.
            If the verification fails for any reason, the location is filled with zeroes.
        Returns:
          If ``output`` is ``None``, the plaintext is returned as ``bytes``.
          Otherwise, ``None``.
        Raises:
          ValueError: if the MAC does not match. The message has been tampered with
            or the key is incorrect.
        """

        plaintext = self.decrypt(ciphertext, output=output)
        try:
            self.verify(received_mac_tag)
        except BaseException:
            # Do not leave unauthenticated plaintext in the output,
            # whatever the error (also a TypeError for a bad tag)
            if output is not None:
                output[:] = bytes(len(output))
            raise
        return plaintext


def new(key: Buffer, *, nonce: Optional[Buffer] = None, mac_len: int = 16) -> AsconCipher:
    """Create a new Ascon-AEAD128 cipher object, for authenticated encryption.

    Args:
      key (bytes/bytearray/memoryview):
        The secret key, 16 bytes long.
        It must be random (for instance, from :func:`Crypto.Random.get_random_bytes`).

        With a 32-byte key, the nonce-masking option of SP 800-232 (Section 4.2.2)
        is used: the first 16 bytes are the key, and the last 16 bytes mask the nonce.
        The security does not decrease with the number of keys in use, but
        one ciphertext and tag can be valid for two different keys and nonces.

    Keyword Args:
      nonce (bytes/bytearray/memoryview):
        A 16-byte value that must never be reused for any other encryption
        done with this key.
        If not provided, a random nonce is generated
        (you can find it back in the ``nonce`` attribute).
      mac_len (integer):
        The length of the authentication tag, in bytes: from 4 to 16 (default).
        Tags shorter than 8 bytes must only be used after a careful risk analysis,
        and the same length must be used for the whole lifetime of the key.

    Returns:
      an :class:`AsconCipher` object
    """

    if not is_buffer(key):
        raise TypeError("key must be bytes, bytearray or memoryview")
    if len(key) not in (16, 32):
        raise ValueError("Ascon-AEAD128 requires a key of 16 bytes (or 32 bytes, with nonce masking)")

    if nonce is None:
        nonce = get_random_bytes(16)
    elif not is_buffer(nonce):
        raise TypeError("nonce must be bytes, bytearray or memoryview")
    if len(nonce) != 16:
        raise ValueError("Ascon-AEAD128 requires a nonce of 16 bytes")

    if not isinstance(mac_len, int) or isinstance(mac_len, bool):
        raise TypeError("mac_len must be an integer")
    if not 4 <= mac_len <= 16:
        raise ValueError("The MAC tag must be between 4 and 16 bytes long")

    return AsconCipher(key, nonce, mac_len)
