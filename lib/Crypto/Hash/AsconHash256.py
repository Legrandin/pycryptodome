# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Ascon-Hash256 (NIST SP 800-232)"""

from __future__ import annotations

from typing import Optional

from Crypto.Util._raw_api import (
    SmartPointer,
    VoidPointer,
    c_size_t,
    c_uint8_ptr_len,
    create_string_buffer,
    get_raw_buffer,
    load_pycryptodome_raw_lib,
)
from Crypto.Util._typing import Buffer

# The native module of Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128
_raw_ascon_hash_lib = load_pycryptodome_raw_lib(
    "Crypto.Hash._ascon",
    """
    int ascon_hash_init(void **pState, unsigned variant,
                        const uint8_t *custom, size_t custom_len);
    int ascon_hash_destroy(void *state);
    int ascon_hash_update(void *state, const uint8_t *in, size_t len);
    int ascon_hash_squeeze(void *state, uint8_t *out, size_t len);
    int ascon_hash_digest(const void *state, uint8_t *out, size_t len);
    int ascon_hash_copy(const void *src, void *dst);
    int ascon_hash256_oneshot(const uint8_t *in, size_t len, uint8_t *out);
    """,
)

# The variant of the native module (the identifier v of SP 800-232,
# as in the enum AsconHashVariant of src/ascon_hash.c)
_HASH256 = 2


def _new_state(variant: int, custom: bytes, name: str) -> SmartPointer:
    """A native state of Ascon-Hash256, Ascon-XOF128 or Ascon-CXOF128"""

    state = VoidPointer()
    custom_ptr, custom_len = c_uint8_ptr_len(custom)
    result = _raw_ascon_hash_lib.ascon_hash_init(
        state.address_of(), variant, custom_ptr, c_size_t(custom_len)
    )
    if result:
        raise ValueError("Error %d while instantiating %s" % (result, name))
    return SmartPointer(state.get(), _raw_ascon_hash_lib.ascon_hash_destroy)


class AsconHash256_Hash:
    """An Ascon-Hash256 hash object.
    Do not instantiate directly.
    Use the :func:`new` function.

    :ivar digest_size: the size in bytes of the resulting hash
    :vartype digest_size: integer
    """

    # The size of the resulting hash in bytes.
    digest_size: int = 32

    def __init__(self, data: Optional[Buffer], update_after_digest: bool) -> None:
        self._update_after_digest = update_after_digest
        self._digest_done = False
        self._state = _new_state(_HASH256, b"", "Ascon-Hash256")
        if data:
            self.update(data)

    def update(self, data: Buffer) -> AsconHash256_Hash:
        """Continue hashing of a message by consuming the next chunk of data.

        Args:
            data (byte string/byte array/memoryview): The next chunk of the message being hashed.
        """

        if self._digest_done and not self._update_after_digest:
            raise TypeError("You can only call 'digest' or 'hexdigest' on this object")

        data_ptr, data_len = c_uint8_ptr_len(data)
        result = _raw_ascon_hash_lib.ascon_hash_update(self._state.get(), data_ptr, c_size_t(data_len))
        if result:
            raise ValueError("Error %d while updating Ascon-Hash256" % result)
        return self

    def digest(self) -> bytes:
        """Return the **binary** (non-printable) digest of the message that has been hashed so far.

        :return: The hash digest, computed over the data processed so far.
                 Binary form.
        :rtype: byte string
        """

        self._digest_done = True

        bfr = create_string_buffer(self.digest_size)
        result = _raw_ascon_hash_lib.ascon_hash_digest(self._state.get(), bfr, c_size_t(self.digest_size))
        if result:
            raise ValueError("Error %d while computing Ascon-Hash256" % result)
        return get_raw_buffer(bfr)

    def hexdigest(self) -> str:
        """Return the **printable** digest of the message that has been hashed so far.

        :return: The hash digest, computed over the data processed so far.
                 Hexadecimal encoded.
        :rtype: string
        """

        return self.digest().hex()

    def copy(self) -> AsconHash256_Hash:
        """Return a copy ("clone") of the hash object.

        The copy will have the same internal state as the original hash
        object.
        This can be used to efficiently compute the digests of strings that
        share a common initial substring.

        :return: A hash object of the same type
        """

        clone = self.new()
        result = _raw_ascon_hash_lib.ascon_hash_copy(self._state.get(), clone._state.get())
        if result:
            raise ValueError("Error %d while copying Ascon-Hash256" % result)
        clone._digest_done = self._digest_done
        return clone

    def new(self, data: Optional[Buffer] = None) -> AsconHash256_Hash:
        """Create a fresh Ascon-Hash256 hash object."""

        return type(self)(data, self._update_after_digest)


def new(data: Optional[Buffer] = None, *, update_after_digest: bool = False) -> AsconHash256_Hash:
    """Create a new hash object.

    Args:
        data (byte string/byte array/memoryview):
            The very first chunk of the message to hash.
            It is equivalent to an early call to :meth:`AsconHash256_Hash.update`.
        update_after_digest (boolean):
            Whether :meth:`AsconHash256_Hash.digest` can be followed by another
            :meth:`AsconHash256_Hash.update` (default: ``False``).

    :Return: A :class:`AsconHash256_Hash` hash object
    """

    return AsconHash256_Hash(data, update_after_digest)


def digest(data: Buffer) -> bytes:
    """Compute the Ascon-Hash256 digest of a complete message, in one go.

    It returns the same bytes as ``new(data).digest()``,
    but it is faster for short messages.

    Args:
        data (byte string/byte array/memoryview):
            The whole message to hash.

    :Return: the 32-byte digest
    :rtype: byte string
    """

    bfr = create_string_buffer(32)
    data_ptr, data_len = c_uint8_ptr_len(data)
    result = _raw_ascon_hash_lib.ascon_hash256_oneshot(data_ptr, c_size_t(data_len), bfr)
    if result:
        raise ValueError("Error %d while computing Ascon-Hash256" % result)
    return get_raw_buffer(bfr)


# The size of the resulting hash in bytes.
digest_size: int = AsconHash256_Hash.digest_size

# There is no block_size: HMAC with Ascon-Hash256 is not approved (SP 800-232, Section 6)
