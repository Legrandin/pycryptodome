# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Ascon-XOF128 (NIST SP 800-232)"""

from __future__ import annotations

from typing import Optional

from Crypto.Hash.AsconHash256 import _new_state, _raw_ascon_hash_lib
from Crypto.Util._raw_api import (
    c_size_t,
    c_uint8_ptr_len,
    c_uint8_ptr_out,
    create_output_buffer,
    get_raw_buffer,
)
from Crypto.Util._typing import Buffer

# The variant of the native module (the identifier v of SP 800-232,
# as in the enum AsconHashVariant of src/ascon_hash.c)
_XOF128 = 3


class AsconXOF:
    """An Ascon-XOF128 or Ascon-CXOF128 hash object.
    Do not instantiate directly.
    Use the :func:`new` function.
    """

    def __init__(self, data: Optional[Buffer], variant: int, custom: bytes, name: str) -> None:
        self._variant = variant
        self._custom = custom
        self._name = name
        self._state = _new_state(variant, custom, name)
        self._is_squeezing = False
        if data:
            self.update(data)

    def update(self, data: Buffer) -> AsconXOF:
        """Continue hashing of a message by consuming the next chunk of data.

        Args:
            data (byte string/byte array/memoryview): The next chunk of the message being hashed.
        """

        if self._is_squeezing:
            raise TypeError("You cannot call 'update' after the first 'read'")

        data_ptr, data_len = c_uint8_ptr_len(data)
        result = _raw_ascon_hash_lib.ascon_hash_update(self._state.get(), data_ptr, c_size_t(data_len))
        if result:
            raise ValueError("Error %d while updating %s" % (result, self._name))
        return self

    def read(self, length: int) -> bytes:
        """
        Compute the next piece of XOF output.

        .. note::
            You cannot use :meth:`update` anymore after the first call to
            :meth:`read`.

        Args:
            length (integer): the amount of bytes this method must return

        :return: the next piece of XOF output (of the given length)
        :rtype: byte string
        """

        if not isinstance(length, int) or isinstance(length, bool):
            raise TypeError("'length' must be an integer")
        if length < 0:
            raise ValueError("'length' must be a non-negative integer")

        self._is_squeezing = True
        bfr = create_output_buffer(length)
        with c_uint8_ptr_out(bfr) as bfr_ptr:
            result = _raw_ascon_hash_lib.ascon_hash_squeeze(self._state.get(), bfr_ptr, c_size_t(length))
        if result:
            raise ValueError("Error %d while extracting from %s" % (result, self._name))
        return get_raw_buffer(bfr)

    def copy(self) -> AsconXOF:
        """Return a copy ("clone") of the hash object.

        The copy will have the same internal state as the original hash
        object.

        :return: A hash object of the same type
        """

        clone = self.new()
        result = _raw_ascon_hash_lib.ascon_hash_copy(self._state.get(), clone._state.get())
        if result:
            raise ValueError("Error %d while copying %s" % (result, self._name))
        clone._is_squeezing = self._is_squeezing
        return clone

    def new(self, data: Optional[Buffer] = None) -> AsconXOF:
        """Create a fresh hash object, of the same function
        (with the same customization string, for Ascon-CXOF128)."""

        return type(self)(data, self._variant, self._custom, self._name)


def new(data: Optional[Buffer] = None) -> AsconXOF:
    """Return a fresh instance of an Ascon-XOF128 object.

    Args:
       data (bytes/bytearray/memoryview):
        The very first chunk of the message to hash.
        It is equivalent to an early call to :meth:`AsconXOF.update`.
        Optional.

    :Return: An :class:`AsconXOF` object
    """

    return AsconXOF(data, _XOF128, b"", "Ascon-XOF128")
