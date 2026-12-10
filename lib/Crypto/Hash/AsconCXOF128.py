# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Ascon-CXOF128 (NIST SP 800-232)"""

from __future__ import annotations

from typing import Optional

from Crypto.Hash.AsconXOF128 import AsconXOF
from Crypto.Util._raw_api import is_buffer
from Crypto.Util._typing import Buffer

# The variant of the native module (the identifier v of SP 800-232,
# as in the enum AsconHashVariant of src/ascon_hash.c)
_CXOF128 = 4

# The maximum length of the customization string (2048 bits)
MAX_CUSTOM_LEN = 256


def new(data: Optional[Buffer] = None, custom: Optional[Buffer] = None) -> AsconXOF:
    """Return a fresh instance of an Ascon-CXOF128 object.

    Args:
       data (bytes/bytearray/memoryview):
        Optional.
        The very first chunk of the message to hash.
        It is equivalent to an early call to
        :meth:`Crypto.Hash.AsconXOF128.AsconXOF.update`.
       custom (bytes/bytearray/memoryview):
        Optional.
        The customization string (``Z`` in SP 800-232), at most 256 bytes long.
        If not provided, it is empty.

    Even with an empty customization string, the output is different from
    the one of Ascon-XOF128 for the same message.

    :Return: An :class:`Crypto.Hash.AsconXOF128.AsconXOF` object
    """

    if custom is None:
        custom = b""
    elif not is_buffer(custom):
        raise TypeError("custom must be bytes, bytearray or memoryview")
    if len(custom) > MAX_CUSTOM_LEN:
        raise ValueError("The customization string must be at most %d bytes long" % MAX_CUSTOM_LEN)

    return AsconXOF(data, _CXOF128, bytes(custom), "Ascon-CXOF128")
