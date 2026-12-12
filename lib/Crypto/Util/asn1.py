#
#  Util/asn1.py : Minimal support for ASN.1 DER binary encoding.
#
# ===================================================================
# The contents of this file are dedicated to the public domain.  To
# the extent that dedication to the public domain is not available,
# everyone is granted a worldwide, perpetual, royalty-free,
# non-exclusive license to exercise all rights associated with the
# contents of this file for any purpose whatsoever.
# No rights are reserved.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
# ===================================================================

from __future__ import annotations

import operator
import struct
from collections.abc import Iterable, Iterator, Sequence
from typing import Any, Optional, Protocol, TypeVar, Union, cast, overload

from Crypto.Util.number import bytes_to_long, long_to_bytes

_DerObjectT = TypeVar("_DerObjectT", bound="DerObject")

DerSetElement = Union[bytes, int]

# The type of the value of a DER type, for DerSequence.decode_item() and decode_items()
_V = TypeVar("_V", covariant=True)
_V1 = TypeVar("_V1")
_V2 = TypeVar("_V2")
_V3 = TypeVar("_V3")
_V4 = TypeVar("_V4")
_V5 = TypeVar("_V5")
_V6 = TypeVar("_V6")


class _HasItemValue(Protocol[_V]):
    """A DER type whose value is of type ``_V``"""

    def _item_value(self) -> _V: ...


__all__ = [
    "ContextTag",
    "DerObject",
    "DerInteger",
    "DerBoolean",
    "DerOctetString",
    "DerNull",
    "DerSequence",
    "DerObjectId",
    "DerBitString",
    "DerSetOf",
]

# Useful references:
# - https://luca.ntop.org/Teaching/Appunti/asn1.html
# - https://letsencrypt.org/docs/a-warm-welcome-to-asn1-and-der/
# - https://www.zytrax.com/tech/survival/asn1.html
# - https://www.oss.com/asn1/resources/books-whitepapers-pubs/larmouth-asn1-book.pdf
# - https://www.itu.int/ITU-T/studygroups/com17/languages/X.690-0207.pdf
# - https://misc.daniel-marschall.de/asn.1/oid-converter/online.php


def _as_int(x: Any) -> Optional[int]:
    """Return *x* as a Python integer, or None if it is not an integer.

    Integers are the objects with ``__index__`` (like :class:`Crypto.Math.Numbers.Integer`),
    but not floats or strings."""
    try:
        return operator.index(x)
    except TypeError:
        return None


def _is_number(x: Any, only_non_negative: bool = False) -> bool:
    value = _as_int(x)
    return value is not None and (not only_non_negative or value >= 0)


def _as_bytes(data: Any, what: str) -> bytes:
    """Return the bytes-like *data* as bytes, or raise ValueError"""
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise ValueError("%s must be a byte string, not %s" % (what, type(data).__name__))


# The names of the universal tags of this module, by identifier octet
_TAG_NAMES = {
    0x01: "BOOLEAN",
    0x02: "INTEGER",
    0x03: "BIT STRING",
    0x04: "OCTET STRING",
    0x05: "NULL",
    0x06: "OBJECT IDENTIFIER",
    0x30: "SEQUENCE",
    0x31: "SET",
}


def _describe_tag(tag_octet: int) -> str:
    """Describe an identifier octet, for the error messages"""
    if tag_octet in _TAG_NAMES:
        return "0x%02x (%s)" % (tag_octet, _TAG_NAMES[tag_octet])
    if tag_octet & 0xC0 == 0x80:
        return "0x%02x ([%d])" % (tag_octet, tag_octet & 0x1F)
    return "0x%02x" % tag_octet


class BytesIO_EOF:
    """This class differs from BytesIO in that a ValueError exception is
    raised whenever EOF is reached."""

    def __init__(self, initial_bytes: bytes) -> None:
        self._buffer = initial_bytes
        self._index = 0
        self._bookmark = 0

    def set_bookmark(self) -> None:
        self._bookmark = self._index

    def data_since_bookmark(self) -> bytes:
        return self._buffer[self._bookmark : self._index]

    def remaining_data(self) -> int:
        return len(self._buffer) - self._index

    def read(self, length: int) -> bytes:
        new_index = self._index + length
        if new_index > len(self._buffer):
            raise ValueError(
                "Not enough data for DER decoding: expected %d bytes and found %d"
                % (new_index, len(self._buffer))
            )

        result = self._buffer[self._index : new_index]
        self._index = new_index
        return result

    def read_byte(self) -> int:
        return self.read(1)[0]


class ContextTag:
    """The type of a DER element with a context-specific tag ``[number]``,
    as returned by :meth:`DerSequence.item_types`.

    The tag can be IMPLICIT or EXPLICIT: the encoding does not tell them apart,
    nor the actual type of the element.
    Two objects are equal if they have the same number.

    Args:
      number (int):
        The number of the tag (0 to 30).
    """

    def __init__(self, number: int) -> None:
        if not (isinstance(number, int) and 0 <= number < 0x1F):
            raise ValueError("Wrong DER tag number")
        self.number = number

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ContextTag):
            return NotImplemented
        return self.number == other.number

    def __hash__(self) -> int:
        return hash((ContextTag, self.number))

    def __repr__(self) -> str:
        return "ContextTag(%d)" % self.number


class DerObject:
    """A DER element of any type: the base class of all the types of this module.

    Do not create such objects directly, apart from ``DerObject()`` for decoding an element
    whose type is not known (the type is then in its tag).

    Args:
      asn1Id (int):
        The universal tag number of the type (e.g. 0x10 for a SEQUENCE),
        or ``None`` if not known yet.
      payload (bytes):
        The content octets of the element.
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.
      constructed (bool):
        Whether the type is *constructed* (like a SEQUENCE) or *primitive*.

    Attributes:
      payload (bytes): The content octets of the element.
    """

    def __init__(
        self,
        asn1Id: Optional[Union[int, bytes]] = None,
        payload: bytes = b"",
        implicit: Optional[Union[int, bytes]] = None,
        constructed: bool = False,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        self._tag_octet: Optional[int]
        self.payload = payload
        if asn1Id is None:
            # The tag octet will be read in with ``decode``
            self._tag_octet = None
            return
        asn1Id = self._convertTag(asn1Id)

        # In a BER/DER identifier octet:
        # * bits 4-0 contain the tag value
        # * bit 5 is set if the type is 'constructed'
        #   and unset if 'primitive'
        # * bits 7-6 depend on the encoding class
        #
        # Class        | Bit 7, Bit 6
        # ----------------------------------
        # universal    |   0      0
        # application  |   0      1
        # context-spec |   1      0 (default for IMPLICIT/EXPLICIT)
        # private      |   1      1
        #

        constructed_bit = 0x20 if constructed else 0x00

        if None not in (explicit, implicit):
            raise ValueError("Explicit and implicit tags are mutually exclusive")

        if implicit is not None:
            # IMPLICIT tag overrides asn1Id
            self._tag_octet = 0x80 | constructed_bit | self._convertTag(implicit)
        elif explicit is not None:
            # 'constructed bit' is always asserted for an EXPLICIT tag
            self._tag_octet = 0x80 | 0x20 | self._convertTag(explicit)
            self._inner_tag_octet = constructed_bit | asn1Id
        else:
            # Neither IMPLICIT nor EXPLICIT
            self._tag_octet = constructed_bit | asn1Id

    def _repr_tags(self) -> list[str]:
        """The IMPLICIT or EXPLICIT tag, as constructor arguments for repr()"""
        if self._tag_octet is None:
            return []
        if hasattr(self, "_inner_tag_octet"):
            return ["explicit=%d" % (self._tag_octet & 0x1F)]
        if self._tag_octet & 0xC0 == 0x80:
            return ["implicit=%d" % (self._tag_octet & 0x1F)]
        return []

    def _repr(self, *args: str) -> str:
        return "%s(%s)" % (type(self).__name__, ", ".join(list(args) + self._repr_tags()))

    def __repr__(self) -> str:
        if self._tag_octet is None:
            return "<%s>" % type(self).__name__
        return "<%s tag=%s payload=%r>" % (type(self).__name__, _describe_tag(self._tag_octet), self.payload)

    def _item_value(self) -> Any:
        """The value of this object, as returned by :meth:`DerSequence.decode_item`"""
        return getattr(self, "value", self)

    def _convertTag(self, tag: Union[int, bytes]) -> int:
        """Check if *tag* is a real DER tag (5 bits).
        Convert it from a character to number if necessary.
        """
        if isinstance(tag, (bytes, bytearray)) and len(tag) == 1:
            tag = tag[0]
        # Ensure that tag is a low tag
        if not (isinstance(tag, int) and 0 <= tag < 0x1F):
            raise ValueError("Wrong DER tag")
        return tag

    @staticmethod
    def _definite_form(length: int) -> bytes:
        """Build length octets according to BER/DER
        definite form.
        """
        if length > 127:
            encoding = long_to_bytes(length)
            return bytes([len(encoding) + 128]) + encoding
        return bytes([length])

    def encode(self) -> bytes:
        """Return this DER element, fully encoded as a binary byte string.

        Raises:
          ValueError: if the tag is not known, or the payload is not a byte string.
        """

        if self._tag_octet is None:
            raise ValueError("The DER tag is not known")

        # Concatenate identifier octets, length octets,
        # and contents octets

        self.payload = _as_bytes(self.payload, "The payload")
        output_payload = self.payload

        # In case of an EXTERNAL tag, first encode the inner
        # element.
        if hasattr(self, "_inner_tag_octet"):
            output_payload = (
                bytes([self._inner_tag_octet]) + self._definite_form(len(self.payload)) + self.payload
            )

        return bytes([self._tag_octet]) + self._definite_form(len(output_payload)) + output_payload

    def _decodeLen(self, s: BytesIO_EOF) -> int:
        """Decode DER length octets from a file."""

        length = s.read_byte()

        if length > 127:
            if length == 0x80:
                raise ValueError("Invalid DER: indefinite length is not allowed")
            encoded_length = s.read(length & 0x7F)
            if encoded_length[0] == 0:
                raise ValueError("Invalid DER: length has leading zero")
            length = bytes_to_long(encoded_length)
            if length <= 127:
                raise ValueError("Invalid DER: length in long form but smaller than 128")

        return length

    def decode(self: _DerObjectT, der_encoded: bytes, strict: bool = False) -> _DerObjectT:
        """Decode a complete DER element, and re-initializes this
        object with it.

        Args:
          der_encoded (bytes): A complete DER element.

        Returns:
          DerObject: This object.

        Raises:
          ValueError: in case of parsing errors.
        """

        if not isinstance(der_encoded, bytes):
            raise ValueError("Input is not a byte string")

        s = BytesIO_EOF(der_encoded)
        self._decodeFromStream(s, strict)

        # There shouldn't be other bytes left
        if s.remaining_data() > 0:
            raise ValueError("Unexpected extra data after the DER structure")

        return self

    def _decodeFromStream(self, s: BytesIO_EOF, strict: bool) -> None:
        """Decode a complete DER element from a file."""

        idOctet = s.read_byte()
        # X.690, 8.1.2.4: the tag number is in the following octets
        if idOctet & 0x1F == 0x1F:
            raise ValueError("Unsupported DER tag: high tag number")
        if self._tag_octet is not None:
            if idOctet != self._tag_octet:
                raise ValueError(
                    "Unexpected DER tag %s, expected %s"
                    % (_describe_tag(idOctet), _describe_tag(self._tag_octet))
                )
        else:
            self._tag_octet = idOctet
        length = self._decodeLen(s)
        self.payload = s.read(length)

        # In case of an EXTERNAL tag, further decode the inner
        # element.
        if hasattr(self, "_inner_tag_octet"):
            p = BytesIO_EOF(self.payload)
            inner_octet = p.read_byte()
            if inner_octet != self._inner_tag_octet:
                raise ValueError(
                    "Unexpected internal DER tag %s, expected %s"
                    % (_describe_tag(inner_octet), _describe_tag(self._inner_tag_octet))
                )
            length = self._decodeLen(p)
            self.payload = p.read(length)

            # There shouldn't be other bytes left
            if p.remaining_data() > 0:
                raise ValueError("Unexpected extra data after the DER structure")


class DerInteger(DerObject):
    """A DER INTEGER.

    Args:
      value (int):
        The value of the integer. The default is 0.
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    Attributes:
      value (int): The value of the integer.

    >>> from Crypto.Util.asn1 import DerInteger
    >>> DerInteger(9).encode().hex()
    '020109'
    >>> DerInteger().decode(bytes.fromhex('020109')).value
    9
    """

    def __init__(
        self,
        value: int = 0,
        implicit: Optional[Union[int, bytes]] = None,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        DerObject.__init__(self, 0x02, b"", implicit, False, explicit)
        self.value = value  # The integer value

    def __repr__(self) -> str:
        return self._repr(repr(self.value))

    def _item_value(self) -> int:
        return self.value

    def encode(self) -> bytes:
        """Return the DER INTEGER, fully encoded as a
        binary string.

        Raises:
          ValueError: if the value is not an integer.
        """

        # The shortest two's complement encoding (at least one byte)
        number = _as_int(self.value)
        if number is None:
            raise ValueError(
                "The value of a DER INTEGER must be an integer, not %s" % type(self.value).__name__
            )
        magnitude = number if number >= 0 else ~number
        self.payload = number.to_bytes(magnitude.bit_length() // 8 + 1, "big", signed=True)
        return DerObject.encode(self)

    def decode(self, der_encoded: bytes, strict: bool = False) -> DerInteger:
        """Decode a DER-encoded INTEGER, and re-initializes this
        object with it.

        Args:
          der_encoded (bytes): A complete INTEGER DER element.

        Raises:
          ValueError: in case of parsing errors.
        """

        return DerObject.decode(self, der_encoded, strict=strict)

    def _decodeFromStream(self, s: BytesIO_EOF, strict: bool) -> None:
        """Decode a complete DER INTEGER from a file."""

        # Fill up self.payload
        DerObject._decodeFromStream(self, s, strict)

        if strict:
            if len(self.payload) == 0:
                raise ValueError("Invalid encoding for DER INTEGER: empty payload")
            if len(self.payload) >= 2 and struct.unpack(">H", self.payload[:2])[0] < 0x0080:
                raise ValueError("Invalid encoding for DER INTEGER: leading zero")
            # A negative number must not have a redundant leading 0xFF either
            if len(self.payload) >= 2 and struct.unpack(">H", self.payload[:2])[0] >= 0xFF80:
                raise ValueError("Invalid encoding for DER INTEGER: leading 0xFF")

        # Derive self.value from self.payload (two's complement),
        # in time linear in the length of the payload
        self.value = int.from_bytes(self.payload, "big", signed=True)


class DerBoolean(DerObject):
    """A DER BOOLEAN.

    Args:
      value (bool):
        The value of the boolean. The default is ``False``.
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    Attributes:
      value (bool): The value of the boolean.

    >>> from Crypto.Util.asn1 import DerBoolean
    >>> DerBoolean(True).encode().hex()
    '0101ff'
    >>> DerBoolean().decode(bytes.fromhex('0101ff')).value
    True
    """

    def __init__(
        self,
        value: bool = False,
        implicit: Optional[Union[int, bytes]] = None,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        DerObject.__init__(self, 0x01, b"", implicit, False, explicit)
        self.value = value  # The boolean value

    def __repr__(self) -> str:
        return self._repr(repr(self.value))

    def _item_value(self) -> bool:
        return self.value

    def encode(self) -> bytes:
        """Return the DER BOOLEAN, fully encoded as a binary string."""

        self.payload = b"\xff" if self.value else b"\x00"
        return DerObject.encode(self)

    def decode(self, der_encoded: bytes, strict: bool = False) -> DerBoolean:
        """Decode a DER-encoded BOOLEAN, and re-initializes this object with it.

        Args:
            der_encoded (bytes): A DER-encoded BOOLEAN.

        Raises:
            ValueError: in case of parsing errors.
        """

        return DerObject.decode(self, der_encoded, strict)

    def _decodeFromStream(self, s, strict):
        """Decode a DER-encoded BOOLEAN from a file."""

        # Fill up self.payload
        DerObject._decodeFromStream(self, s, strict)

        if len(self.payload) != 1:
            raise ValueError("Invalid encoding for DER BOOLEAN: payload is not 1 byte")

        if self.payload[0] == 0:
            self.value = False
        elif self.payload[0] == 0xFF:
            self.value = True
        else:
            raise ValueError("Invalid payload for DER BOOLEAN")


class DerSequence(DerObject):
    """A DER SEQUENCE.

    It behaves like a Python list of its items.
    Once decoded, an item is a Python integer for an INTEGER, and its complete
    DER encoding (bytes) for any other type: :meth:`decode_item` and :meth:`decode_items`
    decode those.

    Args:
      startSeq (list):
        The initial items: integers, DER objects, or bytes with a complete DER element.
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    >>> from Crypto.Util.asn1 import DerSequence, DerNull
    >>> DerSequence([4, DerNull(), 9]).encode().hex()
    '30080201040500020109'
    >>> seq = DerSequence().decode(bytes.fromhex('30080201040500020109'))
    >>> seq[0], seq[1], seq[2]
    (4, b'\\x05\\x00', 9)
    """

    def __init__(
        self,
        startSeq: Optional[Sequence[Union[int, bytes, DerObject]]] = None,
        implicit: Optional[int] = None,
        explicit: Optional[int] = None,
    ) -> None:
        DerObject.__init__(self, 0x10, b"", implicit, True, explicit)
        # Whether the sequence was decoded in strict mode
        self._strict = False
        self._seq: list[Any]
        if startSeq is None:
            self._seq = []
        elif isinstance(startSeq, list):
            self._seq = startSeq
        else:
            try:
                self._seq = list(startSeq)
            except TypeError:
                raise ValueError("The initial sequence is not iterable") from None

    def __repr__(self) -> str:
        return self._repr(repr(self._seq))

    def _item_value(self) -> DerSequence:
        return self

    # A few methods to make it behave like a python sequence

    def __delitem__(self, n: Union[int, slice]) -> None:
        del self._seq[n]

    def __getitem__(self, n: Union[int, slice]) -> Any:
        return self._seq[n]

    def __setitem__(self, key: int, value: Union[int, bytes, DerObject]) -> None:
        self._seq[key] = value

    def __len__(self) -> int:
        return len(self._seq)

    def __iadd__(self, item: Union[int, bytes, DerObject]) -> DerSequence:
        self._seq.append(item)
        return self

    def append(self, item: Union[int, bytes, DerObject]) -> DerSequence:
        self._seq.append(item)
        return self

    def insert(self, index: int, item: Union[int, bytes, DerObject]) -> DerSequence:
        self._seq.insert(index, item)
        return self

    def hasInts(self, only_non_negative: bool = True) -> int:
        """Return the number of items in this sequence that are
        integers.

        Args:
          only_non_negative (bool):
            If ``True``, negative integers are not counted in.
        """

        items = [x for x in self._seq if _is_number(x, only_non_negative)]
        return len(items)

    def hasOnlyInts(self, only_non_negative: bool = True) -> bool:
        """Return ``True`` if all items in this sequence are integers
        or non-negative integers.

        This function returns False is the sequence is empty,
        or at least one member is not an integer.

        Args:
          only_non_negative (bool):
            If ``True``, the presence of negative integers
            causes the method to return ``False``."""
        return bool(self._seq) and self.hasInts(only_non_negative) == len(self._seq)

    def item_types(self) -> list[Union[type[DerObject], ContextTag]]:
        """Return the type of each item in this sequence, from its tag.

        The type of an item is:

        * the class for the universal types of this module:
          :class:`DerBoolean`, :class:`DerInteger`, :class:`DerBitString`,
          :class:`DerOctetString`, :class:`DerNull`, :class:`DerObjectId`,
          :class:`DerSequence` and :class:`DerSetOf`;
        * a :class:`ContextTag` for an item with a context-specific tag
          (IMPLICIT or EXPLICIT), since the tag hides the actual type;
        * :class:`DerObject` for anything else.

        Use it to tell apart the items after a decoding, without decoding them.

        Returns:
          list: The type of each item.

        >>> from Crypto.Util.asn1 import DerSequence, DerInteger, DerOctetString, ContextTag
        >>> from binascii import unhexlify
        >>> seq_der = DerSequence().decode(unhexlify('30080201040401028100'))
        >>> seq_der.item_types() == [DerInteger, DerOctetString, ContextTag(1)]
        True
        """

        result: list[Union[type[DerObject], ContextTag]] = []
        for item in self._seq:
            if _is_number(item):
                tag_octet = 0x02
            elif isinstance(item, DerObject) and item._tag_octet is not None:
                tag_octet = item._tag_octet
            elif isinstance(item, (bytes, bytearray)) and len(item) > 0:
                tag_octet = item[0]
            else:
                raise ValueError("Item %r is not a DER element" % (item,))

            tag_class, number = tag_octet & 0xC0, tag_octet & 0x1F
            if tag_class == 0x00:
                result.append(_UNIVERSAL_TYPES.get(tag_octet, DerObject))
            elif tag_class == 0x80 and number != 0x1F:
                result.append(ContextTag(number))
            else:
                result.append(DerObject)
        return result

    def decode_item(
        self,
        index: int,
        der_type: type[_HasItemValue[_V1]],
        *,
        explicit: Optional[int] = None,
        implicit: Optional[int] = None,
        strict: Optional[bool] = None,
        nr_elements: Optional[Union[int, Iterable[int]]] = None,
    ) -> _V1:
        """Decode one item of this sequence, as a DER element of the given type.

        Args:
          index (int):
            The position of the item.
          der_type (type):
            The type of the item, a class of this module
            like :class:`DerObjectId` or :class:`DerSequence`.
          explicit (int):
            The EXPLICIT tag of the item, if any.
          implicit (int):
            The IMPLICIT tag of the item, if any.
          strict (bool):
            Whether decoding must check for strict DER compliancy.
            By default, the same as when this sequence was decoded.
          nr_elements (int or list of int):
            Only for a :class:`DerSequence`, the number of members it can have.

        Returns:
          int, bool, str, bytes, None, DerSequence or DerSetOf:
          The value of the item (an integer for :class:`DerInteger`,
          a boolean for :class:`DerBoolean`, a string for :class:`DerObjectId`,
          a byte string for :class:`DerOctetString` and :class:`DerBitString`,
          ``None`` for :class:`DerNull`), or the decoded object itself for
          :class:`DerSequence` and :class:`DerSetOf`.

        Raises:
          ValueError: if the item does not exist, if it is not of the given type,
            or if it is not valid.

        >>> from Crypto.Util.asn1 import DerSequence, DerObjectId, DerBitString
        >>> from binascii import unhexlify
        >>> seq = DerSequence().decode(unhexlify('300a06032a03040303000102'), strict=True)
        >>> seq.decode_item(0, DerObjectId)
        '1.2.3.4'
        >>> seq.decode_item(1, DerBitString)
        b'\\x01\\x02'
        """

        cls: Any = der_type
        if not (isinstance(cls, type) and issubclass(cls, DerObject)) or cls is DerObject:
            raise ValueError("der_type must be one of the DER classes, like DerInteger")
        if nr_elements is not None and not issubclass(cls, DerSequence):
            raise ValueError("nr_elements is only for a DerSequence")
        if strict is None:
            strict = self._strict

        try:
            item = self._seq[operator.index(index)]
        except IndexError:
            raise ValueError("The sequence has no item %r (it has %d)" % (index, len(self._seq))) from None
        except TypeError:
            raise ValueError("The index must be an integer") from None

        # INTEGERs are already decoded
        number = None if isinstance(item, (bytes, bytearray, memoryview, DerObject)) else _as_int(item)
        if number is not None:
            if cls is not DerInteger or explicit is not None or implicit is not None:
                raise ValueError("Item %d is an INTEGER, not a %s" % (index, cls.__name__))
            return cast(_V1, number)

        if isinstance(item, (bytes, bytearray, memoryview)):
            data = bytes(item)
        elif isinstance(item, DerObject):
            data = item.encode()
        else:
            raise ValueError("Item %d is not a DER element" % index)

        tags: dict[str, Any] = {}
        if explicit is not None:
            tags["explicit"] = explicit
        if implicit is not None:
            tags["implicit"] = implicit
        der_obj: Any = cls(**tags)
        try:
            if nr_elements is not None:
                der_obj.decode(data, strict=strict, nr_elements=nr_elements)
            else:
                der_obj.decode(data, strict=strict)
        except ValueError as e:
            raise ValueError("Item %d is not a valid %s: %s" % (index, cls.__name__, e)) from e

        return der_obj._item_value()

    @overload
    def decode_items(
        self,
        t1: type[_HasItemValue[_V1]],
        /,
    ) -> tuple[_V1]: ...

    @overload
    def decode_items(
        self,
        t1: type[_HasItemValue[_V1]],
        t2: type[_HasItemValue[_V2]],
        /,
    ) -> tuple[_V1, _V2]: ...

    @overload
    def decode_items(
        self,
        t1: type[_HasItemValue[_V1]],
        t2: type[_HasItemValue[_V2]],
        t3: type[_HasItemValue[_V3]],
        /,
    ) -> tuple[_V1, _V2, _V3]: ...

    @overload
    def decode_items(
        self,
        t1: type[_HasItemValue[_V1]],
        t2: type[_HasItemValue[_V2]],
        t3: type[_HasItemValue[_V3]],
        t4: type[_HasItemValue[_V4]],
        /,
    ) -> tuple[_V1, _V2, _V3, _V4]: ...

    @overload
    def decode_items(
        self,
        t1: type[_HasItemValue[_V1]],
        t2: type[_HasItemValue[_V2]],
        t3: type[_HasItemValue[_V3]],
        t4: type[_HasItemValue[_V4]],
        t5: type[_HasItemValue[_V5]],
        /,
    ) -> tuple[_V1, _V2, _V3, _V4, _V5]: ...

    @overload
    def decode_items(
        self,
        t1: type[_HasItemValue[_V1]],
        t2: type[_HasItemValue[_V2]],
        t3: type[_HasItemValue[_V3]],
        t4: type[_HasItemValue[_V4]],
        t5: type[_HasItemValue[_V5]],
        t6: type[_HasItemValue[_V6]],
        /,
    ) -> tuple[_V1, _V2, _V3, _V4, _V5, _V6]: ...

    @overload
    def decode_items(self, *der_types: type[_HasItemValue[Any]]) -> tuple[Any, ...]: ...

    def decode_items(self, *der_types: type[_HasItemValue[Any]]) -> tuple[Any, ...]:
        """Decode all the items of this sequence, one type for each item.

        The number of types must match the number of items.
        The items are decoded as with :meth:`decode_item`.
        With up to 6 items, type checkers know the type of each value.

        Args:
          der_types (type):
            The type of each item, like :class:`DerObjectId` or :class:`DerSequence`.

        Returns:
          tuple: The values of the items, as with :meth:`decode_item`.

        Raises:
          ValueError: if the number of items is not the number of types,
            or an item is not of its type, or it is not valid.

        >>> from Crypto.Util.asn1 import DerSequence, DerObjectId, DerBitString
        >>> from binascii import unhexlify
        >>> seq = DerSequence().decode(unhexlify('300a06032a03040303000102'))
        >>> oid, bits = seq.decode_items(DerObjectId, DerBitString)
        """

        if len(der_types) != len(self._seq):
            raise ValueError(
                "Unexpected number of members (%d) in the sequence, expected %d"
                % (len(self._seq), len(der_types))
            )
        return tuple(self.decode_item(i, der_type) for i, der_type in enumerate(der_types))

    def encode(self) -> bytes:
        """Return this DER SEQUENCE, fully encoded as a
        binary string.

        Raises:
          ValueError: if some elements in the sequence are neither integers,
                      byte strings nor objects with an ``encode()`` method
                      that returns a byte string.
        """
        encoded = []
        for item in self._seq:
            if isinstance(item, (bytes, bytearray, memoryview)):
                encoded.append(bytes(item))
            elif _is_number(item):
                encoded.append(DerInteger(item).encode())
            elif hasattr(item, "encode") and not isinstance(item, str):
                # A DER object, or any object that encodes itself
                encoded.append(_as_bytes(item.encode(), "The encoding of %r" % (item,)))
            else:
                raise ValueError("Item %r is not a DER element" % (item,))
        self.payload = b"".join(encoded)
        return DerObject.encode(self)

    def decode(
        self,
        der_encoded: bytes,
        strict: bool = False,
        nr_elements: Optional[Union[int, Iterable[int]]] = None,
        only_ints_expected: bool = False,
    ) -> DerSequence:
        """Decode a complete DER SEQUENCE, and re-initializes this
        object with it.

        Args:
          der_encoded (bytes):
            A complete SEQUENCE DER element.
          nr_elements (int or list of int):
            The number of members the SEQUENCE can have
          only_ints_expected (bool):
            Whether the SEQUENCE is expected to contain only integers.
          strict (bool):
            Whether decoding must check for strict DER compliancy.

        Raises:
          ValueError: in case of parsing errors.

        DER INTEGERs are decoded into Python integers. Any other DER
        element is not decoded. Its validity is not checked.
        """

        self._nr_elements: Optional[Union[int, frozenset[int]]]
        if nr_elements is None or isinstance(nr_elements, int):
            self._nr_elements = nr_elements
        else:
            try:
                self._nr_elements = frozenset(nr_elements)
            except TypeError:
                raise ValueError("nr_elements must be an integer or a collection of integers") from None
            if not all(isinstance(x, int) for x in self._nr_elements):
                raise ValueError("nr_elements must be an integer or a collection of integers")
        self._strict = bool(strict)
        result = DerObject.decode(self, der_encoded, strict=strict)

        if only_ints_expected and not self.hasOnlyInts():
            raise ValueError("Some members are not INTEGERs")

        return result

    def _decodeFromStream(self, s: BytesIO_EOF, strict: bool) -> None:
        """Decode a complete DER SEQUENCE from a file."""

        self._seq = []

        # Fill up self.payload
        DerObject._decodeFromStream(self, s, strict)

        # Add one item at a time to self.seq, by scanning self.payload
        p = BytesIO_EOF(self.payload)
        while p.remaining_data() > 0:
            p.set_bookmark()

            der = DerObject()
            der._decodeFromStream(p, strict)

            # Parse INTEGERs differently
            if der._tag_octet != 0x02:
                self._seq.append(p.data_since_bookmark())
            else:
                derInt = DerInteger()
                data = p.data_since_bookmark()
                derInt.decode(data, strict=strict)
                self._seq.append(derInt.value)

        if isinstance(self._nr_elements, int):
            if len(self._seq) != self._nr_elements:
                raise ValueError(
                    "Unexpected number of members (%d) in the sequence, expected %d"
                    % (len(self._seq), self._nr_elements)
                )
        elif self._nr_elements is not None and len(self._seq) not in self._nr_elements:
            raise ValueError(
                "Unexpected number of members (%d) in the sequence, expected one of %s"
                % (len(self._seq), ", ".join(str(x) for x in sorted(self._nr_elements)))
            )


class DerOctetString(DerObject):
    """A DER OCTET STRING.

    Args:
      value (bytes):
        The content of the string. The default is empty.
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    Attributes:
      payload (bytes): The content of the string.

    >>> from Crypto.Util.asn1 import DerOctetString
    >>> DerOctetString(b'\\xaa\\xbb').encode().hex()
    '0402aabb'
    >>> DerOctetString().decode(bytes.fromhex('0402aabb')).payload
    b'\\xaa\\xbb'
    """

    def __init__(
        self,
        value: bytes = b"",
        implicit: Optional[Union[int, bytes]] = None,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        DerObject.__init__(self, 0x04, value, implicit, False, explicit)

    def __repr__(self) -> str:
        return self._repr(repr(self.payload))

    def _item_value(self) -> bytes:
        return self.payload


class DerNull(DerObject):
    """A DER NULL.

    Args:
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    >>> from Crypto.Util.asn1 import DerNull
    >>> DerNull().encode()
    b'\\x05\\x00'
    """

    def __init__(
        self,
        implicit: Optional[Union[int, bytes]] = None,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        DerObject.__init__(self, 0x05, b"", implicit, False, explicit)

    def __repr__(self) -> str:
        return self._repr()

    def _item_value(self) -> None:
        return None

    def _decodeFromStream(self, s: BytesIO_EOF, strict: bool) -> None:
        """Decode a DER-encoded NULL from a file."""

        # Fill up self.payload
        DerObject._decodeFromStream(self, s, strict)

        # X.690, 8.8.2: the contents octets shall not contain any octets
        if self.payload:
            raise ValueError("Invalid encoding for DER NULL: payload is not empty")


# The maximum length in bytes of a subidentifier in an OBJECT IDENTIFIER
# (896 bits): far more than any OID in use, for instance the 128-bit UUIDs
# of the arc 2.25 (ITU-T X.667), which take 19 bytes
_MAX_OID_SUBID_LEN = 128


class DerObjectId(DerObject):
    """A DER OBJECT IDENTIFIER.

    Args:
      value (str):
        The Object Identifier, as a dot-separated list of integers
        (e.g. ``"1.2.840.113549.1.1.1"``).
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    Attributes:
      value (str): The Object Identifier.

    >>> from Crypto.Util.asn1 import DerObjectId
    >>> DerObjectId("1.2.840.113549.1.1.1").encode().hex()
    '06092a864886f70d010101'
    >>> DerObjectId().decode(bytes.fromhex('06092a864886f70d010101')).value
    '1.2.840.113549.1.1.1'
    """

    def __init__(
        self,
        value: str = "",
        implicit: Optional[Union[int, bytes]] = None,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        DerObject.__init__(self, 0x06, b"", implicit, False, explicit)
        self.value = value

    def __repr__(self) -> str:
        return self._repr(repr(self.value))

    def _item_value(self) -> str:
        return self.value

    def encode(self) -> bytes:
        """Return the DER OBJECT ID, fully encoded as a
        binary string.

        Raises:
          ValueError: if the value is not a valid Object Identifier string.
        """

        if not isinstance(self.value, str):
            raise ValueError("The Object Identifier must be a string, not %s" % type(self.value).__name__)

        # Only ASCII digits: int() would also accept a sign, spaces,
        # underscores and non-ASCII digits
        str_comps = self.value.split(".")
        if len(str_comps) < 2 or not all(x.isascii() and x.isdigit() for x in str_comps):
            raise ValueError("Not a valid Object Identifier string")
        comps = [int(x) for x in str_comps]

        if comps[0] > 2:
            raise ValueError("First component must be 0, 1 or 2")
        if comps[0] < 2 and comps[1] > 39:
            raise ValueError("Second component must be 39 at most")

        subcomps = [40 * comps[0] + comps[1]] + comps[2:]

        encoding = []
        for v in reversed(subcomps):
            encoding.append(v & 0x7F)
            v >>= 7
            while v:
                encoding.append((v & 0x7F) | 0x80)
                v >>= 7

        self.payload = b"".join([bytes([x]) for x in reversed(encoding)])
        return DerObject.encode(self)

    def decode(self, der_encoded: bytes, strict: bool = False) -> DerObjectId:
        """Decode a complete DER OBJECT ID, and re-initializes this
        object with it.

        Args:
            der_encoded (bytes):
                A complete DER OBJECT ID.
            strict (bool):
                Whether decoding must check for strict DER compliancy.

        Raises:
            ValueError: in case of parsing errors.
        """

        return DerObject.decode(self, der_encoded, strict)

    def _decodeFromStream(self, s, strict):
        """Decode a complete DER OBJECT ID from a file."""

        # Fill up self.payload
        DerObject._decodeFromStream(self, s, strict)

        # Derive self.value from self.payload
        p = BytesIO_EOF(self.payload)

        # Each subidentifier is a base-128 big-endian number, where all octets
        # but the last have bit 8 set. As per X.690 8.19.2, the leading octet
        # cannot be 0x80 (padding) and that holds for BER too.
        # The length of a subidentifier is limited, so that decoding takes
        # linear time in the length of the payload.
        subcomps = []
        v = 0
        v_len = 0
        in_subcomp = False
        while p.remaining_data():
            c = p.read_byte()
            if c == 0x80 and not in_subcomp:
                raise ValueError("Invalid OID: subidentifier with leading 0x80")
            v_len += 1
            if v_len > _MAX_OID_SUBID_LEN:
                raise ValueError("Invalid OID: subidentifier longer than %d bytes" % _MAX_OID_SUBID_LEN)
            v = (v << 7) + (c & 0x7F)
            in_subcomp = bool(c & 0x80)
            if not in_subcomp:
                subcomps.append(v)
                v = 0
                v_len = 0

        if in_subcomp:
            raise ValueError("Invalid OID: truncated subidentifier")

        if len(subcomps) == 0:
            raise ValueError("Empty payload")

        if subcomps[0] < 40:
            subcomps[:1] = [0, subcomps[0]]
        elif subcomps[0] < 80:
            subcomps[:1] = [1, subcomps[0] - 40]
        else:
            subcomps[:1] = [2, subcomps[0] - 80]

        self.value = ".".join([str(x) for x in subcomps])


class DerBitString(DerObject):
    """A DER BIT STRING, made of whole bytes.

    Args:
      value (bytes or DerObject):
        The bits, packed in bytes, or a DER object to encode in the string
        (as for the public key in a SubjectPublicKeyInfo). The default is empty.
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    Attributes:
      value (bytes): The bits, packed in bytes.

    >>> from Crypto.Util.asn1 import DerBitString
    >>> DerBitString(b'\\xaa\\xbb').encode().hex()
    '030300aabb'
    >>> DerBitString().decode(bytes.fromhex('030300aabb')).value
    b'\\xaa\\xbb'
    """

    def __init__(
        self,
        value: Union[bytes, DerObject] = b"",
        implicit: Optional[Union[int, bytes]] = None,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        DerObject.__init__(self, 0x03, b"", implicit, False, explicit)

        # The bitstring value (packed)
        self.value: bytes
        if isinstance(value, DerObject):
            self.value = value.encode()
        else:
            self.value = value

    def __repr__(self) -> str:
        return self._repr(repr(self.value))

    def _item_value(self) -> bytes:
        return self.value

    def encode(self) -> bytes:
        """Return the DER BIT STRING, fully encoded as a
        byte string.

        Raises:
          ValueError: if the value is not a byte string.
        """

        # Add padding count byte
        self.payload = b"\x00" + _as_bytes(self.value, "The value of a DER BIT STRING")
        return DerObject.encode(self)

    def decode(self, der_encoded: bytes, strict: bool = False) -> DerBitString:
        """Decode a complete DER BIT STRING, and re-initializes this
        object with it.

        Args:
            der_encoded (bytes): a complete DER BIT STRING.
            strict (bool):
                Whether decoding must check for strict DER compliancy.

        Raises:
            ValueError: in case of parsing errors.
        """

        return DerObject.decode(self, der_encoded, strict)

    def _decodeFromStream(self, s, strict):
        """Decode a complete DER BIT STRING DER from a file."""

        # Fill-up self.payload
        DerObject._decodeFromStream(self, s, strict)

        if self.payload and self.payload[0] != 0:
            raise ValueError("Not a valid BIT STRING")

        # Fill-up self.value
        self.value = b""
        # Remove padding count byte
        if self.payload:
            self.value = self.payload[1:]


class DerSetOf(DerObject):
    """A DER SET OF.

    The items are all of the same type. Integers are decoded into Python integers,
    any other item is kept as its complete DER encoding (bytes).

    Args:
      startSet (list):
        The initial items (or any iterable of them): integers, DER objects,
        or bytes with a complete DER element.
      implicit (int):
        The IMPLICIT tag number (0 to 30), if any. It replaces the universal tag.
      explicit (int):
        The EXPLICIT tag number (0 to 30), if any.
        It cannot be combined with ``implicit``.

    >>> from Crypto.Util.asn1 import DerSetOf
    >>> DerSetOf([5, 4, 6]).encode().hex()
    '3109020104020105020106'
    >>> list(DerSetOf().decode(bytes.fromhex('3109020104020105020106')))
    [4, 5, 6]
    """

    def __init__(
        self,
        startSet: Optional[Iterable[DerSetElement]] = None,
        implicit: Optional[Union[int, bytes]] = None,
        explicit: Optional[Union[int, bytes]] = None,
    ) -> None:
        DerObject.__init__(self, 0x11, b"", implicit, True, explicit)
        self._seq: list[Any] = []

        # All elements must be of the same type (and therefore have the
        # same leading octet)
        self._elemOctet: Optional[int] = None

        if startSet is not None:
            try:
                elements = list(startSet)
            except TypeError:
                raise ValueError("The initial set is not iterable") from None
            for e in elements:
                self.add(e)

    def __repr__(self) -> str:
        return self._repr(repr(self._seq))

    def _item_value(self) -> DerSetOf:
        return self

    def __getitem__(self, n: int) -> DerSetElement:
        return self._seq[n]

    def __iter__(self) -> Iterator[DerSetElement]:
        return iter(self._seq)

    def __len__(self) -> int:
        return len(self._seq)

    def add(self, elem: DerSetElement) -> None:
        """Add an element to the set.

        Args:
            elem (bytes or int):
              An element of the same type of objects already in the set.
              It can be an integer or a DER encoded object.

        Raises:
            ValueError: if the element is not valid, or of another type.
        """

        eo: Optional[int]
        if isinstance(elem, (bytes, bytearray, memoryview)):
            elem = bytes(elem)
            if not elem:
                raise ValueError("An empty byte string is not a DER element")
            eo = elem[0]
        elif isinstance(elem, DerObject):
            eo = elem._tag_octet
            if eo is None:
                raise ValueError("The DER tag of the element is not known")
        elif _is_number(elem):
            eo = 0x02
        else:
            raise ValueError("Element %r is not a DER element" % (elem,))

        if self._elemOctet != eo:
            if self._elemOctet is not None:
                raise ValueError("New element does not belong to the set")
            self._elemOctet = eo

        if elem not in self._seq:
            self._seq.append(elem)

    def decode(self, der_encoded: bytes, strict: bool = False) -> DerSetOf:
        """Decode a complete SET OF DER element, and re-initializes this
        object with it.

        DER INTEGERs are decoded into Python integers. Any other DER
        element is left undecoded; its validity is not checked.

        Args:
            der_encoded (bytes): a complete DER BIT SET OF.
            strict (bool):
                Whether decoding must check for strict DER compliancy.

        Raises:
            ValueError: in case of parsing errors.
        """

        return DerObject.decode(self, der_encoded, strict)

    def _decodeFromStream(self, s: BytesIO_EOF, strict: bool) -> None:
        """Decode a complete DER SET OF from a file."""

        self._seq = []

        # Fill up self.payload
        DerObject._decodeFromStream(self, s, strict)

        # Add one item at a time to self.seq, by scanning self.payload
        p = BytesIO_EOF(self.payload)
        setIdOctet: Optional[int] = -1
        while p.remaining_data() > 0:
            p.set_bookmark()

            der = DerObject()
            der._decodeFromStream(p, strict)

            # Verify that all members are of the same type
            if setIdOctet == -1:
                setIdOctet = der._tag_octet
            else:
                if setIdOctet != der._tag_octet:
                    raise ValueError("Not all elements are of the same DER type")

            # Parse INTEGERs differently
            if setIdOctet != 0x02:
                self._seq.append(p.data_since_bookmark())
            else:
                derInt = DerInteger()
                derInt.decode(p.data_since_bookmark(), strict)
                self._seq.append(derInt.value)
        # end

    def encode(self) -> bytes:
        """Return this SET OF DER element, fully encoded as a
        binary string.
        """

        # Elements in the set must be ordered in lexicographic order
        ordered = []
        for item in self._seq:
            if isinstance(item, bytes):
                bys = item
            elif isinstance(item, DerObject):
                bys = item.encode()
            else:
                bys = DerInteger(item).encode()
            ordered.append(bys)
        ordered.sort()
        self.payload = b"".join(ordered)
        return DerObject.encode(self)


# The classes for the universal types, by tag (identifier octet)
_UNIVERSAL_TYPES: dict[int, type[DerObject]] = {
    0x01: DerBoolean,
    0x02: DerInteger,
    0x03: DerBitString,
    0x04: DerOctetString,
    0x05: DerNull,
    0x06: DerObjectId,
    0x30: DerSequence,
    0x31: DerSetOf,
}
