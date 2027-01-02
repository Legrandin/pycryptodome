# SPDX-FileCopyrightText: 2019 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

from __future__ import annotations

import binascii
import struct
from collections.abc import Mapping
from typing import Optional

from Crypto import (
    _INCORRECT_PASSPHRASE,
    _PASSPHRASE_REQUIRED,
    IncorrectPassphraseError,
    PassphraseRequiredError,
)
from Crypto.Cipher import AES
from Crypto.Hash import SHA512
from Crypto.IO._PBES import _BCRYPT_ROUNDS, _DEFAULT_MAX_BCRYPT_ROUNDS, PbesError, _check_iteration_count
from Crypto.Protocol.KDF import _bcrypt_hash2
from Crypto.Util._typing import RNG
from Crypto.Util.strxor import strxor


def read_int4(data: bytes) -> tuple[int, bytes]:
    if len(data) < 4:
        raise ValueError("Insufficient data")
    value = struct.unpack(">I", data[:4])[0]
    return value, data[4:]


def read_bytes(data: bytes) -> tuple[bytes, bytes]:
    size, data = read_int4(data)
    if len(data) < size:
        raise ValueError("Insufficient data (V)")
    return data[:size], data[size:]


def read_string(data: bytes) -> tuple[str, bytes]:
    s, d = read_bytes(data)
    return s.decode("latin-1"), d


def decode_public_key_base64(encoded: bytes) -> bytes:
    """Decode the base64 blob of an OpenSSH public key line.

    Only the canonical encoding is accepted (the one OpenSSH writes):
    no characters outside of the alphabet, correct padding,
    and no non-zero bits in the last character before the padding.
    """

    try:
        blob = binascii.a2b_base64(encoded)
    except binascii.Error:
        raise ValueError("Invalid base64 in the OpenSSH public key") from None
    if binascii.b2a_base64(blob, newline=False) != encoded:
        raise ValueError("Invalid base64 in the OpenSSH public key")
    return blob


def public_key_mpint(field: bytes) -> int:
    """The value of an mpint field (RFC 4251, Section 5) of an OpenSSH public key.

    Negative values are rejected, as OpenSSH does.
    Leading zero bytes are accepted, as OpenSSH does.
    """

    if field and field[0] & 0x80:
        raise ValueError("Negative integer in the OpenSSH public key")
    return int.from_bytes(field, "big")


def read_public_key_fields(blob: bytes, key_type: bytes, nr_fields: int) -> list[bytes]:
    """The ``nr_fields`` fields that follow the key type in the blob of an
    OpenSSH public key (RFC 4253, Section 6.6).

    The blob must name ``key_type`` and then carry exactly ``nr_fields`` fields,
    with nothing truncated and nothing left over, as OpenSSH requires: otherwise
    the same key could be imported from an unbounded number of different lines.
    """

    def read(data):
        try:
            return read_bytes(data)
        except ValueError:
            raise ValueError("Truncated OpenSSH public key") from None

    found, data = read(blob)
    if found != key_type:
        raise ValueError("Wrong key type in the OpenSSH public key: %r" % found[:64])

    fields = []
    for _ in range(nr_fields):
        field, data = read(data)
        fields.append(field)
    if data:
        raise ValueError("Too much data in the OpenSSH public key")

    return fields


def check_padding(pad: bytes) -> None:
    for v, x in enumerate(pad):
        if x != ((v + 1) & 0xFF):
            raise ValueError("Incorrect padding")


def _bcrypt_pbkdf(password: bytes, salt: bytes, rounds: int) -> bytes:
    """bcrypt_pbkdf of OpenSSH, for the 48 bytes of the AES-256 key and IV.

    The output comes from two independent stripes of 32 bytes each,
    computed together at each round (see :func:`_bcrypt_hash2`).
    """

    constant = b"OxychromaticBlowfishSwatDynamite"
    pwd_sha512 = SHA512.new(password).digest()

    def swap(out_le):
        return struct.pack("<IIIIIIII", *struct.unpack(">IIIIIIII", out_le))

    salts = [SHA512.new(salt + struct.pack(">I", count)).digest() for count in (1, 2)]
    outs = [swap(o) for o in _bcrypt_hash2(pwd_sha512, 6, salts[0], salts[1], constant, False)]
    accs = [bytearray(o) for o in outs]
    for _ in range(1, rounds):
        salts = [SHA512.new(o).digest() for o in outs]
        outs = [swap(o) for o in _bcrypt_hash2(pwd_sha512, 6, salts[0], salts[1], constant, False)]
        for acc, out in zip(accs, outs):
            strxor(acc, out, output=acc)

    stripes = [acc[:24] for acc in accs]
    return b"".join([bytes([a]) + bytes([b]) for (a, b) in zip(*stripes)])


def import_openssh_private_generic(
    data: bytes, password: bytes, max_iteration_count: Optional[int] = None
) -> tuple[str, bytes, bytes]:
    """Decode the container of an OpenSSH private key, and decrypt it if necessary.

    Return the key type, the rest of the private section (from the first field
    of the key), and the blob of the public key that is outside of the private section.
    That blob is always in the clear and it is not authenticated: the caller must
    check that it matches the private key.
    """

    # https://cvsweb.openbsd.org/cgi-bin/cvsweb/src/usr.bin/ssh/PROTOCOL.key?annotate=HEAD
    # https://github.com/openssh/openssh-portable/blob/master/sshkey.c
    # https://coolaj86.com/articles/the-openssh-private-key-format/
    # https://coolaj86.com/articles/the-ssh-public-key-format/

    if not data.startswith(b"openssh-key-v1\x00"):
        raise ValueError("Incorrect magic value")
    data = data[15:]

    ciphername, data = read_string(data)
    kdfname, data = read_string(data)
    kdfoptions, data = read_bytes(data)
    number_of_keys, data = read_int4(data)

    if number_of_keys != 1:
        raise ValueError("We only handle 1 key at a time")

    public_blob, data = read_bytes(data)
    encrypted, data = read_bytes(data)
    if data:
        raise ValueError("Too much data")

    if len(encrypted) % 8 != 0:
        raise ValueError("Incorrect payload length")

    # Decrypt if necessary
    if ciphername == "none":
        decrypted = encrypted
    else:
        if (ciphername, kdfname) != ("aes256-ctr", "bcrypt"):
            raise ValueError("Unsupported encryption scheme %s/%s" % (ciphername, kdfname))
        # OpenSSH never encrypts a key with an empty passphrase
        if not password:
            raise PassphraseRequiredError(_PASSPHRASE_REQUIRED)

        salt, kdfoptions = read_bytes(kdfoptions)
        iterations, kdfoptions = read_int4(kdfoptions)

        if len(salt) != 16:
            raise ValueError("Incorrect salt length")
        if kdfoptions:
            raise ValueError("Too much data in kdfoptions")

        # Before any key derivation: the number of rounds comes from the key
        if iterations < 1:
            raise PbesError("Invalid bcrypt_pbkdf rounds count")
        _check_iteration_count(_BCRYPT_ROUNDS, iterations, max_iteration_count, _DEFAULT_MAX_BCRYPT_ROUNDS)

        # We need 32+16 = 48 bytes (AES-256 key and IV)
        result = _bcrypt_pbkdf(password, salt, iterations)

        cipher = AES.new(result[:32], AES.MODE_CTR, nonce=b"", initial_value=result[32 : 32 + 16])
        decrypted = cipher.decrypt(encrypted)

    # Two copies of the same random value: after decryption with
    # an incorrect passphrase, they match only once in 2^32 times
    checkint1, decrypted = read_int4(decrypted)
    checkint2, decrypted = read_int4(decrypted)
    if checkint1 != checkint2:
        if ciphername != "none":
            raise IncorrectPassphraseError(_INCORRECT_PASSPHRASE)
        raise ValueError("Incorrect checksum")
    ssh_name, decrypted = read_string(decrypted)

    return ssh_name, decrypted, public_blob


# OpenSSH certificates (PROTOCOL.certkeys in the OpenSSH source):
# for each certificate type, the plain key type and the number of
# fields of the certified public key (after the nonce)
_CERT_TYPES = {
    b"ssh-rsa-cert-v01@openssh.com": (b"ssh-rsa", 2),  # e, n
    b"ssh-dss-cert-v01@openssh.com": (b"ssh-dss", 4),  # p, q, g, y
    b"ecdsa-sha2-nistp256-cert-v01@openssh.com": (b"ecdsa-sha2-nistp256", 2),  # curve, Q
    b"ecdsa-sha2-nistp384-cert-v01@openssh.com": (b"ecdsa-sha2-nistp384", 2),
    b"ecdsa-sha2-nistp521-cert-v01@openssh.com": (b"ecdsa-sha2-nistp521", 2),
    b"ssh-ed25519-cert-v01@openssh.com": (b"ssh-ed25519", 1),  # public key
    # draft-ietf-sshm-composite-sigs, Section 5.1
    b"ssh-mldsa44-ed25519-cert": (b"ssh-mldsa44-ed25519", 1),  # composite public key
}


def openssh_certificate_to_public_key(line: bytes) -> bytes:
    """Return the OpenSSH public key line of the key in an OpenSSH certificate.

    The certificate is **not** verified: neither its signature,
    nor its validity period or its principals.
    """

    line = line.rstrip(b"\r\n")
    if b"\r" in line or b"\n" in line:
        raise ValueError("Invalid OpenSSH certificate: more than one line")
    parts = line.split(b" ", 2)
    if not parts[0].endswith((b"-cert-v01@openssh.com", b"-cert")):
        raise ValueError("Not an OpenSSH certificate")
    if parts[0] not in _CERT_TYPES:
        raise ValueError("Unsupported type of OpenSSH certificate: %r" % parts[0][:64])
    if len(parts) < 2:
        raise ValueError("Invalid OpenSSH certificate: no data after the type")
    key_type, nr_fields = _CERT_TYPES[parts[0]]

    try:
        blob = binascii.a2b_base64(parts[1])
    except binascii.Error:
        raise ValueError("Invalid base64 in the OpenSSH certificate")

    def read(data, what):
        try:
            return read_bytes(data)
        except ValueError:
            raise ValueError("Invalid OpenSSH certificate: truncated %s" % what) from None

    cert_type, data = read(blob, "type")
    if cert_type != parts[0]:
        raise ValueError("Invalid OpenSSH certificate: its data has another type (%r)" % cert_type[:64])
    _nonce, data = read(data, "nonce")

    # The format does not say where the key ends: if the key has more or fewer fields
    # than its type requires, the fields after it are read at the wrong place
    hint = " (or the key does not have the %d fields of %s)" % (nr_fields, key_type.decode())

    fields = []
    for i in range(nr_fields):
        field, data = read(data, "key (field %d of %d for %s)" % (i + 1, nr_fields, key_type.decode()))
        if not field:
            raise ValueError(
                "Invalid OpenSSH certificate: empty key field (%d of %d)%s" % (i + 1, nr_fields, hint)
            )
        fields.append(field)

    # serial (uint64), type (uint32), key id, principals,
    # valid after and valid before (uint64), critical options, extensions,
    # reserved, signature key, signature
    if len(data) < 12:
        raise ValueError("Invalid OpenSSH certificate: truncated serial and type" + hint)
    cert_kind = struct.unpack(">I", data[8:12])[0]
    if cert_kind not in (1, 2):
        raise ValueError("Invalid OpenSSH certificate: its type is neither user (1) nor host (2)" + hint)
    data = data[12:]
    for what in ("key id", "principals"):
        _, data = read(data, what + hint)
    if len(data) < 16:
        raise ValueError("Invalid OpenSSH certificate: truncated validity period" + hint)
    data = data[16:]
    for what in ("critical options", "extensions", "reserved field", "signature key", "signature"):
        _, data = read(data, what + hint)
    if data:
        raise ValueError("Invalid OpenSSH certificate: data after the signature" + hint)

    key_blob = b"".join(struct.pack(">I", len(x)) + x for x in [key_type] + fields)
    result = [key_type, binascii.b2a_base64(key_blob, newline=False)]
    return b" ".join(result + parts[2:])


def is_openssh_certificate(encoded: bytes) -> bool:
    """True if the data starts with the type of an OpenSSH certificate"""

    space = encoded.find(b" ")
    return space > 0 and encoded[:space].endswith((b"-cert-v01@openssh.com", b"-cert"))


def encode_openssh_public(key_type: str, fields: list[bytes]) -> str:
    """The OpenSSH public key line for a key type and its fields (RFC 4253, Section 6.6)"""

    blob = b"".join(struct.pack(">I", len(x)) + x for x in [key_type.encode("ascii")] + fields)
    return key_type + " " + binascii.b2a_base64(blob, newline=False).decode("ascii") + "\n"


def decode_openssh_public(encoded: bytes, nr_fields: int) -> tuple[str, list[bytes]]:
    """Decode an OpenSSH public key line ``type base64 [comment]``:
    return the key type and its fields (exactly ``nr_fields``)."""

    line = encoded.rstrip(b"\r\n")
    if b"\r" in line or b"\n" in line:
        raise ValueError("Invalid OpenSSH public key: more than one line")
    parts = line.split(b" ", 2)
    if len(parts) < 2:
        raise ValueError("Invalid OpenSSH public key: no data after the type")
    try:
        blob = binascii.a2b_base64(parts[1])
    except binascii.Error:
        raise ValueError("Invalid base64 in the OpenSSH public key") from None

    key_type, data = read_bytes(blob)
    if key_type != parts[0]:
        raise ValueError("Invalid OpenSSH public key: its data has another type (%r)" % key_type[:64])
    fields = []
    for _ in range(nr_fields):
        field, data = read_bytes(data)
        fields.append(field)
    if data:
        raise ValueError("Invalid OpenSSH public key: too much data")
    return key_type.decode("latin-1"), fields


# The bcrypt_pbkdf rounds of an encrypted private key: the default of ssh-keygen
# (DEFAULT_ROUNDS in sshkey.c), and at most the limit of the import without
# max_iteration_count, so that an exported key can always be imported back
_DEFAULT_EXPORT_ROUNDS = 32
_MAX_EXPORT_ROUNDS = _DEFAULT_MAX_BCRYPT_ROUNDS


def mpint_bytes(value: int) -> bytes:
    """The content of an SSH mpint (RFC 4251, Section 5) for a non-negative
    integer: big endian, minimal, with a leading zero byte if the top bit is set."""

    if value < 0:
        raise ValueError("Negative mpint")
    return value.to_bytes((value.bit_length() + 8) // 8, "big") if value else b""


def openssh_private_rounds(
    passphrase: Optional[bytes], protection: Optional[str], prot_params: Optional[Mapping[str, object]]
) -> int:
    """Check the encryption parameters for a private key in the OpenSSH format,
    and return the bcrypt_pbkdf rounds (0 for a key in the clear)."""

    if protection is not None:
        raise ValueError(
            "The 'OpenSSH' format has a single encryption scheme (bcrypt_pbkdf and aes256-ctr): "
            "'protection' must not be set"
        )
    if passphrase is None:
        if prot_params is not None:
            raise ValueError("'prot_params' requires a passphrase")
        return 0
    if not passphrase:
        raise ValueError("Empty passphrase")

    params = dict(prot_params or {})
    rounds = params.pop("iteration_count", _DEFAULT_EXPORT_ROUNDS)
    if params:
        raise ValueError("Unknown parameters for the 'OpenSSH' format: %s" % ", ".join(sorted(params)))
    if isinstance(rounds, bool) or not isinstance(rounds, int) or not 1 <= rounds <= _MAX_EXPORT_ROUNDS:
        raise ValueError(
            "The bcrypt_pbkdf rounds ('iteration_count') must be between 1 and %d" % _MAX_EXPORT_ROUNDS
        )
    return rounds


def encode_openssh_private(
    key_type: str,
    public_fields: list[bytes],
    private_fields: list[bytes],
    passphrase: Optional[bytes],
    rounds: int,
    randfunc: RNG,
) -> str:
    """A private key in the OpenSSH format (PROTOCOL.key in OpenSSH), as written by ssh-keygen:
    in the clear if ``passphrase`` is ``None``, otherwise encrypted with
    aes256-ctr and a key from bcrypt_pbkdf (``rounds``). The comment is empty.

    ``public_fields`` and ``private_fields`` are the fields after the key type,
    in the public key blob and in the private key."""

    def strings(values: list[bytes]) -> bytes:
        return b"".join(struct.pack(">I", len(x)) + x for x in values)

    name = key_type.encode("ascii")

    # Two copies of a random value (to detect a wrong passphrase), the key, the comment
    check = randfunc(4)
    payload = check + check + strings([name] + private_fields + [b""])

    if passphrase is None:
        ciphername, kdfname, kdfoptions, block_size = b"none", b"none", b"", 8
    else:
        salt = randfunc(16)
        ciphername, kdfname, block_size = b"aes256-ctr", b"bcrypt", 16
        kdfoptions = strings([salt]) + struct.pack(">I", rounds)

    # Padding with the bytes 1, 2, 3, ... up to a multiple of the block size
    payload += bytes(range(1, 1 + (-len(payload) % block_size)))

    if passphrase is not None:
        result = _bcrypt_pbkdf(passphrase, salt, rounds)
        cipher = AES.new(result[:32], AES.MODE_CTR, nonce=b"", initial_value=result[32:48])
        payload = cipher.encrypt(payload)

    blob = (
        b"openssh-key-v1\x00"
        + strings([ciphername, kdfname, kdfoptions])
        + struct.pack(">I", 1)
        + strings([strings([name] + public_fields), payload])
    )

    b64 = binascii.b2a_base64(blob, newline=False).decode("ascii")
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    return "\n".join(
        ["-----BEGIN OPENSSH PRIVATE KEY-----"] + lines + ["-----END OPENSSH PRIVATE KEY-----", ""]
    )
