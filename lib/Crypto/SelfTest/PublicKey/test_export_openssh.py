# SPDX-License-Identifier: BSD-2-Clause

"""Export of private keys in the OpenSSH format (ECC and Hybrid)"""

import base64
import os
import struct

import pytest

from Crypto import IncorrectPassphraseError
from Crypto.Cipher import AES
from Crypto.PublicKey import ECC, RSA, Hybrid
from Crypto.PublicKey._openssh import _bcrypt_pbkdf
from Crypto.SelfTest.loader import warn_skipped_tests

try:
    import pycryptodome_test_vectors  # type: ignore

    test_vectors_available = True
except ImportError:
    test_vectors_available = False


def load_file(sub_dir, file_name):
    try:
        if not test_vectors_available:
            raise FileNotFoundError
        init_dir = os.path.dirname(pycryptodome_test_vectors.__file__)
        with open(os.path.join(init_dir, "PublicKey", sub_dir, file_name)) as file_in:
            return file_in.read()
    except FileNotFoundError:
        warn_skipped_tests("Skipping the OpenSSH private keys written by ssh-keygen (%s)" % file_name)
        return None


def ssh_strings(data, count):
    fields = []
    for _ in range(count):
        size = struct.unpack(">I", data[:4])[0]
        fields.append(data[4 : 4 + size])
        data = data[4 + size :]
    return fields, data


def parse(text):
    """The fields of an OpenSSH private key (PROTOCOL.key), with the private part decrypted"""

    lines = text.strip().splitlines()
    assert lines[0] == "-----BEGIN OPENSSH PRIVATE KEY-----"
    assert lines[-1] == "-----END OPENSSH PRIVATE KEY-----"
    blob = base64.b64decode("".join(lines[1:-1]))
    assert blob.startswith(b"openssh-key-v1\x00")
    (cipher, kdf, kdfoptions), rest = ssh_strings(blob[15:], 3)
    assert rest[:4] == b"\x00\x00\x00\x01"
    (public, private), rest = ssh_strings(rest[4:], 2)
    assert rest == b""
    return cipher, kdf, kdfoptions, public, private


def random_values(text, passphrase):
    """The rounds, and a randfunc that returns the same check value and salt as in the key"""

    cipher, kdf, kdfoptions, _, private = parse(text)
    if passphrase is None:
        assert (cipher, kdf, kdfoptions) == (b"none", b"none", b"")
        return None, lambda n: {4: private[:4]}[n]

    assert (cipher, kdf) == (b"aes256-ctr", b"bcrypt")
    (salt,), rest = ssh_strings(kdfoptions, 1)
    rounds = struct.unpack(">I", rest)[0]
    key_iv = _bcrypt_pbkdf(passphrase.encode(), salt, rounds)
    clear = AES.new(key_iv[:32], AES.MODE_CTR, nonce=b"", initial_value=key_iv[32:]).decrypt(private)
    return rounds, lambda n: {4: clear[:4], 16: salt}[n]


# (module, directory of the test vectors, file name)
VECTORS = [
    (ECC, "ECC", "openssh_export_p256"),
    (ECC, "ECC", "openssh_export_p384"),
    (ECC, "ECC", "openssh_export_p521"),
    (ECC, "ECC", "openssh_export_ed25519"),
    (Hybrid, "Hybrid", "openssh_export_mldsa44_ed25519"),
]


@pytest.mark.parametrize("passphrase", [None, "secret"])
@pytest.mark.parametrize("module, sub_dir, file_name", VECTORS, ids=[v[2] for v in VECTORS])
def test_same_as_ssh_keygen(module, sub_dir, file_name, passphrase):
    """With the same random values, the output is the file written by ssh-keygen"""

    original = load_file(sub_dir, file_name + ("_pw" if passphrase else ""))
    if original is None:
        return

    key = module.import_key(original, passphrase)
    rounds, randfunc = random_values(original, passphrase)
    kwargs = {"randfunc": randfunc}
    if passphrase:
        kwargs.update(passphrase=passphrase, prot_params={"iteration_count": rounds})
    assert key.export_key(format="OpenSSH", **kwargs) == original


def generate(name):
    if name == "mldsa44-ed25519":
        return Hybrid.generate(param_set=Hybrid.MLDSA44_ED25519_SHA512)
    return ECC.generate(curve=name)


KEYS = ["P-256", "P-384", "P-521", "Ed25519", "mldsa44-ed25519"]


@pytest.mark.parametrize("name", KEYS)
def test_round_trip(name):
    key = generate(name)
    module = Hybrid if name == "mldsa44-ed25519" else ECC

    clear = key.export_key(format="OpenSSH")
    assert module.import_key(clear) == key

    encrypted = key.export_key(format="OpenSSH", passphrase="secret", prot_params={"iteration_count": 2})
    assert module.import_key(encrypted, "secret") == key
    with pytest.raises(IncorrectPassphraseError):
        module.import_key(encrypted, "wrong")

    # The public key in the file is the one of the key
    public = parse(clear)[3]
    line = key.public_key().export_key(format="OpenSSH")
    assert base64.b64decode(line.split()[1]) == public


@pytest.mark.parametrize("name", KEYS)
def test_output(name):
    key = generate(name)
    encoded = key.export_key(format="OpenSSH")
    assert isinstance(encoded, str)

    lines = encoded.split("\n")
    assert lines[0] == "-----BEGIN OPENSSH PRIVATE KEY-----"
    assert lines[-2:] == ["-----END OPENSSH PRIVATE KEY-----", ""]
    assert all(len(x) == 70 for x in lines[1:-3])
    assert 0 < len(lines[-3]) <= 70

    # A new check value each time
    assert key.export_key(format="OpenSSH") != encoded


def test_rounds():
    key = ECC.generate(curve="Ed25519")

    def rounds(encoded):
        (_, kdfoptions) = parse(encoded)[1:3]
        return struct.unpack(">I", ssh_strings(kdfoptions, 1)[1])[0]

    # The default of ssh-keygen
    assert rounds(key.export_key(format="OpenSSH", passphrase="secret")) == 32
    assert (
        rounds(key.export_key(format="OpenSSH", passphrase="secret", prot_params={"iteration_count": 5})) == 5
    )


@pytest.mark.parametrize("name", KEYS)
def test_errors(name):
    key = generate(name)

    def export(**kwargs):
        with pytest.raises(ValueError):
            key.export_key(format="OpenSSH", **kwargs)

    export(passphrase="")
    export(passphrase="secret", protection="PBKDF2WithHMAC-SHA256AndAES256-CBC")
    export(protection="PBKDF2WithHMAC-SHA256AndAES256-CBC")
    export(prot_params={"iteration_count": 2})
    export(passphrase="secret", prot_params={"iteration_count": 0})
    # Above the limit of import_key() without max_iteration_count
    export(passphrase="secret", prot_params={"iteration_count": 16385})
    export(passphrase="secret", prot_params={"iteration_count": "2"})
    export(passphrase="secret", prot_params={"iteration_count": True})
    export(passphrase="secret", prot_params={"salt_size": 16})
    export(threads=-3)
    export(passphrase="secret", threads=-3)

    # Without a passphrase, an empty prot_params is accepted
    # if and only if PEM accepts it (ECC: yes, Hybrid: no)
    try:
        key.export_key(format="PEM", prot_params={})
    except ValueError:
        export(prot_params={})
    else:
        assert key.export_key(format="OpenSSH", prot_params={}).startswith(
            "-----BEGIN OPENSSH PRIVATE KEY-----"
        )

    if name != "mldsa44-ed25519":
        export(compress=True)
        export(use_pkcs8=False)


@pytest.mark.parametrize("curve", ["P-192", "P-224", "secp256k1", "Ed448", "Curve25519", "Curve448"])
def test_ecc_no_openssh_type(curve):
    with pytest.raises(ValueError):
        ECC.generate(curve=curve).export_key(format="OpenSSH")


@pytest.mark.parametrize("curve", ["P-192", "P-224"])
def test_ecc_no_openssh_private(curve):
    # The library has OpenSSH-like names for them (like ecdsa-sha2-nistp192),
    # but OpenSSH does not support them: their public keys only
    key = ECC.generate(curve=curve)
    with pytest.raises(ValueError, match="only P-256, P-384, P-521 and Ed25519"):
        key.export_key(format="OpenSSH")
    assert key.public_key().export_key(format="OpenSSH").startswith("ecdsa-sha2-nistp")


def test_hybrid_no_openssh_type():
    key = Hybrid.generate(param_set=Hybrid.MLDSA65_ED25519_SHA512)
    with pytest.raises(ValueError, match="There is no OpenSSH key type"):
        key.export_key(format="OpenSSH")
    with pytest.raises(ValueError):
        Hybrid.generate(param_set=Hybrid.MLKEM768_X25519).export_key(format="OpenSSH")


@pytest.mark.parametrize("passphrase", [None, "secret"])
def test_rsa_refused(passphrase):
    """Not for RSA yet: up to 4.4, a private RSA key exported its public key
    in the OpenSSH format, so old code could now silently get the private key"""

    key = RSA.generate(1024)
    with pytest.raises(ValueError, match="Private keys cannot be exported in the 'OpenSSH' format"):
        key.export_key("OpenSSH", passphrase)
