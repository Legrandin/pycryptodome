# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

import base64
import json
import os
import struct

import pytest

from Crypto import IncorrectPassphraseError, PassphraseRequiredError
from Crypto.Hash import SHA256, SHA512
from Crypto.IO import PEM, PKCS8
from Crypto.PublicKey import MLDSA, Hybrid, _extract_subject_public_key_info
from Crypto.PublicKey.Hybrid import ParamSet
from Crypto.SelfTest.loader import warn_skipped_tests
from Crypto.Signature import composite
from Crypto.Util.asn1 import DerBitString, DerNull, DerObjectId, DerSequence

try:
    import pycryptodome_test_vectors  # type: ignore

    test_vectors_available = True
except ImportError:
    test_vectors_available = False


# RFC 10073, Section 6
OIDS = {
    ParamSet.MLDSA44_RSA2048_PSS_SHA256: "1.3.6.1.5.5.7.6.37",
    ParamSet.MLDSA44_RSA2048_PKCS15_SHA256: "1.3.6.1.5.5.7.6.38",
    ParamSet.MLDSA44_ED25519_SHA512: "1.3.6.1.5.5.7.6.39",
    ParamSet.MLDSA44_ECDSA_P256_SHA256: "1.3.6.1.5.5.7.6.40",
    ParamSet.MLDSA65_RSA3072_PSS_SHA512: "1.3.6.1.5.5.7.6.41",
    ParamSet.MLDSA65_RSA3072_PKCS15_SHA512: "1.3.6.1.5.5.7.6.42",
    ParamSet.MLDSA65_RSA4096_PSS_SHA512: "1.3.6.1.5.5.7.6.43",
    ParamSet.MLDSA65_RSA4096_PKCS15_SHA512: "1.3.6.1.5.5.7.6.44",
    ParamSet.MLDSA65_ECDSA_P256_SHA512: "1.3.6.1.5.5.7.6.45",
    ParamSet.MLDSA65_ECDSA_P384_SHA512: "1.3.6.1.5.5.7.6.46",
    ParamSet.MLDSA65_ED25519_SHA512: "1.3.6.1.5.5.7.6.48",
    ParamSet.MLDSA87_ECDSA_P384_SHA512: "1.3.6.1.5.5.7.6.49",
    ParamSet.MLDSA87_ED448_SHAKE256: "1.3.6.1.5.5.7.6.51",
    ParamSet.MLDSA87_RSA3072_PSS_SHA512: "1.3.6.1.5.5.7.6.52",
    ParamSet.MLDSA87_RSA4096_PSS_SHA512: "1.3.6.1.5.5.7.6.53",
    ParamSet.MLDSA87_ECDSA_P521_SHA512: "1.3.6.1.5.5.7.6.54",
}

# The composites with the brainpool curves are not supported
UNSUPPORTED_OIDS = ["1.3.6.1.5.5.7.6.47", "1.3.6.1.5.5.7.6.50"]

# The parameter sets used for the tests that need a new key (no slow RSA key generation)
PARAM_SETS = [
    ParamSet.MLDSA44_ED25519_SHA512,
    ParamSet.MLDSA65_ECDSA_P384_SHA512,
    ParamSet.MLDSA87_ED448_SHAKE256,
    ParamSet.MLDSA87_ECDSA_P521_SHA512,
]

# Fast key derivation for the tests
FAST = {"iteration_count": 1000}

_keys: dict[ParamSet, Hybrid.HybridKey] = {}


def get_key(param_set):
    if param_set not in _keys:
        _keys[param_set] = Hybrid.generate(param_set=param_set)
    return _keys[param_set]


def spki(oid, pk, params=None):
    algo = [DerObjectId(oid)] + ([params] if params is not None else [])
    return DerSequence([DerSequence(algo), DerBitString(pk)]).encode()


class TestExport:
    def test_oids(self):
        assert set(OIDS) == {ps for ps in ParamSet if ps.value.startswith("MLDSA")}
        for param_set, oid in OIDS.items():
            assert Hybrid._sig_configs[param_set].oid == oid

    @pytest.mark.parametrize("param_set", PARAM_SETS)
    def test_public(self, param_set):
        pub_key = get_key(param_set).public_key()
        der = pub_key.export_key()
        assert der == spki(OIDS[param_set], pub_key.pk)
        assert pub_key.export_key(format="DER") == der

        pem = pub_key.export_key(format="PEM")
        assert pem.startswith("-----BEGIN PUBLIC KEY-----\n")
        assert pem.endswith("-----END PUBLIC KEY-----\n")
        assert PEM.decode(pem)[0] == der

    @pytest.mark.parametrize("param_set", PARAM_SETS)
    def test_private(self, param_set):
        key = get_key(param_set)
        der = key.export_key()
        # OneAsymmetricKey version 1, without parameters,
        # with sk as the content of the privateKey OCTET STRING
        assert der == PKCS8.wrap(key.sk, OIDS[param_set], key_params=None)
        assert PKCS8.unwrap(der) == (OIDS[param_set], key.sk, None)

        pem = key.export_key(format="PEM")
        assert pem.startswith("-----BEGIN PRIVATE KEY-----\n")
        assert PEM.decode(pem)[0] == der

    def test_encrypted(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        der = key.export_key(
            passphrase="secret", protection="PBKDF2WithHMAC-SHA512AndAES128-GCM", prot_params=FAST
        )
        assert PKCS8.unwrap(der, "secret") == (OIDS[key.param_set], key.sk, None)

        pem = key.export_key(format="PEM", passphrase="secret", prot_params=FAST)
        assert pem.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")

        der1 = key.export_key(passphrase=b"secret", prot_params=FAST, randfunc=lambda n: b"\x01" * n)
        der2 = key.export_key(passphrase=b"secret", prot_params=FAST, randfunc=lambda n: b"\x01" * n)
        assert der1 == der2

    def test_errors(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        pub_key = key.public_key()

        for kwargs in (
            {"passphrase": "secret"},
            {"protection": "scryptAndAES256-GCM"},
            {"prot_params": FAST},
            {"randfunc": lambda n: b"\x00" * n},
            {"threads": 2},
        ):
            with pytest.raises(ValueError):
                pub_key.export_key(**kwargs)

        with pytest.raises(ValueError):
            key.export_key(format="OpenSSH", passphrase="secret", protection="scryptAndAES256-GCM")
        with pytest.raises(ValueError):
            key.export_key(passphrase="")
        with pytest.raises(ValueError):
            key.export_key(protection="scryptAndAES256-GCM")
        with pytest.raises(ValueError):
            key.export_key(prot_params=FAST)
        with pytest.raises(TypeError):
            key.export_key("DER")


class TestImport:
    @pytest.mark.parametrize("param_set", PARAM_SETS)
    @pytest.mark.parametrize("passphrase", [None, "secret"])
    def test_roundtrip(self, param_set, passphrase):
        key = get_key(param_set)
        kwargs = {"passphrase": passphrase, "prot_params": FAST} if passphrase else {}

        for fmt in ("DER", "PEM"):
            encoded = key.export_key(format=fmt, **kwargs)
            key2 = Hybrid.import_key(encoded, passphrase)
            assert key2 == key
            assert key2.param_set is param_set
            assert key2.sk == key.sk

        der = key.export_key(**kwargs)
        assert Hybrid.import_key(bytearray(der), passphrase) == key
        assert Hybrid.import_key(memoryview(der), passphrase) == key
        pem = key.export_key(format="PEM", **kwargs)
        assert Hybrid.import_key(pem.encode(), passphrase) == key

    @pytest.mark.parametrize("param_set", PARAM_SETS)
    def test_roundtrip_public(self, param_set):
        pub_key = get_key(param_set).public_key()
        for fmt in ("DER", "PEM"):
            key2 = Hybrid.import_key(pub_key.export_key(format=fmt))
            assert key2 == pub_key
            assert not key2.has_private()

    def test_public_key_in_pkcs8(self):
        # OneAsymmetricKey version 2: the public key must match
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        other = get_key(ParamSet.MLDSA87_ED448_SHAKE256)
        oid = OIDS[key.param_set]

        der = PKCS8.wrap(key.sk, oid, key_params=None, public_key=key.pk)
        assert Hybrid.import_key(der) == key
        # One bit flipped (overwriting the last byte would change nothing 1 time in 256)
        der = PKCS8.wrap(key.sk, oid, key_params=None, public_key=key.pk[:-1] + bytes([key.pk[-1] ^ 1]))
        with pytest.raises(ValueError):
            Hybrid.import_key(der)
        der = PKCS8.wrap(key.sk, oid, key_params=None, public_key=other.pk)
        with pytest.raises(ValueError):
            Hybrid.import_key(der)

    def test_params(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        oid = OIDS[key.param_set]

        # NULL is tolerated, other parameters are not
        assert Hybrid.import_key(spki(oid, key.pk, DerNull())) == key.public_key()
        assert Hybrid.import_key(PKCS8.wrap(key.sk, oid, key_params=DerNull())) == key
        with pytest.raises(ValueError):
            Hybrid.import_key(spki(oid, key.pk, DerObjectId("1.2.3")))
        with pytest.raises(ValueError):
            Hybrid.import_key(PKCS8.wrap(key.sk, oid, key_params=DerObjectId("1.2.3")))

    def test_wrong_oid(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)

        # The OID of another composite
        with pytest.raises(ValueError):
            Hybrid.import_key(spki(OIDS[ParamSet.MLDSA65_ED25519_SHA512], key.pk))
        # Two seeds make a valid private key for both: the OID decides which one
        key65 = Hybrid.import_key(PKCS8.wrap(key.sk, OIDS[ParamSet.MLDSA65_ED25519_SHA512], key_params=None))
        assert key65.param_set is ParamSet.MLDSA65_ED25519_SHA512
        assert key65.pk[-32:] == key.pk[-32:]
        assert key65.pk[:-32] != key.pk[:-32]

        # Unsupported composites, and other algorithms
        for oid in UNSUPPORTED_OIDS + ["2.16.840.1.101.3.4.3.17", "1.3.101.112"]:
            with pytest.raises(ValueError):
                Hybrid.import_key(spki(oid, key.pk))
            with pytest.raises(ValueError):
                Hybrid.import_key(PKCS8.wrap(key.sk, oid, key_params=None))

        # An ML-DSA key
        mldsa_key = MLDSA.generate(param_set=MLDSA.ML_DSA_44)
        with pytest.raises(ValueError):
            Hybrid.import_key(mldsa_key.export_key())
        with pytest.raises(ValueError):
            Hybrid.import_key(mldsa_key.public_key().export_key())

    def test_passphrase(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        der = key.export_key(passphrase="secret", prot_params=FAST)

        assert Hybrid.import_key(der, b"secret") == key
        with pytest.raises(PassphraseRequiredError):
            Hybrid.import_key(der)
        with pytest.raises(IncorrectPassphraseError):
            Hybrid.import_key(der, "wrong")

        # The passphrase is ignored for keys in the clear
        assert Hybrid.import_key(key.export_key(), "secret") == key

    def test_pem_labels(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        pub_der = key.public_key().export_key()
        priv_der = key.export_key()

        assert Hybrid.import_key(PEM.encode(pub_der, "PUBLIC KEY")) == key.public_key()
        for label in ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "CERTIFICATE", "RSA PUBLIC KEY"):
            with pytest.raises(ValueError):
                Hybrid.import_key(PEM.encode(pub_der, label))
        with pytest.raises(ValueError):
            Hybrid.import_key(PEM.encode(priv_der, "PUBLIC KEY"))

    def test_garbage(self):
        for encoded in (
            b"",
            b"\x30\x00",
            b"\x30\x03\x02\x01\x00",
            "-----BEGIN PUBLIC KEY-----",
            b"\xff" * 10,
        ):
            with pytest.raises(ValueError):
                Hybrid.import_key(encoded)


def _load_vectors():
    try:
        if not test_vectors_available:
            raise FileNotFoundError
        init_dir = os.path.dirname(pycryptodome_test_vectors.__file__)
        with open(os.path.join(init_dir, "PublicKey", "Hybrid", "rfc10073-testvectors.json")) as file_in:
            vectors = json.load(file_in)
    except FileNotFoundError:
        warn_skipped_tests("Skipping the test vectors of RFC 10073")
        return None, [
            pytest.param(
                None, id="missing", marks=pytest.mark.skip(reason="Missing rfc10073-testvectors.json")
            )
        ]

    return vectors, [
        pytest.param(
            {k: (v if k == "tcId" else base64.b64decode(v)) for k, v in test.items()}, id=test["tcId"]
        )
        for test in vectors["tests"]
        # The tests of plain ML-DSA are for debugging
        if not test["tcId"].startswith("id-ML-DSA-")
    ]


_vectors, _tests = _load_vectors()


class TestRFC10073Vectors:
    """The test vectors of RFC 10073 (Appendix E)"""

    @pytest.mark.parametrize("test", _tests)
    def test_vector(self, test):
        m = base64.b64decode(_vectors["m"])
        ctx = base64.b64decode(_vectors["ctx"])

        name = test["tcId"][len("id-") :]
        if "brainpool" in name:
            # Not supported
            with pytest.raises(ValueError):
                Hybrid.import_key(test["sk_pkcs8"])
            with pytest.raises(ValueError):
                Hybrid.import_key(test["x5c"])
            return
        param_set = ParamSet(name)

        # The keys
        pub_key = Hybrid.construct(param_set=param_set, pk=test["pk"])
        key = Hybrid.construct(param_set=param_set, sk=test["sk"])
        assert key.pk == test["pk"]
        assert key.public_key() == pub_key

        key2 = Hybrid.import_key(test["sk_pkcs8"])
        assert key2 == key
        assert key2.param_set is param_set
        assert key.export_key() == test["sk_pkcs8"]

        assert Hybrid.import_key(test["x5c"]) == pub_key
        assert pub_key.export_key() == _extract_subject_public_key_info(test["x5c"])

        # The signatures
        composite.new(pub_key, "rfc10073").verify(m, test["s"])
        composite.new(pub_key, "rfc10073", context=ctx).verify(m, test["sWithContext"])
        with pytest.raises(ValueError):
            composite.new(pub_key, "rfc10073").verify(m, test["sWithContext"])
        with pytest.raises(ValueError):
            composite.new(pub_key, "rfc10073", context=ctx).verify(m, test["s"])
        with pytest.raises(ValueError):
            composite.new(pub_key, "rfc10073").verify(m + b"\x00", test["s"])

        signature = composite.new(key, "rfc10073", context=ctx).sign(m)
        composite.new(pub_key, "rfc10073", context=ctx).verify(m, signature)

        # The ML-DSA signatures of the vectors are randomized, but RSASSA-PKCS1-v1_5
        # and EdDSA are deterministic: our traditional signature must be the same
        if "-PKCS15-" in name or "-Ed" in name:
            sig_len_pq = MLDSA._sizes[Hybrid._sig_configs[param_set].pq].sig_len
            for context, expected in ((b"", test["s"]), (ctx, test["sWithContext"])):
                signature = composite.new(key, "rfc10073", context=context).sign(m)
                assert signature[sig_len_pq:] == expected[sig_len_pq:]

    @pytest.mark.parametrize("test", _tests)
    def test_certificate(self, test):
        """The certificates are self-signed with the composite signature"""

        if "brainpool" in test["tcId"]:
            return
        cert = DerSequence().decode(test["x5c"], nr_elements=3)
        tbs_certificate, signature_algorithm, signature_value = cert[0], cert[1], cert[2]
        oid = DerObjectId().decode(DerSequence().decode(signature_algorithm)[0]).value
        param_set = ParamSet(test["tcId"][len("id-") :])
        assert oid == OIDS[param_set]

        pub_key = Hybrid.import_key(test["x5c"])
        signature = DerBitString().decode(signature_value).value
        composite.new(pub_key, "rfc10073").verify(tbs_certificate, signature)


# The artifacts of other implementations (IETF Hackathon), see README.txt
HACKATHON_PROVIDERS = ("bc", "openssl", "cryptonext")
ENTRUST_PKIHUB_ECDSA = [ps for ps in OIDS if ps.value.split("-")[1] == "ECDSA"]


def _hackathon_file(name):
    if not test_vectors_available:
        return None
    path = os.path.join(
        os.path.dirname(pycryptodome_test_vectors.__file__), "PublicKey", "Hybrid", "hackathon", name
    )
    if not os.path.exists(path):
        return None
    with open(path, "rb") as file_in:
        return file_in.read()


def _hackathon_or_skip(name):
    data = _hackathon_file(name)
    if data is None:
        warn_skipped_tests("Skipping the IETF Hackathon artifacts of RFC 10073")
        pytest.skip("Missing hackathon/" + name)
    return data


class TestHackathonArtifacts:
    """Certificates and private keys made by other implementations"""

    @pytest.mark.parametrize("provider", HACKATHON_PROVIDERS)
    @pytest.mark.parametrize("param_set", list(OIDS), ids=lambda ps: ps.value)
    def test_artifacts(self, provider, param_set):
        cert_der = _hackathon_or_skip("%s_%s_ta.der" % (provider, param_set.value))
        priv_der = _hackathon_or_skip("%s_%s_priv.der" % (provider, param_set.value))

        # The certificate is self-signed with the composite signature
        pub_key = Hybrid.import_key(cert_der)
        assert pub_key.param_set is param_set
        cert = DerSequence().decode(cert_der, nr_elements=3)
        signature = DerBitString().decode(cert[2]).value
        composite.new(pub_key, "rfc10073").verify(cert[0], signature)

        # The private key matches the certificate, and our encoding is the same
        key = Hybrid.import_key(priv_der)
        assert key.param_set is param_set
        assert key.public_key() == pub_key
        assert key.export_key() == priv_der

        signature = composite.new(key, "rfc10073").sign(b"message")
        composite.new(pub_key, "rfc10073").verify(b"message", signature)

    @pytest.mark.parametrize("param_set", ENTRUST_PKIHUB_ECDSA, ids=lambda ps: ps.value)
    def test_ecdsa_with_public_key(self, param_set):
        """An ECPrivateKey with the publicKey field is not valid (RFC 10073, Section 4.2)"""

        priv_der = _hackathon_or_skip("entrust-pkihub_%s_priv.der" % param_set.value)
        with pytest.raises(ValueError, match="canonical"):
            Hybrid.import_key(priv_der)


def load_openssh_file(file_name):
    try:
        if not test_vectors_available:
            raise FileNotFoundError
        init_dir = os.path.dirname(pycryptodome_test_vectors.__file__)
        with open(os.path.join(init_dir, "PublicKey", "Hybrid", file_name), "rb") as file_in:
            return file_in.read()
    except FileNotFoundError:
        warn_skipped_tests("Skipping the OpenSSH keys of type ssh-mldsa44-ed25519 (%s)" % file_name)
        pytest.skip("Missing %s" % file_name)


def ssh_string(data):
    return struct.pack(">I", len(data)) + data


def openssh_public_line(key_type, fields, comment=b""):
    blob = b"".join(ssh_string(x) for x in [key_type] + fields)
    return key_type + b" " + base64.b64encode(blob) + (b" " + comment if comment else b"")


def openssh_private_key(key_type, fields, comment=b"comment", padding=None, public=None):
    """An unencrypted openssh-key-v1 private key (PROTOCOL.key).
    ``public`` is the blob of the public key outside of the private section,
    if it is not the one that matches ``fields``"""

    private = struct.pack(">II", 7, 7) + b"".join(ssh_string(x) for x in [key_type] + fields + [comment])
    if padding is None:
        padding = bytes(range(1, 1 + (-len(private) % 8)))
    if public is None:
        public = ssh_string(key_type) + ssh_string(fields[0])
    blob = (
        b"openssh-key-v1\x00"
        + ssh_string(b"none")
        + ssh_string(b"none")
        + ssh_string(b"")
        + struct.pack(">I", 1)
        + ssh_string(public)
        + ssh_string(private + padding)
    )
    return PEM.encode(blob, "OPENSSH PRIVATE KEY")


SSH_TYPE = b"ssh-mldsa44-ed25519"


class TestOpenSSH:
    """The keys of type ssh-mldsa44-ed25519 (draft-ietf-sshm-composite-sigs)"""

    def test_openssh_files(self):
        """Keys generated by ssh-keygen (from the unit tests of OpenSSH)"""

        priv = Hybrid.import_key(load_openssh_file("openssh_mldsa44_ed25519_1"))
        assert priv.param_set is ParamSet.MLDSA44_ED25519_SHA512
        assert priv.has_private()

        pub_line = load_openssh_file("openssh_mldsa44_ed25519_1.pub")
        pub = Hybrid.import_key(pub_line)
        assert pub == priv.public_key()
        assert Hybrid.import_key(pub_line.decode()) == pub

        # The same line (but the comment)
        exported = pub.export_key(format="OpenSSH")
        assert exported.endswith("\n")
        assert exported.split() == pub_line.decode().split()[:2]

        # The same fingerprint
        blob = base64.b64decode(exported.split()[1])
        fingerprint = "SHA256:" + base64.b64encode(SHA256.new(blob).digest()).decode().rstrip("=")
        assert fingerprint == load_openssh_file("openssh_mldsa44_ed25519_1.fp").decode().strip()

        # Only the public key in the certificate is used
        cert = load_openssh_file("openssh_mldsa44_ed25519_1-cert.pub")
        assert cert.startswith(b"ssh-mldsa44-ed25519-cert ")
        assert Hybrid.import_key(cert) == pub
        assert Hybrid.import_key(cert.decode()) == pub

        # The same key, encrypted (aes256-ctr with bcrypt)
        encrypted = load_openssh_file("openssh_mldsa44_ed25519_1_pw")
        assert Hybrid.import_key(encrypted, "mekmitasdigoat") == priv
        assert Hybrid.import_key(encrypted.decode(), b"mekmitasdigoat") == priv
        with pytest.raises(PassphraseRequiredError):
            Hybrid.import_key(encrypted)
        with pytest.raises(IncorrectPassphraseError):
            Hybrid.import_key(encrypted, "wrong")
        with pytest.raises(ValueError):
            Hybrid.import_key(encrypted, "mekmitasdigoat", max_iteration_count=10)

        # The raw keys are the ones of RFC 10073: the key can be exported as PKCS#8
        assert Hybrid.import_key(priv.export_key()) == priv
        signature = composite.new(priv, "rfc10073").sign(b"message")
        composite.new(pub, "rfc10073").verify(b"message", signature)

    def test_sshsig(self):
        """A signature by ssh-keygen -Y sign is a composite signature with an empty context"""

        pub = Hybrid.import_key(load_openssh_file("openssh_sshsig_mldsa44_ed25519.pub"))
        armored = load_openssh_file("openssh_sshsig_mldsa44_ed25519.sig").decode().splitlines()
        assert armored[0] == "-----BEGIN SSH SIGNATURE-----"
        data = base64.b64decode("".join(armored[1:-1]))

        # SSHSIG (PROTOCOL.sshsig in OpenSSH)
        assert data[:10] == b"SSHSIG\x00\x00\x00\x01"
        fields = []
        data = data[10:]
        while data:
            length = struct.unpack(">I", data[:4])[0]
            fields.append(data[4 : 4 + length])
            data = data[4 + length :]
        pk_blob, namespace, reserved, hash_alg, sig_blob = fields
        assert Hybrid.import_key(openssh_public_line(SSH_TYPE, [pk_blob[4 + len(SSH_TYPE) + 4 :]])) == pub
        assert (namespace, hash_alg) == (b"unittest", b"sha512")
        sig_type, signature = sig_blob[4 : 4 + len(SSH_TYPE)], sig_blob[4 + len(SSH_TYPE) + 4 :]
        assert sig_type == SSH_TYPE

        message = b"This is a test, this is only a test"
        signed_data = (
            b"SSHSIG"
            + ssh_string(namespace)
            + ssh_string(reserved)
            + ssh_string(hash_alg)
            + ssh_string(SHA512.new(message).digest())
        )
        composite.new(pub, "rfc10073").verify(signed_data, signature)
        with pytest.raises(ValueError):
            composite.new(pub, "rfc10073", context=b"x").verify(signed_data, signature)

    def test_roundtrip(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        pub = key.public_key()

        line = pub.export_key(format="OpenSSH")
        assert isinstance(line, str)
        assert line == openssh_public_line(SSH_TYPE, [key.pk]).decode() + "\n"
        assert Hybrid.import_key(line) == pub
        assert Hybrid.import_key(line.encode()) == pub
        assert Hybrid.import_key(line.rstrip("\n") + " user@host") == pub
        assert Hybrid.import_key(line.rstrip("\n") + "\r\n") == pub

        private = openssh_private_key(SSH_TYPE, [key.pk, key.sk])
        assert Hybrid.import_key(private) == key
        assert Hybrid.import_key(private.encode()) == key

    def test_export_errors(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)

        # No other parameter sets
        for param_set in (ParamSet.MLDSA65_ED25519_SHA512, ParamSet.MLDSA87_ECDSA_P521_SHA512):
            with pytest.raises(ValueError):
                get_key(param_set).public_key().export_key(format="OpenSSH")
        with pytest.raises(ValueError):
            Hybrid.generate(param_set=ParamSet.MLKEM768_X25519).public_key().export_key(format="OpenSSH")
        with pytest.raises(ValueError):
            key.public_key().export_key(format="OpenSSH", passphrase="secret")

    def test_import_errors(self):
        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        other = get_key(ParamSet.MLDSA87_ED448_SHAKE256)

        bad_lines = [
            # Another type in the data, too much or too little data
            SSH_TYPE + b" " + openssh_public_line(b"ssh-ed25519", [key.pk]).split(b" ")[1],
            SSH_TYPE + b" " + base64.b64encode(ssh_string(SSH_TYPE) + ssh_string(key.pk) + ssh_string(b"x")),
            SSH_TYPE + b" " + base64.b64encode(ssh_string(SSH_TYPE) + ssh_string(key.pk)[:-1]),
            openssh_public_line(SSH_TYPE, [key.pk[:-1]]),
            openssh_public_line(SSH_TYPE, [key.pk + b"\x00"]),
            openssh_public_line(SSH_TYPE, [other.pk]),
            SSH_TYPE,
            SSH_TYPE + b" !!!",
            openssh_public_line(SSH_TYPE, [key.pk]) + b"\n" + openssh_public_line(SSH_TYPE, [key.pk]),
            # Types that are not supported
            openssh_public_line(b"ssh-mldsa87-p384", [key.pk]),
            openssh_public_line(b"ssh-ed25519", [key.pk[-32:]]),
            openssh_public_line(b"ssh-mldsa87-p384-cert", [b"nonce", key.pk]),
            openssh_public_line(b"ssh-ed25519-cert-v01@openssh.com", [b"nonce", key.pk[-32:]]),
        ]
        for line in bad_lines:
            with pytest.raises(ValueError):
                Hybrid.import_key(line)

        bad_private = [
            openssh_private_key(SSH_TYPE, [key.pk, key.sk], padding=b"\x01\x02\x04"),
            openssh_private_key(SSH_TYPE, [other.pk, key.sk]),
            openssh_private_key(SSH_TYPE, [key.pk, key.sk[:-1]]),
            openssh_private_key(b"ssh-mldsa87-p384", [key.pk, key.sk]),
            openssh_private_key(b"ssh-ed25519", [key.pk[-32:], key.sk[32:] + key.pk[-32:]]),
        ]
        for private in bad_private:
            with pytest.raises(ValueError):
                Hybrid.import_key(private)

    def test_import_other_public_key(self):
        """The public key outside of the private section must match the private key"""

        key = get_key(ParamSet.MLDSA44_ED25519_SHA512)
        other = Hybrid.generate(param_set=ParamSet.MLDSA44_ED25519_SHA512)
        blob = ssh_string(SSH_TYPE) + ssh_string(key.pk)
        assert Hybrid.import_key(openssh_private_key(SSH_TYPE, [key.pk, key.sk], public=blob)) == key

        for public, error in (
            (ssh_string(SSH_TYPE) + ssh_string(other.pk), "The private and the public keys do not match"),
            (ssh_string(b"ssh-ed25519") + ssh_string(key.pk[-32:]), "Wrong key type"),
            (b"", "Truncated"),
            (blob[:-1], "Truncated"),
            (blob + ssh_string(b""), "Too much data"),
        ):
            with pytest.raises(ValueError, match=error):
                Hybrid.import_key(openssh_private_key(SSH_TYPE, [key.pk, key.sk], public=public))
