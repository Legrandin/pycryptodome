"""Tests of the lazy imports (``__lazy_modules__``, PEP 810), on Python 3.15+.

Each module, imported alone in a new interpreter, must not load the modules
that it only needs for some functions: the lazy import is silently lost if
the name is used at import time (for instance, in a table or a class body).
"""

import os
import subprocess
import sys

import pytest

import Crypto

pytestmark = pytest.mark.skipif(sys.version_info < (3, 15), reason="lazy imports need Python 3.15+")

# The module to import, and the modules that it must not load
CASES = {
    "Crypto.Protocol.KDF": ["Crypto.Protocol._argon2", "Crypto.Hash.HMAC"],
    "Crypto.IO.PEM": ["Crypto.Cipher.AES", "Crypto.Cipher.DES3", "Crypto.Hash.MD5", "Crypto.Protocol.KDF"],
    "Crypto.IO.PKCS8": ["Crypto.IO._PBES", "Crypto.Cipher.AES"],
    "Crypto.PublicKey.ECC": ["Crypto.Hash.SHA512", "Crypto.Hash.SHAKE256"],
    "Crypto.PublicKey.DSA": ["Crypto.IO.PEM", "Crypto.IO.PKCS8", "Crypto.Hash.SHA256"],
    "Crypto.Signature.eddsa": ["Crypto.Hash.SHA512", "Crypto.Hash.SHAKE256"],
    "Crypto.Signature.DSS": ["Crypto.PublicKey.DSA", "Crypto.Hash.HMAC"],
    "Crypto.Protocol.HPKE": ["Crypto.Cipher.AES", "Crypto.Cipher.ChaCha20_Poly1305"],
}


@pytest.mark.parametrize("module", sorted(CASES))
def test_not_loaded(module):
    root = os.path.dirname(os.path.dirname(os.path.abspath(Crypto.__file__)))
    code = (
        "import sys\n"
        f"sys.path.insert(0, {root!r})\n"
        f"import {module}\n"
        f"print(' '.join(m for m in {CASES[module]!r} if m in sys.modules))\n"
    )
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
    assert result.stdout.split() == []
