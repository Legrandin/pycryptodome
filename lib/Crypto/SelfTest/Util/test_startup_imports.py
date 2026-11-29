"""Tests that the common modules do not import slow standard modules that they do not need.

They are checked in a new interpreter, with the ctypes backend: with cffi,
pycparser imports them anyway.
"""

import os
import subprocess
import sys

import pytest

import Crypto

MODULES = [
    "Crypto.Cipher.AES",
    "Crypto.Cipher.ChaCha20_Poly1305",
    "Crypto.Hash.SHA256",
    "Crypto.IO.PKCS8",
    "Crypto.Protocol.HPKE",
    "Crypto.Protocol.KDF",
    "Crypto.PublicKey.ECC",
    "Crypto.PublicKey.RSA",
    "Crypto.Signature.DSS",
    "Crypto.Signature.eddsa",
    "Crypto.Signature.pss",
]

# Only needed to load a library by its bare name, which the modules of this package never do
SLOW = ["ctypes.util", "platform", "subprocess"]


@pytest.mark.parametrize("module", MODULES)
def test_no_slow_imports(module):
    root = os.path.dirname(os.path.dirname(os.path.abspath(Crypto.__file__)))
    code = (
        "import sys\n"
        "sys.modules['cffi'] = None\n"  # the ctypes backend
        f"sys.path.insert(0, {root!r})\n"
        f"import {module}\n"
        f"print(' '.join(m for m in {SLOW!r} if m in sys.modules))\n"
    )
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
    assert result.stdout.split() == []
