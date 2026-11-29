"""Tests that the common modules do not import slow modules that they do not need.

They are checked in a new interpreter, with each backend.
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

# With ctypes, only needed to load a library by its bare name,
# which the modules of this package never do
SLOW = ["ctypes.util", "platform", "subprocess"]

# With cffi, only needed for the declarations that are not precompiled
# (see Crypto.Util._raw_api_ffi_build)
SLOW_CFFI = ["cffi", "pycparser"]

# PyPy always uses cffi (its ctypes has no pythonapi)
BACKENDS = [] if "__pypy__" in sys.builtin_module_names else ["ctypes"]
try:
    import _cffi_backend  # noqa: F401

    BACKENDS.append("cffi")
except ImportError:
    pass


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("module", MODULES)
def test_no_slow_imports(module, backend):
    root = os.path.dirname(os.path.dirname(os.path.abspath(Crypto.__file__)))
    slow = SLOW + SLOW_CFFI
    code = (
        "import sys\n"
        + ("sys.modules['_cffi_backend'] = None\n" if backend == "ctypes" else "")
        + f"sys.path.insert(0, {root!r})\n"
        f"import {module}\n"
        "from Crypto.Util._raw_api import backend\n"
        f"assert backend == {backend!r}, backend\n"
        f"print(' '.join(m for m in {slow!r} if m in sys.modules))\n"
    )
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
    assert result.stdout.split() == []
