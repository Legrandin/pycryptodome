"""Tests of the declarations precompiled for cffi (Crypto.Util._raw_api_ffi)"""

from Crypto.Util._raw_api_ffi_build import collect_cdecls, precompiled_cdecls


def test_up_to_date():
    """The precompiled declarations are those in the source code: otherwise, cffi parses
    the new ones at runtime, with pycparser, which makes every import much slower"""

    cdecls = collect_cdecls()
    precompiled = precompiled_cdecls()
    missing = cdecls - precompiled
    unused = precompiled - cdecls
    assert not missing and not unused, (
        "%d declarations are not precompiled and %d are no longer used: "
        "run 'PYTHONPATH=lib python -m Crypto.Util._raw_api_ffi_build'" % (len(missing), len(unused))
    )
