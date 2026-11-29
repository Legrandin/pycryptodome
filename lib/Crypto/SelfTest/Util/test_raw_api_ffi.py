"""Tests of the declarations precompiled for cffi (Crypto.Util._raw_api_ffi)"""

from Crypto.Util._raw_api import _cdecl_digest
from Crypto.Util._raw_api_ffi_build import collect_cdecls, precompiled_digests


def test_up_to_date():
    """The precompiled declarations are those in the source code: otherwise, cffi parses
    the new ones at runtime, with pycparser, which makes every import much slower"""

    cdecls = {_cdecl_digest(cdecl): cdecl for cdecl in collect_cdecls()}
    precompiled = precompiled_digests()
    missing = [cdecl for digest, cdecl in cdecls.items() if digest not in precompiled]
    unused = precompiled - cdecls.keys()
    assert not missing and not unused, (
        "%d declarations are not precompiled (%s) and %d are no longer used: "
        "run 'PYTHONPATH=lib python -m Crypto.Util._raw_api_ffi_build'"
        % (len(missing), ", ".join(repr(cdecl.strip()[:40] + "...") for cdecl in missing), len(unused))
    )
