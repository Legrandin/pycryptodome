# SPDX-FileCopyrightText: 2026 Legrandin <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Self-test suite for Crypto.Util._raw_api"""

import _thread
import gc
import os
import subprocess
import sys
import threading

import pytest

import Crypto
from Crypto.Hash import SHA3_256, keccak
from Crypto.Util import _raw_api
from Crypto.Util.strxor import strxor


class TestLoadLib:
    def test_same_declarations_twice(self):
        # The second load must not declare the functions again
        lib1 = _raw_api.load_pycryptodome_raw_lib("Crypto.Hash._keccak", keccak._keccak_cdecl)
        lib2 = _raw_api.load_pycryptodome_raw_lib("Crypto.Hash._keccak", keccak._keccak_cdecl)
        assert lib1 is not None and lib2 is not None

    @pytest.mark.skipif(_raw_api.backend != "cffi", reason="Only cffi keeps track of declarations")
    def test_same_declarations_from_threads(self):
        """Several threads load libraries with the same, new declarations.
        Without a lock, two of them may both pass them to ffi.cdef(),
        and the second call fails."""

        def worker(barrier, cdecl, errors):
            barrier.wait()
            try:
                _raw_api.load_pycryptodome_raw_lib("Crypto.Hash._keccak", cdecl)
            except Exception as e:
                errors.append(e)

        n_threads = 8
        old_interval = sys.getswitchinterval()
        # Switch threads as often as possible, to make the race likely
        sys.setswitchinterval(1e-6)
        try:
            for trial in range(30):
                # Declarations seen for the first time (the functions are never called)
                cdecl = "".join("int not_called_%d_%d(void);" % (trial, i) for i in range(50))
                barrier = threading.Barrier(n_threads)
                errors = []
                threads = [
                    threading.Thread(target=worker, args=(barrier, cdecl, errors)) for _ in range(n_threads)
                ]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                assert errors == []
        finally:
            sys.setswitchinterval(old_interval)


@pytest.mark.skipif(_raw_api.backend != "cffi", reason="Only cffi has precompiled declarations")
class TestPrecompiled:
    def test_not_precompiled(self):
        """Declarations that are not precompiled are parsed at runtime,
        and their functions accept the pointers of the precompiled ffi"""

        cdecl = "void strxor(const uint8_t *in1, const uint8_t *in2, uint8_t *out, size_t len);"
        assert _raw_api._cdecl_digest(cdecl) not in _raw_api._precompiled_digests
        lib = _raw_api.load_pycryptodome_raw_lib("Crypto.Util._strxor", cdecl)
        out = _raw_api.create_string_buffer(3)
        lib.strxor(_raw_api.c_uint8_ptr(b"abc"), _raw_api.c_uint8_ptr(b"   "), out, _raw_api.c_size_t(3))
        assert _raw_api.get_raw_buffer(out) == b"ABC"
        assert _raw_api._inline_ffi is not None

    def test_without_precompiled(self):
        """A cffi that cannot load the precompiled declarations parses them all at runtime
        (which needs the cffi package)"""

        code = (
            "import sys\n"
            "sys.modules['Crypto.Util._raw_api_ffi'] = None\n"
            "from Crypto.Util import _raw_api\n"
            "from Crypto.Cipher import AES\n"
            "from Crypto.Hash import SHA256\n"
            "assert _raw_api.backend == 'cffi' and _raw_api.ffi is _raw_api._inline_ffi\n"
            "assert AES.new(bytes(16), AES.MODE_ECB).encrypt(bytes(16)).hex() == '66e94bd4ef8a2c3b884cfa59ca342b2e'\n"
            "assert SHA256.new(b'abc').hexdigest().startswith('ba7816bf')\n"
            "print('cffi' in sys.modules)\n"
        )
        assert _run(code).split() == ["True"]

    def test_objects_alive_at_exit(self):
        """Native objects still alive late in the shutdown (here, through a function
        kept on sys) are freed after the module globals are cleared: the libraries
        must still be loaded then (GH#1018). An AES cipher in ECB mode needs two
        of them: the mode destroys the state of the block cipher too."""

        code = (
            "import sys\n"
            "from Crypto.Util import _raw_api\n"
            "from Crypto.Cipher import AES\n"
            "from Crypto.Hash import SHA256\n"
            "from Crypto.PublicKey import ECC\n"
            "assert _raw_api.ffi is not _raw_api._inline_ffi\n"
            "objects = [AES.new(bytes(16), AES.MODE_ECB), SHA256.new(), ECC.generate(curve='p256')]\n"
            "sys.keep = lambda: objects\n"
            "print('done')\n"
        )
        assert _run(code).split() == ["done"]

    @pytest.mark.parametrize("precompiled", [True, False])
    def test_optimize_2(self, precompiled):
        """With -OO, pycparser (before version 3.0) cannot parse declarations:
        cffi is only used if they are all precompiled (except on PyPy)"""

        if not precompiled and _raw_api._is_pypy:
            try:
                _run("import cffi\ncffi.FFI().cdef('int f(int);')", "-OO")
            except AssertionError:
                pytest.skip("Before PyPy 8.0, its pycparser fails with -OO, and PyPy cannot use ctypes")

        code = (
            "import sys\n"
            + ("" if precompiled else "sys.modules['Crypto.Util._raw_api_ffi'] = None\n")
            + "from Crypto.Util import _raw_api\n"
            "from Crypto.Hash import SHA256\n"
            "assert SHA256.new(b'abc').hexdigest().startswith('ba7816bf')\n"
            "print(_raw_api.backend)\n"
        )
        expected = "cffi" if precompiled or _raw_api._is_pypy else "ctypes"
        assert _run(code, "-OO").split() == [expected]


def _run(code, *options):
    """Run the code in a new interpreter, and return what it prints"""

    root = os.path.dirname(os.path.dirname(os.path.abspath(Crypto.__file__)))
    env = dict(os.environ, PYTHONPATH=root)
    result = subprocess.run([sys.executable, *options, "-c", code], capture_output=True, text=True, env=env)
    assert result.returncode == 0, result.stderr
    return result.stdout


def _not_locked(buffer_type):
    """Skip a test if this interpreter cannot lock buffers of that type
    while C code uses them (PyPy 7.3: none, PyPy 8.0: only bytearray)"""

    locked = not _raw_api._is_pypy or buffer_type in _raw_api._pypy_locked_types
    return pytest.mark.skipif(not locked, reason="This PyPy cannot lock a %s" % buffer_type.__name__)


class TestUint8Ptr:
    """While the C code runs, the GIL is released: another thread must not
    be able to resize or free a buffer that the C code is using.
    So, c_uint8_ptr() must hold the buffer for as long as its result lives."""

    @_not_locked(bytearray)
    def test_bytearray_held(self):
        data = bytearray(b"abc")
        ptr = _raw_api.c_uint8_ptr(data)
        with pytest.raises(BufferError):
            data.extend(b"d")
        del ptr
        gc.collect()
        data.extend(b"d")

    @_not_locked(memoryview)
    @pytest.mark.parametrize("data", [bytearray(b"abc"), b"abc"], ids=["writable", "read-only"])
    def test_memoryview_held(self, data):
        mv = memoryview(data)
        ptr = _raw_api.c_uint8_ptr(mv)
        with pytest.raises(BufferError):
            mv.release()
        del ptr
        gc.collect()
        mv.release()

    @pytest.mark.parametrize(
        "data",
        [
            b"",
            bytearray(),
            b"abc",
            bytearray(b"abc"),
            memoryview(b"xabcx")[1:4],
            memoryview(bytearray(b"abc")),
        ],
        ids=["bytes0", "bytearray0", "bytes", "bytearray", "memoryview-ro", "memoryview-rw"],
    )
    def test_content(self, data):
        assert SHA3_256.new(data).digest() == SHA3_256.new(bytes(data)).digest()

    @_not_locked(bytearray)
    def test_resize_from_other_thread(self):
        """Resize a bytearray while another thread hashes it in C."""

        data = bytearray(32 << 20)
        digest_long = SHA3_256.new(bytes(data)).digest()
        digest_short = SHA3_256.new(bytes(16)).digest()
        started = threading.Event()
        result = []

        def hasher():
            started.set()
            result.append(SHA3_256.new(data).digest())

        t = threading.Thread(target=hasher)
        t.start()
        started.wait()
        try:
            # Most likely, the C code is running now. Without the fix,
            # this would free the memory it reads (crash or wrong digest).
            del data[16:]
            resized = True
        except BufferError:
            resized = False
        t.join()

        if resized:
            # Only possible before or after the C code ran
            assert result[0] in (digest_long, digest_short)
        else:
            assert result == [digest_long]

    def test_shrink_after_len(self):
        """Another thread shrinks a bytearray right after its length is read,
        but before its buffer is held (likely on free-threaded builds)"""

        class ShrinkingBytearray(bytearray):
            def __len__(self):
                length = super().__len__()
                if length > 16:
                    del self[16:]
                return length

        data = ShrinkingBytearray(b"x" * 1024)
        ptr, length = _raw_api.c_uint8_ptr_len(data)
        assert length in (1024, 16)
        assert bytes(ptr) == b"x" * length


class _OtherThread:
    """A second thread, alive for the duration of the with block"""

    def __enter__(self):
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._stop.wait)
        self._thread.start()

    def __exit__(self, *args):
        self._stop.set()
        self._thread.join()


@pytest.mark.skipif(_raw_api.backend != "cffi", reason="PyPy always uses cffi")
class TestPyPyCopies:
    """On PyPy, C code gets a private copy of the buffers that PyPy cannot
    lock, but only if another thread exists (see _raw_api._must_copy).
    On CPython, these tests pretend to be on a PyPy that cannot lock anything."""

    @pytest.fixture(autouse=True)
    def pypy_without_locks(self, monkeypatch):
        if not _raw_api._is_pypy:
            monkeypatch.setattr(_raw_api, "_is_pypy", True)
            monkeypatch.setattr(_raw_api, "_pypy_locked_types", ())

    @pytest.mark.parametrize(
        "data", [bytearray(b"abc"), memoryview(bytearray(b"abc"))], ids=["bytearray", "memoryview"]
    )
    def test_input(self, data):
        locked = isinstance(data, _raw_api._pypy_locked_types)
        # One thread: no copy (unless a thread from another test is still alive)
        if _thread._count() == 0:
            assert not isinstance(_raw_api.c_uint8_ptr(data), bytes)
        # Another thread: a private copy, unless this PyPy can lock data
        with _OtherThread():
            ptr = _raw_api.c_uint8_ptr(data)
            assert isinstance(ptr, bytes) != locked
            if isinstance(ptr, bytes):
                assert ptr == b"abc"

    @pytest.mark.parametrize("threads", [1, 2], ids=["one thread", "two threads"])
    def test_output(self, threads):
        # A C function writes into the buffer (strxor), with or without a copy
        out = bytearray(3)
        if threads == 2:
            with _OtherThread():
                strxor(b"abc", b"\x01\x01\x01", output=out)
        else:
            strxor(b"abc", b"\x01\x01\x01", output=out)
        assert out == b"`cb"

    def test_bytes_never_copied(self):
        data = b"abc"
        with _OtherThread():
            assert _raw_api.c_uint8_ptr(data) is data


@pytest.mark.skipif(not _raw_api._is_pypy, reason="PyPy only")
def test_pypy_locked_types():
    """The probe matches what this PyPy really does"""
    data = bytearray(1)
    ptr = _raw_api.ffi.from_buffer("uint8_t[]", data)
    try:
        data.append(0)
        resizable = True
    except BufferError:
        resizable = False
    del ptr
    assert (bytearray in _raw_api._pypy_locked_types) == (not resizable)


class _LyingBytearray(bytearray):
    """A bytearray that claims to be 'extra' bytes longer than it is, like
    a bytearray that another thread shrinks right after its length is read"""

    def __init__(self, data, extra):
        super().__init__(data)
        self.extra = extra

    def __len__(self):
        return super().__len__() + self.extra


class TestLengthsFromHeldBuffer:
    """C code must get the length of the buffer it actually uses,
    never one read separately through len()"""

    def test_hash_input(self):
        data = _LyingBytearray(b"abc", 64)
        try:
            digest = SHA3_256.new(data).digest()
        except ValueError:
            return
        assert digest == SHA3_256.new(b"abc").digest()

    def test_cipher_input(self):
        from Crypto.Cipher import AES

        data = _LyingBytearray(16, 64)
        try:
            ct = AES.new(b"k" * 16, AES.MODE_ECB).encrypt(data)
        except ValueError:
            return
        assert ct == AES.new(b"k" * 16, AES.MODE_ECB).encrypt(bytes(16))

    @pytest.mark.parametrize("mode", ["ECB", "CBC", "CTR", "CFB", "OFB"])
    def test_cipher_output(self, mode):
        from Crypto.Cipher import AES

        kwargs = {"ECB": {}, "CTR": {"nonce": bytes(8)}}.get(mode, {"iv": bytes(16)})
        cipher = AES.new(b"k" * 16, getattr(AES, "MODE_" + mode), **kwargs)
        out = _LyingBytearray(0, 32)  # 0 bytes, but len() says 32
        with pytest.raises(ValueError):
            cipher.encrypt(bytes(32), output=out)

    def test_stream_cipher_output(self):
        from Crypto.Cipher import ChaCha20, Salsa20

        for cipher in (
            ChaCha20.new(key=bytes(32), nonce=bytes(8)),
            Salsa20.new(key=bytes(32), nonce=bytes(8)),
        ):
            with pytest.raises(ValueError):
                cipher.encrypt(bytes(64), output=_LyingBytearray(0, 64))

    def test_strxor(self):
        from Crypto.Util.strxor import strxor, strxor_c

        with pytest.raises(ValueError):
            strxor(bytes(64), _LyingBytearray(0, 64))
        with pytest.raises(ValueError):
            strxor(bytes(64), bytes(64), output=_LyingBytearray(0, 64))
        with pytest.raises(ValueError):
            strxor_c(bytes(64), 1, output=_LyingBytearray(0, 64))

    def test_ocb(self):
        from Crypto.Cipher import AES

        cipher = AES.new(b"k" * 16, AES.MODE_OCB, nonce=bytes(15))
        try:
            cipher.update(_LyingBytearray(0, 64))
        except ValueError:
            pass
        cipher = AES.new(b"k" * 16, AES.MODE_OCB, nonce=bytes(15))
        try:
            ct = cipher.encrypt(_LyingBytearray(0, 64))
        except ValueError:
            return
        assert ct == b""


def _new_ciphers():
    from Crypto.Cipher import AES, ARC4, ChaCha20, Salsa20

    key = b"k" * 16
    return {
        "ECB": lambda: AES.new(key, AES.MODE_ECB),
        "CBC": lambda: AES.new(key, AES.MODE_CBC, iv=bytes(16)),
        "CFB": lambda: AES.new(key, AES.MODE_CFB, iv=bytes(16)),
        "OFB": lambda: AES.new(key, AES.MODE_OFB, iv=bytes(16)),
        "CTR": lambda: AES.new(key, AES.MODE_CTR, nonce=bytes(8)),
        "OCB": lambda: AES.new(key, AES.MODE_OCB, nonce=bytes(15)),
        "GCM": lambda: AES.new(key, AES.MODE_GCM, nonce=bytes(12)),
        "ARC4": lambda: ARC4.new(key),
        "ChaCha20": lambda: ChaCha20.new(key=key * 2, nonce=bytes(8)),
        "Salsa20": lambda: Salsa20.new(key=key * 2, nonce=bytes(8)),
    }


class TestBytesOutput:
    """On CPython, C code writes directly into the bytes object
    that is returned (see create_output_buffer)"""

    @pytest.fixture
    def always_direct(self, monkeypatch):
        monkeypatch.setattr(_raw_api, "_MIN_BYTES_OUTPUT", 0)
        if not isinstance(_raw_api.create_output_buffer(16), _raw_api._BytesOutput):
            pytest.skip("Only on CPython")

    def test_new_objects(self, always_direct):
        # Never the shared empty bytes object
        assert not isinstance(_raw_api.create_output_buffer(0), _raw_api._BytesOutput)

        a = _raw_api.create_output_buffer(10)
        b = _raw_api.create_output_buffer(10)
        assert len(a) == 10
        with _raw_api.c_uint8_ptr_out(a) as ptr:
            assert len(ptr) == 10
        assert type(_raw_api.get_raw_buffer(a)) is bytes
        assert _raw_api.get_raw_buffer(a) is not _raw_api.get_raw_buffer(b)

    def test_short_output(self):
        assert not isinstance(_raw_api.create_output_buffer(100), _raw_api._BytesOutput)

    @pytest.mark.parametrize("name", sorted(_new_ciphers()))
    def test_ciphers(self, monkeypatch, name):
        new = _new_ciphers()[name]

        def encrypt(data):
            cipher = new()
            # OCB returns the last partial block only at the end
            return cipher.encrypt(data) + (cipher.encrypt() if name == "OCB" else b"")

        def decrypt(data):
            cipher = new()
            return cipher.decrypt(data) + (cipher.decrypt() if name == "OCB" else b"")

        lengths = (16, 32, 160, 4096) if name in ("ECB", "CBC") else (1, 15, 16, 17, 160, 4097)

        refs = []
        for length in lengths:
            data = bytes(range(256)) * (length // 256) + bytes(range(length % 256))
            enc = encrypt(data)
            refs.append((data, enc, decrypt(enc)))

        monkeypatch.setattr(_raw_api, "_MIN_BYTES_OUTPUT", 0)
        for data, ref_enc, ref_dec in refs:
            enc = encrypt(data)
            assert type(enc) is bytes
            assert enc == ref_enc
            dec = decrypt(memoryview(bytearray(enc)))
            assert type(dec) is bytes
            assert dec == ref_dec == data

    @pytest.mark.parametrize(
        "name",
        (
            "SHAKE128",
            "SHAKE256",
            "TurboSHAKE128",
            "TurboSHAKE256",
            "cSHAKE128",
            "cSHAKE256",
            "K12",
            "K12.digest",
        ),
    )
    def test_xof_read(self, monkeypatch, name):
        from Crypto.Hash import KangarooTwelve, cSHAKE128, cSHAKE256

        data = b"message" * 1000

        def output(lengths):
            if name == "K12.digest":
                return [KangarooTwelve.digest(data, length=sum(lengths))]
            if name == "K12":
                xof = KangarooTwelve.new(data)
            elif name.startswith("cSHAKE"):
                xof = {"cSHAKE128": cSHAKE128, "cSHAKE256": cSHAKE256}[name].new(data, custom=b"C")
            else:
                xof = __import__("Crypto.Hash." + name, fromlist=["new"]).new(data=data)
            return [xof.read(length) for length in lengths]

        lengths = (1, 100, 5000, 200000, 7)
        ref = output(lengths)

        monkeypatch.setattr(_raw_api, "_MIN_BYTES_OUTPUT", 1)
        res = output(lengths)
        assert all(type(x) is bytes for x in res)
        assert res == ref
        assert b"".join(output([sum(lengths)])) == b"".join(ref)

    def test_strxor(self, monkeypatch):
        from Crypto.Util.strxor import strxor, strxor_c

        a = bytes(range(256)) * 300
        b = bytes(reversed(a))
        ref = (strxor(a, b), strxor_c(a, 0x5A))

        monkeypatch.setattr(_raw_api, "_MIN_BYTES_OUTPUT", 1)
        res = (strxor(a, memoryview(b)), strxor_c(bytearray(a), 0x5A))
        assert all(type(x) is bytes for x in res)
        assert res == ref
        assert strxor(b"\x01", b"\x03") == b"\x02"
        assert strxor_c(b"\x01", 3) == b"\x02"

    def test_lying_input(self, always_direct):
        from Crypto.Cipher import AES, ARC4

        data = _LyingBytearray(0, 64)  # 0 bytes, but len() says 64
        for cipher in (ARC4.new(b"k" * 16), AES.new(b"k" * 16, AES.MODE_CTR, nonce=bytes(8))):
            with pytest.raises(ValueError):
                cipher.encrypt(data)
