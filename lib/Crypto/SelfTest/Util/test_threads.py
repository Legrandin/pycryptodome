"""Tests of the helpers for the ``threads`` parameter"""

import threading

import pytest

from Crypto.Util._cpu_features import available_cores
from Crypto.Util._threads import range_boundaries, run_in_threads, run_together, threads_param


def test_threads_param():
    assert threads_param(1) == 1
    assert threads_param(7) == 7
    assert threads_param(0) == available_cores()
    for threads in (1.0, "2", None, True, False):
        with pytest.raises(TypeError):
            threads_param(threads)
    for threads in (-1, -8):
        with pytest.raises(ValueError):
            threads_param(threads)


@pytest.mark.parametrize("unit", (1, 16, 8192))
def test_range_boundaries(unit):
    for length in (
        0,
        1,
        unit - 1,
        unit,
        unit + 1,
        5 * unit,
        5 * unit + 3,
        7 * unit + unit - 1,
        1000 * unit + 7,
    ):
        for parts in (1, 2, 3, 8):
            bounds = range_boundaries(length, parts, unit)
            assert len(bounds) == parts + 1
            assert bounds[0] == 0
            assert bounds[-1] == length
            assert bounds == sorted(bounds)
            # Ranges start at a multiple of the unit, and their numbers of
            # whole units differ by at most one (the last range also gets
            # the bytes beyond the last whole unit)
            assert all(b % unit == 0 for b in bounds[:-1])
            sizes = [(bounds[i + 1] - bounds[i]) // unit for i in range(parts - 1)]
            sizes.append((length // unit * unit - bounds[-2]) // unit)
            assert max(sizes) - min(sizes) <= 1


def test_run_in_threads():
    callers = {}

    def worker(i):
        callers[i] = threading.current_thread()
        return i * 10

    assert run_in_threads(worker, 5) == [0, 10, 20, 30, 40]
    # The first call runs in the calling thread, the others in new threads
    assert callers[0] is threading.current_thread()
    assert len({id(callers[i]) for i in range(5)}) == 5

    assert run_in_threads(worker, 1) == [0]


@pytest.mark.parametrize("failing", (0, 1, 3))
def test_run_in_threads_error(failing):
    # All calls finish before the exception is raised
    done = []

    def worker(i):
        if i == failing:
            raise KeyError(i)
        threading.Event().wait(0.05)
        done.append(i)

    with pytest.raises(KeyError):
        run_in_threads(worker, 4)
    assert sorted(done) == [i for i in range(4) if i != failing]


@pytest.fixture
def limit_threads(monkeypatch):
    """Return a function that makes the system refuse to start new threads
    after the given number: it then returns how many it refused so far."""

    original = threading.Thread.start
    lock = threading.Lock()
    state = {"left": None, "refused": 0}

    def start(self):
        with lock:
            if state["left"] == 0:
                state["refused"] += 1
                raise RuntimeError("can't start new thread")
            state["left"] -= 1
        original(self)

    def limit(n):
        state["left"] = n
        monkeypatch.setattr(threading.Thread, "start", start)
        return lambda: state["refused"]

    return limit


@pytest.mark.parametrize("limit", (0, 1, 3))
def test_run_in_threads_cannot_start(limit_threads, limit):
    # The calling thread also makes the calls of the threads that cannot start
    refused = limit_threads(limit)
    callers = {}

    def worker(i):
        callers[i] = threading.current_thread()
        return i * 10

    assert run_in_threads(worker, 5) == [0, 10, 20, 30, 40]
    assert refused() == 1
    me = threading.current_thread()
    assert callers[0] is me
    assert all(callers[i] is not me for i in range(1, limit + 1))
    assert len({id(callers[i]) for i in range(limit + 1)}) == limit + 1
    assert all(callers[i] is me for i in range(limit + 1, 5))


@pytest.mark.parametrize("limit", (None, 0, 1, 2))
def test_run_together(limit_threads, limit):
    # The workers wait for each other, so each one runs in its own thread,
    # and there are only as many as the threads that could start
    if limit is not None:
        limit_threads(limit)
    counts = []
    callers = {}

    def make_worker(n):
        counts.append(n)
        barrier = threading.Barrier(n)

        def worker(i):
            callers[i] = threading.current_thread()
            barrier.wait(timeout=10)

        return worker

    run_together(make_worker, 4)
    n = 4 if limit is None else limit + 1
    assert counts == [n]
    assert sorted(callers) == list(range(n))
    assert callers[0] is threading.current_thread()
    assert len({id(t) for t in callers.values()}) == n

    run_together(make_worker, 1)
    assert counts[-1] == 1


@pytest.mark.parametrize("failing", (0, 1, 3))
def test_run_together_error(failing):
    done = []

    def make_worker(n):
        def worker(i):
            if i == failing:
                raise KeyError(i)
            threading.Event().wait(0.05)
            done.append(i)

        return worker

    with pytest.raises(KeyError):
        run_together(make_worker, 4)
    assert sorted(done) == [i for i in range(4) if i != failing]


def test_run_together_make_worker_error():
    # The threads already started end without running anything
    before = threading.active_count()

    def make_worker(n):
        raise KeyError(n)

    with pytest.raises(KeyError):
        run_together(make_worker, 4)
    assert threading.active_count() == before


def _threaded_cases():
    """The functions that accept ``threads``, each one with an input large
    enough for 8 threads: ``case(threads)`` returns the output."""

    from Crypto.Cipher import AES, ChaCha20
    from Crypto.Hash import KangarooTwelve
    from Crypto.Protocol.KDF import Argon2Variant, argon2, scrypt
    from Crypto.PublicKey import SLHDSA

    key = bytes(range(32))
    data = bytes(range(256)) * (16 * 4096)  # 16 MiB
    sk = SLHDSA.generate(param_set=SLHDSA.SLH_DSA_SHA2_128s).sk

    def gcm(threads):
        cipher = AES.new(key, AES.MODE_GCM, nonce=key[:12], threads=threads)
        return b"".join(cipher.encrypt_and_digest(data))

    def ocb(threads):
        cipher = AES.new(key, AES.MODE_OCB, nonce=key[:12], threads=threads)
        return b"".join(cipher.encrypt_and_digest(data))

    return {
        "CTR": lambda threads: AES.new(key, AES.MODE_CTR, nonce=key[:8], threads=threads).encrypt(data),
        "GCM": gcm,
        "OCB": ocb,
        "ChaCha20": lambda threads: ChaCha20.new(key=key, nonce=key[:12], threads=threads).encrypt(data),
        "KangarooTwelve": lambda threads: KangarooTwelve.new(data=data, threads=threads).read(32),
        "scrypt": lambda threads: scrypt(b"pw", b"salt", 32, N=2**10, r=8, p=8, threads=threads),
        "SLH-DSA": lambda threads: (
            SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHA2_128s, sk=sk, threads=threads).public_key().pk
        ),
        "Argon2": lambda threads: argon2(
            b"pw",
            32,
            salt=b"saltsalt",
            time_cost=2,
            memory_cost=1024,
            lanes=8,
            variant=Argon2Variant.ARGON2ID,
            threads=threads,
        ),
    }


_THREADED_CASES = None


@pytest.mark.parametrize(
    "name", ("CTR", "GCM", "OCB", "ChaCha20", "KangarooTwelve", "scrypt", "SLH-DSA", "Argon2")
)
@pytest.mark.parametrize("limit", (0, 2))
def test_threads_cannot_start(limit_threads, name, limit):
    # When the system cannot create all the threads, the result is the same:
    # the calling thread does the missing work
    global _THREADED_CASES
    if _THREADED_CASES is None:
        _THREADED_CASES = _threaded_cases()
    case = _THREADED_CASES[name]
    expected = case(1)
    refused = limit_threads(limit)
    assert case(8) == expected
    assert refused() > 0
