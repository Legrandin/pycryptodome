# SPDX-FileCopyrightText: 2026 Helder Eijs <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""Helpers for the objects that process long data on several threads
(the ``threads`` parameter).

The C functions release the GIL, so several of them can run at the same
time, each one on a different range of the data."""

from __future__ import annotations

import threading
from typing import Callable, TypeVar

from Crypto.Util._cpu_features import available_cores

# The type of the values that the workers of run_in_threads() return
T = TypeVar("T")


def threads_param(threads: int) -> int:
    """Check the ``threads`` parameter, and return the maximum number of
    threads to use (0 means as many as the CPU cores available)."""

    if not isinstance(threads, int) or isinstance(threads, bool):
        raise TypeError("'threads' must be an integer")
    if threads < 0:
        raise ValueError("'threads' must be a non-negative integer")
    if threads == 0:
        return available_cores()
    return threads


def range_boundaries(data_length: int, parts: int, block_size: int = 1) -> list[int]:
    """Given a piece of data of a certain length in bytes (``data_length``),
    split it into ``parts`` intervals, and return the position
    of the first byte of each interval, plus the end position.
    (The data can also be counted in units other than bytes, like the leaves of
    KangarooTwelve).

    - each interval (but the last) is made up of a whole number of blocks,
      where each block is ``block_size`` bytes long.
    - intervals are roughly equal, all with the same number of blocks,
      although some intervals may have one block more
      (the last interval is then always one of them).
    - the last interval also gets the left-over bytes,
      whenever ``block_size`` doesn't divide ``data_length`` exactly.

    :return: ``parts + 1`` positions: interval ``i`` goes from item ``i``
      (included) to item ``i + 1`` (excluded). The first item is always 0,
      the last is always ``data_length``.

    For instance, 160 bytes are exactly 10 blocks of 16 bytes. They do not
    divide evenly into 4 intervals, so two of the intervals (including the
    last) get one block more than the others: 2 blocks (32 bytes), 3 blocks
    (48 bytes), 2 blocks (32 bytes) and 3 blocks (48 bytes)::

        >>> range_boundaries(160, 4, 16)
        [0, 32, 80, 112, 160]

    With 15 more bytes (175 bytes), there are still 10 whole blocks,
    split in the same way, and the left-over 15 bytes go to the last interval,
    which becomes 3 blocks plus 15 bytes (63 bytes)::

        >>> range_boundaries(175, 4, 16)
        [0, 32, 80, 112, 175]
    """

    blocks = data_length // block_size
    return [block_size * (blocks * i // parts) for i in range(parts)] + [data_length]


def _start_threads(run: Callable[[int], None], count: int, started: list[threading.Thread]) -> None:
    """Start up to ``count-1`` threads, which run ``run(1)``, ``run(2)``,
    and so on, and add them to ``started``.

    It stops at the first thread that the system cannot create (for instance,
    because of a limit on the number of processes or in a sandbox):
    the caller must then do the work of the missing threads.
    """

    for i in range(1, count):
        t = threading.Thread(target=run, args=(i,), daemon=True)
        try:
            t.start()
        except RuntimeError:
            break
        started.append(t)


def run_in_threads(worker: Callable[[int], T], count: int) -> list[T]:
    """Call ``worker`` with each number from 0 to ``count-1``, in parallel:
    the current thread calls ``worker(0)``, and ``count-1`` new threads
    the others.

    If the system cannot create all the threads, the current thread
    also makes the calls of the missing ones, after ``worker(0)``:
    the workers must not wait for each other (see :func:`run_together`).

    It returns when all workers have finished, even if some of them raised
    an exception: it then raises the first one.

    :return: the list of the values returned by each call
    """

    # Each thread stores its result under its own key
    results: dict[int, T] = {}
    errors: list[BaseException] = []

    def run(i: int) -> None:
        try:
            results[i] = worker(i)
        except Exception as e:
            errors.append(e)

    started: list[threading.Thread] = []
    try:
        _start_threads(run, count, started)
        # The calling thread does its share, while the others run,
        # and then the share of the threads that could not start
        run(0)
        for i in range(len(started) + 1, count):
            run(i)
    finally:
        for t in started:
            t.join()

    if errors:
        raise errors[0]
    return [results[i] for i in range(count)]


def run_together(make_worker: Callable[[int], Callable[[int], None]], count: int) -> None:
    """Like :func:`run_in_threads`, for workers that wait for each other
    (for instance, at a barrier): each one needs its own thread.

    It starts up to ``count-1`` threads, and fewer if the system cannot
    create them all. Before any worker runs, it calls ``make_worker(n)``,
    where ``n`` is the number of workers (the threads started, plus the
    current one): it returns the worker, which is then called with each
    number from 0 to ``n-1``, ``worker(0)`` in the current thread.

    It returns when all workers have finished, even if some of them raised
    an exception: it then raises the first one.
    """

    errors: list[BaseException] = []
    # The new threads wait until the worker is known
    ready = threading.Event()
    workers: list[Callable[[int], None]] = []

    def run(i: int) -> None:
        ready.wait()
        if not workers:
            return  # make_worker() failed, or the start was interrupted
        try:
            workers[0](i)
        except Exception as e:
            errors.append(e)

    started: list[threading.Thread] = []
    try:
        _start_threads(run, count, started)
        workers.append(make_worker(len(started) + 1))
        ready.set()
        try:
            workers[0](0)
        except Exception as e:
            errors.append(e)
    finally:
        ready.set()
        for t in started:
            t.join()

    if errors:
        raise errors[0]
