# SPDX-FileCopyrightText: 2026 Legrandin <helderijs@gmail.com>
# SPDX-License-Identifier: BSD-2-Clause

"""pytest plugin for the PyCryptodome self-tests (command line options and markers)"""

import pytest

from Crypto.SelfTest import loader, st_common

_NO_TEST_VECTORS = (
    "pycryptodome-test-vectors is not installed: the extended tests are skipped "
    "(pip install pycryptodome-test-vectors)"
)

pytest.register_assert_rewrite("Crypto.SelfTest.Cipher.common", "Crypto.SelfTest.Hash.common")


def pytest_addoption(parser):
    group = parser.getgroup("pycryptodome")
    group.addoption("--skip-slow-tests", action="store_true", help="Skip slow tests")
    group.addoption(
        "--include-very-slow-tests",
        action="store_true",
        help="Also run the very slow tests (they can take more than half an hour)",
    )
    group.addoption(
        "--wycheproof-warnings", action="store_true", help="Report Wycheproof test vectors with warnings"
    )


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: slow test, deselected with --skip-slow-tests")
    config.addinivalue_line(
        "markers", "very_slow: very slow test (minutes), only selected with --include-very-slow-tests"
    )
    st_common.options["wycheproof_warnings"] = config.getoption("wycheproof_warnings")
    st_common.options["skipped_markers"] = _skipped_markers(config)


def _skipped_markers(config):
    skipped_markers = []
    if config.getoption("skip_slow_tests"):
        skipped_markers.append("slow")
    if not config.getoption("include_very_slow_tests"):
        skipped_markers.append("very_slow")
    return skipped_markers


def pytest_report_header(config):
    if not loader.test_vectors_available:
        return _NO_TEST_VECTORS
    try:
        from importlib.metadata import version

        return "pycryptodome-test-vectors " + version("pycryptodome-test-vectors")
    except Exception:
        return "pycryptodome-test-vectors installed"


def pytest_terminal_summary(terminalreporter):
    # The header is far above, at the end of a long log
    if not loader.test_vectors_available:
        terminalreporter.write_line(_NO_TEST_VECTORS)


@pytest.hookimpl(tryfirst=True)
def pytest_pycollect_makeitem(collector, name, obj):
    # A test class or function marked as skipped is not even collected:
    # some have tens of thousands of test vectors, which take a lot of memory
    marks = getattr(obj, "pytestmark", [])
    if not isinstance(marks, list):
        marks = [marks]
    skipped_markers = st_common.options["skipped_markers"]
    if any(getattr(mark, "name", None) in skipped_markers for mark in marks):
        return []
    return None


def pytest_collection_modifyitems(config, items):
    # For the other tests (for instance, parameters marked as slow)
    skipped_markers = st_common.options["skipped_markers"]

    def skipped(item):
        return any(item.get_closest_marker(marker) for marker in skipped_markers)

    deselected = [item for item in items if skipped(item)]
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = [item for item in items if not skipped(item)]
