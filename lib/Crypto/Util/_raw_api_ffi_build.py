"""Generate Crypto.Util._raw_api_ffi: the C declarations of all the native
modules, precompiled for cffi (out-of-line ABI mode).

With it, the cffi backend never parses declarations at runtime, which needs
pycparser and costs much more than loading the libraries themselves.
Declarations that it does not have (for instance, after a change to one of them,
before this module is run again) are parsed at runtime as before.

Run it after changing any declaration (it needs cffi 1.17.1 or later)::

    PYTHONPATH=lib python -m Crypto.Util._raw_api_ffi_build

The declarations are collected from the source code, not by loading the
libraries: a declaration is collected even if its library is loaded only
on another CPU or platform, or only when a function is first called.
For that, the declarations passed to a function that loads libraries must be
string literals, names of module-level strings, or the parameters of another
function that loads libraries (a helper).
"""

from __future__ import annotations

import ast
import importlib
import io
import os
from collections.abc import Iterator

from Crypto.Util._raw_api import _cdecl_digest

# The functions that load a library, and the position and name of their
# parameter with the C declarations. The helpers that pass one of their
# parameters to these functions are added to it.
_LOADERS = {"load_lib": (1, "cdecl")}

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # .../Crypto
_TARGET = os.path.join(_ROOT, "Util", "_raw_api_ffi.py")


def _python_files() -> Iterator[tuple[str, str]]:
    """The modules of the package (without the tests), as (module name, path)"""

    package_dir = os.path.dirname(_ROOT)
    for dirpath, dirnames, filenames in os.walk(_ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in ("SelfTest", "__pycache__"))
        for filename in sorted(filenames):
            if filename.endswith(".py"):
                path = os.path.join(dirpath, filename)
                module = os.path.relpath(path, package_dir)[:-3].replace(os.sep, ".")
                yield module.removesuffix(".__init__"), path


def _called_name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _cdecl_argument(call: ast.Call, position: int, keyword: str) -> ast.expr | None:
    if len(call.args) > position:
        return call.args[position]
    for kw in call.keywords:
        if kw.arg == keyword:
            return kw.value
    return None


def _load_calls(tree: ast.Module) -> Iterator[tuple[ast.Call, ast.FunctionDef | None]]:
    """The calls to the functions in _LOADERS, with the function that contains them"""

    def visit(
        node: ast.AST, function: ast.FunctionDef | None
    ) -> Iterator[tuple[ast.Call, ast.FunctionDef | None]]:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef):
                yield from visit(child, child)
                continue
            if isinstance(child, ast.Call) and _called_name(child) in _LOADERS:
                yield child, function
            yield from visit(child, function)

    yield from visit(tree, None)


def _parameters(function: ast.FunctionDef | None) -> list[str]:
    if function is None:
        return []
    args = function.args
    return [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]


def collect_cdecls() -> set[str]:
    """Return the C declarations passed to the functions that load libraries"""

    trees = {}
    for module, path in _python_files():
        with open(path, encoding="utf-8") as f:
            trees[module] = (path, ast.parse(f.read(), path))

    # Find the helpers, until there are no new ones
    while True:
        new = {}
        for _path, tree in trees.values():
            for call, function in _load_calls(tree):
                position, keyword = _LOADERS[_called_name(call)]  # type: ignore[index]
                arg = _cdecl_argument(call, position, keyword)
                params = _parameters(function)
                if (
                    isinstance(arg, ast.Name)
                    and arg.id in params
                    and function is not None
                    and function.name not in _LOADERS
                ):
                    new[function.name] = (params.index(arg.id), arg.id)
        if not new:
            break
        _LOADERS.update(new)

    cdecls = set()
    for module, (path, tree) in trees.items():
        for call, function in _load_calls(tree):
            position, keyword = _LOADERS[_called_name(call)]  # type: ignore[index]
            arg = _cdecl_argument(call, position, keyword)
            where = "%s:%d" % (path, call.lineno)
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                cdecls.add(arg.value)
            elif isinstance(arg, ast.Name) and arg.id in _parameters(function):
                continue  # a helper: its callers pass the declarations
            elif isinstance(arg, ast.Name):
                value = getattr(importlib.import_module(module), arg.id, None)
                if not isinstance(value, str):
                    raise ValueError("%s: %s is not a module-level string" % (where, arg.id))
                cdecls.add(value)
            else:
                raise ValueError(
                    "%s: the declarations must be a string literal, the name of a module-level string, "
                    "or a parameter of the function" % where
                )
    return cdecls


def precompiled_digests() -> frozenset[int]:
    """Return the digests of the declarations in Crypto.Util._raw_api_ffi,
    without importing it (which needs cffi)"""

    with open(_TARGET, encoding="utf-8") as f:
        tree = ast.parse(f.read(), _TARGET)
    for stmt in tree.body:
        if not isinstance(stmt, ast.Assign):
            continue
        if [getattr(t, "id", None) for t in stmt.targets] == ["cdecl_digests"]:
            assert isinstance(stmt.value, ast.Call)
            return frozenset(ast.literal_eval(stmt.value.args[0]))
    raise ValueError("No declarations in " + _TARGET)


def main() -> None:
    import cffi

    cdecls = sorted(collect_cdecls())
    if len({_cdecl_digest(cdecl) for cdecl in cdecls}) != len(cdecls):
        raise ValueError("Two declarations have the same digest")

    # Several declarations can declare the same type (for instance, typedef void Point),
    # but cffi rejects a second declaration of a function: one cdef() for each, as at runtime
    builder = cffi.FFI()
    for cdecl in cdecls:
        builder.cdef(cdecl)
    builder.set_source("Crypto.Util._raw_api_ffi", None)

    # Generated in memory, to write the file once
    code = io.StringIO()
    builder.emit_python_code(code)
    with open(_TARGET, "w", encoding="utf-8") as f:
        f.write("# Generated by Crypto.Util._raw_api_ffi_build: do not edit\n")
        f.write(code.getvalue())
        f.write("\n# The digests of the declarations in ffi, exactly as passed to load_lib()\n")
        f.write("# (Crypto.Util._raw_api._cdecl_digest)\n")
        f.write("cdecl_digests = frozenset((\n")
        for digest in sorted(_cdecl_digest(cdecl) for cdecl in cdecls):
            f.write("    0x%08x,\n" % digest)
        f.write("))\n")
    print("%s: %d declarations" % (_TARGET, len(cdecls)))


if __name__ == "__main__":
    main()
