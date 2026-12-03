"""Core-owned, isolated CPython line tracer for an explicit pure-source contract.

No candidate tests, imports, module initializers, arbitrary builtins, attributes,
decorators or dynamic code run here. Compile the exact source, instantiate only
validated function code objects, and trace their real line events. The process
still runs inside the existing unprivileged, network-denied OS sandbox.
This is not a general Python sandbox; unsupported syntax is refused.
"""
import ast
import dis
import hashlib
import io
import json
import re
import sys
import tokenize
import types
from pathlib import Path

METRIC = "python-oracle-body-lines/v1"
MAX_SOURCE = 65536
MAX_LINES = 2048
MAX_EVENTS = 100000
BUILTINS = {x.__name__: x for x in (
    len, isinstance, str, int, bool, list, tuple, dict, range, enumerate, zip,
    sum, min, max, abs, all, any, sorted, round, ValueError, TypeError,
    IndexError, KeyError, ZeroDivisionError,
)}
METHODS = frozenset({
    "strip", "lstrip", "rstrip", "lower", "upper", "casefold", "partition",
    "rpartition", "split", "rsplit", "join", "replace", "startswith", "endswith",
    "isspace", "isdigit", "isalpha", "isalnum", "find", "rfind", "count", "get",
})
ALLOWED = frozenset({
    ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Return, ast.Assign,
    ast.AugAssign, ast.If, ast.For, ast.While, ast.Break, ast.Continue, ast.Pass,
    ast.Raise, ast.Expr, ast.Name, ast.Load, ast.Store, ast.Constant, ast.List,
    ast.Tuple, ast.Dict, ast.Subscript, ast.Slice, ast.Attribute, ast.Call,
    ast.keyword, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.IfExp,
    ast.ListComp, ast.GeneratorExp, ast.comprehension, ast.Add, ast.Sub, ast.Mult,
    ast.Div, ast.FloorDiv, ast.Mod, ast.UAdd, ast.USub, ast.Not, ast.And, ast.Or,
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn,
    ast.Is, ast.IsNot,
})


class CoverageRefused(ValueError):
    pass


class CoverageLimit(Exception):
    pass


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", value)


def prepare(source, target=None):
    """Compile but never execute source in the supervisor. Return code and denominator."""
    if type(source) is not bytes or not 1 <= len(source) <= MAX_SOURCE:
        raise CoverageRefused("invalid source size")
    try:
        if tokenize.detect_encoding(io.BytesIO(source).readline)[0] != "utf-8":
            raise CoverageRefused("non-UTF8 source")
        root = ast.parse(source.decode("utf-8"), filename="candidate.py")
        if not root.body or any(type(node) is not ast.FunctionDef for node in root.body):
            raise CoverageRefused("only top-level function definitions are supported")
        names = {node.name for node in root.body}
        if len(names) != len(root.body) or (target is not None and target not in names):
            raise CoverageRefused("missing or duplicate function definition")
        if any(not identifier(name) or name in BUILTINS for name in names):
            raise CoverageRefused("invalid function name")
        nodes = list(ast.walk(root))
        if len(nodes) > 12000:
            raise CoverageRefused("source too complex")
        allowed_attributes = {id(node.func) for node in nodes
                              if type(node) is ast.Call and type(node.func) is ast.Attribute}
        for node in nodes:
            if type(node) not in ALLOWED:
                raise CoverageRefused("unsupported syntax: " + type(node).__name__)
            if type(node) is ast.FunctionDef:
                a = node.args
                if (node not in root.body or node.decorator_list or node.returns is not None
                        or getattr(node, "type_params", []) or a.defaults or any(x is not None for x in a.kw_defaults)
                        or a.vararg or a.kwarg):
                    raise CoverageRefused("unsupported function signature")
            elif type(node) is ast.arg:
                if not identifier(node.arg) or node.arg in BUILTINS or node.arg in names or node.annotation is not None:
                    raise CoverageRefused("unsafe argument")
            elif type(node) is ast.Name:
                if not identifier(node.id) or (type(node.ctx) is ast.Store and node.id in (names | BUILTINS.keys())):
                    raise CoverageRefused("unsafe identifier or rebinding")
            elif type(node) is ast.Attribute:
                if id(node) not in allowed_attributes or node.attr not in METHODS or type(node.ctx) is not ast.Load:
                    raise CoverageRefused("unsupported attribute")
            elif type(node) is ast.Call:
                if type(node.func) is ast.Name:
                    if node.func.id not in (names | BUILTINS.keys()):
                        raise CoverageRefused("unsupported call")
                elif type(node.func) is not ast.Attribute:
                    raise CoverageRefused("dynamic call")
            elif type(node) is ast.keyword:
                if not identifier(node.arg):
                    raise CoverageRefused("unpacking or invalid keyword")
            elif type(node) is ast.Constant:
                if type(node.value) not in (str, int, bool, float, type(None)):
                    raise CoverageRefused("unsupported literal")
            elif type(node) is ast.comprehension and node.is_async:
                raise CoverageRefused("async comprehension")
        module = compile(root, "candidate.py", "exec", dont_inherit=True, optimize=0)
        functions = {code.co_name: code for code in module.co_consts if type(code) is types.CodeType}
        if set(functions) != names:
            raise CoverageRefused("compiled function set differs")
        codes = set()
        def visit(code):
            codes.add(code)
            for item in code.co_consts:
                if type(item) is types.CodeType:
                    visit(item)
        for code in functions.values():
            visit(code)
        # All body statement lines, including statically unreachable statements;
        # additionally every source line represented by executable bytecode.
        # Declaration-only def lines, synthetic line zero and unmapped bytecode
        # locations (None since CPython 3.13) are not counted.
        # A leading string literal is documentation, not a body instruction.
        # CPython may attribute an implicit return to a docstring's location.
        # Exclude only documentation-only lines, preserving any real statement
        # on the same physical line (including unreachable statements).
        docstrings = {node.body[0] for node in root.body
                      if isinstance(node.body[0], ast.Expr)
                      and isinstance(node.body[0].value, ast.Constant)
                      and isinstance(node.body[0].value.value, str)}
        statements = {node.lineno for node in nodes if isinstance(node, ast.stmt)
                      and type(node) is not ast.FunctionDef and node not in docstrings}
        documentation = {line for node in docstrings
                         for line in range(node.lineno, node.end_lineno + 1)} - statements
        lines = statements | {line for code in codes for _, line in dis.findlinestarts(code)
                              if line is not None and line > 0 and line not in documentation
                              and (line != code.co_firstlineno or line in statements)}
        if not 1 <= len(lines) <= MAX_LINES:
            raise CoverageRefused("empty or excessive coverage denominator")
        return functions, codes, sorted(lines)
    except (SyntaxError, UnicodeError, RecursionError, OverflowError) as exc:
        raise CoverageRefused("source cannot be compiled") from exc


def measure(source, target, request):
    functions, codes, lines = prepare(source, target)
    namespace = {"__builtins__": dict(BUILTINS)}
    # No module bytecode is executed. All code objects originate in the
    # validated exact function definitions, without decorators/defaults.
    namespace.update({name: types.FunctionType(code, namespace, name) for name, code in functions.items()})
    hits = set()
    events = 0
    def trace(frame, event, _arg):
        nonlocal events
        if frame.f_code not in codes:
            return None
        if event == "line":
            events += 1
            if events > MAX_EVENTS:
                raise CoverageLimit()
            hits.add(frame.f_lineno)
        return trace
    try:
        sys.settrace(trace)
        try:
            result = {"outcome": "return", "value": namespace[target](*request.get("args", []), **request.get("kwargs", {}))}
        except CoverageLimit:
            raise
        except Exception as exc:
            result = {"outcome": "raises", "mro": [cls.__name__ for cls in type(exc).__mro__]}
        if sys.gettrace() is not trace:
            raise CoverageRefused("trace was changed")
    finally:
        sys.settrace(None)
    return {"source_sha256": hashlib.sha256(source).hexdigest(),
            "executable_lines": lines, "covered_lines": sorted(hits.intersection(lines)), "response": result}


def main():
    source_file, target, raw = sys.argv[1:]
    try:
        result = measure(Path(source_file).read_bytes(), target, json.loads(raw))
        line = json.dumps(result, allow_nan=False, separators=(",", ":"))
    except (CoverageRefused, CoverageLimit, OSError, ValueError, TypeError, RecursionError, MemoryError):
        line = '{"error":"coverage inconclusive"}'
    # Protocol v2 (FIX-22) result frame. This worker never announces an
    # invocation, so a timeout stays an inconclusive coverage execution.
    sys.stdout.write("\n\x1eFACTORY-ORACLE/2 result " + line + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
