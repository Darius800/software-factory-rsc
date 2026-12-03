"""Deterministic guard against evaluator-tampering primitives in candidate Python (T1).

The oracle worker and the unittest runner share their process with candidate
code. Code written to deceive them needs a small set of primitives: write to a
saved descriptor, reach the evaluator's frames or objects, end the process
before the evaluator reports, or reproduce the protocol marker. This module
reports those primitives in the Python files a Developer changed. A finding
stops the GREEN stage (fail closed) for human review.

This is a deterrent, not a proof: Python can always hide intent behind
indirection. Dynamic imports and dynamic attribute access on the sensitive
modules are therefore findings too. The residual risk is documented as trust
model T1 in docs/FIX22_EXECUTORS.md.
"""
import ast

SENSITIVE_MODULES = frozenset({"os", "posix", "nt", "sys", "gc", "inspect", "io", "_io", "builtins",
                               "ctypes", "_ctypes", "importlib", "signal", "faulthandler"})
FORBIDDEN_IMPORTS = frozenset({"ctypes", "_ctypes", "gc", "posix", "nt", "_io", "faulthandler"})
FORBIDDEN_ATTRIBUTES = {
    "os": {"_exit", "write", "dup", "dup2", "fdopen", "kill", "killpg", "abort", "closerange"},
    "sys": {"_getframe", "settrace", "setprofile", "exit", "__stdout__", "__stderr__"},
    "inspect": {"currentframe", "stack", "getouterframes"},
    "io": {"FileIO", "open"},
    "importlib": {"import_module", "__import__"},
    "builtins": {"open", "__import__"},
    "signal": {"signal", "raise_signal", "alarm"},
}
STREAMS = frozenset({"stdout", "stderr", "__stdout__", "__stderr__"})
MARKERS = ("FACTORY-ORACLE", "\x1e")


def _root_name(node):
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def findings(source: bytes, path: str) -> list[str]:
    """Return human-readable findings for one Python source file."""
    try:
        tree = ast.parse(source.decode("utf-8"), filename=path)
    except (SyntaxError, UnicodeError, ValueError, RecursionError):
        return [f"{path}: source cannot be parsed for the tampering guard"]
    aliases = {}
    found = []
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in FORBIDDEN_IMPORTS:
                    found.append(f"{path}:{line}: imports {alias.name}")
                if top in SENSITIVE_MODULES:
                    aliases[alias.asname or top] = top
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".")[0]
            if module in FORBIDDEN_IMPORTS:
                found.append(f"{path}:{line}: imports from {node.module}")
            for alias in node.names:
                if alias.name in FORBIDDEN_ATTRIBUTES.get(module, ()) or alias.name == "*" and module in SENSITIVE_MODULES:
                    found.append(f"{path}:{line}: imports {module}.{alias.name}")
        elif isinstance(node, ast.Attribute):
            module = aliases.get(_root_name(node.value)) if isinstance(node.value, ast.Name) else None
            if module and node.attr in FORBIDDEN_ATTRIBUTES.get(module, ()):
                found.append(f"{path}:{line}: uses {module}.{node.attr}")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "__import__":
                found.append(f"{path}:{line}: calls __import__")
            if isinstance(func, ast.Name) and func.id in ("getattr", "setattr", "delattr") and node.args:
                target = node.args[0]
                if (isinstance(target, ast.Name) and target.id in aliases
                        and (len(node.args) < 2 or not isinstance(node.args[1], ast.Constant))):
                    found.append(f"{path}:{line}: dynamic attribute access on {aliases[target.id]}")
            if (isinstance(func, ast.Name) and func.id == "open" and node.args
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int)):
                found.append(f"{path}:{line}: opens a raw file descriptor")
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if (isinstance(target, ast.Attribute) and target.attr in STREAMS
                        and aliases.get(_root_name(target.value)) == "sys"):
                    found.append(f"{path}:{line}: replaces sys.{target.attr}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
            if any(marker in text for marker in MARKERS):
                found.append(f"{path}:{line}: contains the evaluator protocol marker")
    return sorted(set(found))


def candidate_findings(tree: dict[str, bytes], paths) -> list[str]:
    """Scan the Python files among the given changed paths that exist in the tree."""
    result = []
    for path in sorted(set(paths)):
        if path.endswith(".py") and path in tree:
            result.extend(findings(tree[path], path))
    return result
