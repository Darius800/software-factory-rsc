"""CLI: python -m factory_skills <command>

  [--offline-candidate] validate                   verify the Core catalog
  [--offline-candidate] list [--role R] [--phase P]
  [--offline-candidate] find <query> [--role R] [--phase P]
  [--offline-candidate] select <project.json> <spec.json|-> <role> <phase> [--config skills.json] [--state S]
  [--offline-candidate] render <project.json> <spec.json|-> <role> <phase> [--config skills.json] [--state S]

Without --offline-candidate only a human-approved catalog digest is accepted;
none exists yet, so commands refuse. --offline-candidate loads the candidate
digest for offline review and labels every output "offline-candidate".
Output is JSON on stdout. Nothing is written to disk, nothing is installed and
no provider is called. Exit codes: 0 ok, 1 refused, 2 usage error.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from factory_governance import GovernanceError
from factory_governance.canonical import load_strict
from factory_skills.adapters import render
from factory_skills.discovery import find_local
from factory_skills.selector import select_skills
from factory_skills.trust import load_offline_candidate_registry, load_trusted_registry


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        print(f"usage error: {message}\n{__doc__}", file=sys.stderr)
        raise SystemExit(2)


def _load(path: str):
    return load_strict(Path(path).read_bytes())


def _print(value) -> None:
    sys.stdout.write(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _summary(rendered: dict) -> dict:
    out = {"adapter": rendered["adapter"], "manifest": rendered["manifest"]}
    if "messages" in rendered:
        out["messages"] = rendered["messages"]
    if "agents_md_section" in rendered:
        out["agents_md_section"] = rendered["agents_md_section"]
    if "system_append" in rendered:
        out["system_append"] = rendered["system_append"]
    return out


def main(argv: list[str]) -> int:
    parser = _Parser(prog="python -m factory_skills", add_help=False)
    parser.add_argument("--offline-candidate", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    for name in ("list", "find"):
        p = sub.add_parser(name)
        if name == "find":
            p.add_argument("query")
        p.add_argument("--role")
        p.add_argument("--phase")
    for name in ("select", "render"):
        p = sub.add_parser(name)
        p.add_argument("project")
        p.add_argument("spec")
        p.add_argument("role")
        p.add_argument("phase")
        p.add_argument("--config")
        p.add_argument("--state")
    args = parser.parse_args(argv)
    try:
        registry = load_offline_candidate_registry() if args.offline_candidate else load_trusted_registry()
        if args.cmd == "validate":
            print(f"REGISTRY_OK {registry.digest} skills={len(registry.skills)} trust={registry.trust}")
            return 0
        if args.cmd == "list":
            _print([h for h in find_local(registry, " ".join(registry.skills), args.role, args.phase)])
            return 0
        if args.cmd == "find":
            _print(find_local(registry, args.query, args.role, args.phase))
            return 0
        project = _load(args.project)
        spec = None if args.spec == "-" else _load(args.spec)
        config = _load(args.config) if args.config else None
        if args.cmd == "select":
            _print(select_skills(registry, project, spec, args.role, args.phase, config, args.state))
            return 0
        rendered = render(registry, project, spec, args.role, args.phase, config, task_state=args.state)
        out = _summary(rendered)
        out["selection_digest"] = rendered["selection"]["selection_digest"]
        if "files" in rendered:
            out["files_sha256"] = {p: hashlib.sha256(b).hexdigest() for p, b in sorted(rendered["files"].items())}
        _print(out)
        return 0
    except GovernanceError as exc:
        print(f"REFUSED {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"REFUSED cannot read input: {exc.strerror}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
