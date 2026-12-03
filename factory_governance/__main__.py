"""CLI: python -m factory_governance <command> <files>

  digest <file.json>                      canonical digest
  validate-project <project.json>
  validate-spec <project.json> <spec.json>

Exit codes: 0 valid, 1 refused, 2 usage error.
Authorization and evidence need trusted verifiers; they have no CLI.
"""

import sys
from pathlib import Path

from factory_governance import GovernanceError
from factory_governance.canonical import digest, load_strict
from factory_governance.project import validate_project
from factory_governance.spec import validate_spec


def _load(path: str):
    return load_strict(Path(path).read_bytes())


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 2 and argv[0] == "digest":
            print(digest(_load(argv[1])))
            return 0
        if len(argv) == 2 and argv[0] == "validate-project":
            project = validate_project(_load(argv[1]))
            print(f"PROJECT_OK {digest(project)}")
            return 0
        if len(argv) == 3 and argv[0] == "validate-spec":
            project = validate_project(_load(argv[1]))
            print(f"SPEC_OK {validate_spec(_load(argv[2]), project)}")
            return 0
    except GovernanceError as exc:
        print(f"REFUSED {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"REFUSED cannot read input: {exc.strerror}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
