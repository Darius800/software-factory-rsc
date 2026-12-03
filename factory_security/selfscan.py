"""Scan a candidate tree against its base and print a decision. Exit 0 only for PASS.

python -m factory_security.selfscan CANDIDATE BASE BIN_DIR PROFILE
"""

import sys
import subprocess
import tempfile
from pathlib import Path

from factory_security.scan import decide, scan


def tracked_paths(root: Path) -> set[str]:
    """Return the exact Git tree paths; fail closed when tree provenance is unavailable."""
    try:
        raw = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"], stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError("cannot enumerate tracked scanner input") from exc
    return {path.decode("utf-8", "strict") for path in raw.split(b"\0") if path}


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    cand, base, bin_dir, profile = Path(argv[0]), Path(argv[1]), Path(argv[2]), argv[3]
    with tempfile.TemporaryDirectory() as w:
        baseline = scan(base, profile, bin_dir, Path(w) / "base", include_paths=tracked_paths(base))
        results = scan(cand, profile, bin_dir, Path(w) / "cand", include_paths=tracked_paths(cand))
    decision = decide(results, profile, baseline=baseline)
    for r in results:
        print(f"{r.tool:12} {r.status:15} exit={r.exit_code} findings={len(r.findings)} {r.reason}")
        for f in r.findings:
            print(f"    [{f.disposition}{' BLOCKING' if f.blocking else ''}] {f.rule} {f.severity} {f.path}:{f.line}")
    print(f"DECISION {decision['verdict']} {'; '.join(decision['reasons'])}")
    return 0 if decision["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
