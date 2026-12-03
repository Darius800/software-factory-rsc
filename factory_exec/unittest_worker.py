"""Core-owned unittest regression runner (FIX-22, D12).

The caller runs this worker with -I from the workspace root inside the
network-denied sandbox. It discovers tests/ exactly as the former inline
launcher did, then writes one protocol v2 result frame with the counts on the
original stdout. Candidate stdout and stderr are diagnostics only: the
supervisor never parses them. Candidate code shares this process, so the
frame is diagnostic evidence, not independent acceptance (see
docs/FIX22_EXECUTORS.md, trust model T1).
"""
import json
import os
import sys
import unittest

FRAME = "\n\x1eFACTORY-ORACLE/2 result "


def main() -> None:
    protocol = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    root = os.getcwd()
    sys.path.insert(0, root)
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(suite)
    counts = {"tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
              "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
              "unexpected_successes": len(result.unexpectedSuccesses)}
    protocol.write(FRAME + json.dumps(counts) + "\n")
    protocol.flush()
    # Exit now: candidate threads or atexit handlers must not change the result.
    os._exit(0)


if __name__ == "__main__":
    main()
