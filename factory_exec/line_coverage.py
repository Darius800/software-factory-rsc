"""Supervisor-side coverage receipts from the isolated, restricted CPython tracer."""
import hashlib
import json
import re
import time
from pathlib import Path

from factory_exec import ExecError
from factory_exec.coverage_worker import METRIC, CoverageRefused, prepare
from factory_exec.oracle import MAX_REQUEST, _candidate_response, judge, validate_tests
from factory_governance.canonical import canonical_bytes, digest
from factory_state.store import MAX_FILE

WORKER = Path(__file__).with_name("coverage_worker.py")
# Aggregate wall-clock limit for one coverage measurement (FIX-22, D16).
COVERAGE_BUDGET = 300.0


def _universe(source, target):
    try:
        return prepare(source, target)[2]
    except (CoverageRefused, ValueError, RecursionError, MemoryError) as exc:
        raise ExecError("NOT_READY: source outside accredited pure Python coverage subset") from exc


def _lines(value):
    return (isinstance(value, list) and all(type(n) is int and n > 0 for n in value)
            and value == sorted(set(value)))


def _identity(source, oracle, contract, path):
    return {"schema_version": "factory.coverage/v2", "metric": METRIC,
            "source_path": path, "source_sha256": hashlib.sha256(source).hexdigest(),
            "oracle_digest": digest(oracle), "minimum_percent": contract["minimum_percent"],
            "case_count": len(oracle["cases"])}


def encode_hits(total, hits):
    """Fixed-width lowercase hex; bit i (LSB first) identifies total[i]."""
    if not _lines(total) or not total or not _lines(hits) or not set(hits) <= set(total):
        raise ExecError("NOT_READY: invalid coverage lines for bitmap")
    selected = set(hits)
    bits = bytearray((len(total) + 7) // 8)
    for i, line in enumerate(total):
        if line in selected:
            bits[i // 8] |= 1 << (i % 8)
    return bits.hex()


def decode_hits(total, bitmap):
    """Reject alternate encodings, wrong length and nonzero padding bits."""
    width = (len(total) + 7) // 8
    if (not _lines(total) or not total or not isinstance(bitmap, str)
            or len(bitmap) != 2 * width or not re.fullmatch(r"[0-9a-f]+", bitmap)):
        raise ExecError("NOT_READY: invalid coverage bitmap")
    raw = bytes.fromhex(bitmap)
    remainder = len(total) % 8
    if remainder and raw[-1] >> remainder:
        raise ExecError("NOT_READY: nonzero coverage bitmap padding")
    return [line for i, line in enumerate(total) if raw[i // 8] & (1 << (i % 8))]


def _status(total, hits, threshold):
    return "PASS" if 100 * len(hits) >= threshold * len(total) else "FAIL"


def validate_report(report, source, oracle, contract, path):
    """Independently verify denominator, source identity, case binding and arithmetic."""
    target = oracle["cases"][0]["function"]
    total = _universe(source, target)
    identity = _identity(source, oracle, contract, path)
    if (not isinstance(report, dict) or set(report) != set(identity) | {"executable_lines", "covered_lines", "cases", "status"}
            or any(report[k] != v or type(report[k]) is not type(v) for k, v in identity.items())
            or not _lines(report["executable_lines"]) or report["executable_lines"] != total
            or not _lines(report["covered_lines"]) or not set(report["covered_lines"]) <= set(total)
            or not isinstance(report["cases"], list) or len(report["cases"]) != len(oracle["cases"])):
        raise ExecError("NOT_READY: invalid coverage receipt")
    union = set()
    for row, case in zip(report["cases"], oracle["cases"]):
        if (not isinstance(row, dict) or set(row) != {"id", "criterion", "covered_bitmap"}
                or row["id"] != case["id"] or row["criterion"] != case["criterion"]):
            raise ExecError("NOT_READY: invalid per-case coverage")
        union.update(decode_hits(total, row["covered_bitmap"]))
    if sorted(union) != report["covered_lines"] or report["status"] != _status(total, union, contract["minimum_percent"]):
        raise ExecError("NOT_READY: coverage arithmetic or case union mismatch")
    # Include the exact durable envelope and LF used by the pipeline.
    # A Git SHA is always 40 characters; its value cannot change the size.
    if len(canonical_bytes({"candidate_sha": "0" * 40, "report": report}) + b"\n") > MAX_FILE:
        raise ExecError("NOT_READY: coverage receipt exceeds ledger limit")
    return report


def measure_coverage(box, source, oracle, contract, path, *, python="/usr/bin/python3",
                     budget=COVERAGE_BUDGET):
    if (contract.get("metric") != METRIC or type(contract.get("minimum_percent")) is not int
            or not 80 <= contract["minimum_percent"] <= 100 or validate_tests(oracle)
            or len({c["function"] for c in oracle["cases"]}) != 1):
        raise ExecError("NOT_READY: unsupported coverage contract")
    target = oracle["cases"][0]["function"]
    total = _universe(source, target)
    identity = _identity(source, oracle, contract, path)
    worker = box.load_trusted("coverage_worker.py", WORKER.read_bytes())
    source_file = box.load_trusted("coverage-source.py", source)
    rows, hits = [], set()
    deadline = time.monotonic() + budget
    for case in oracle["cases"]:
        request = json.dumps({k: case[k] for k in ("args", "kwargs") if k in case}, allow_nan=False)
        if len(request.encode("utf-8")) > MAX_REQUEST:
            raise ExecError("NOT_READY: coverage input too large")
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ExecError("NOT_READY: coverage time budget exhausted")
            result = _candidate_response(box, [python, "-I", "-S", str(worker), str(source_file), target, request],
                                         min(10, remaining))
            if (not isinstance(result, dict) or set(result) != {"source_sha256", "executable_lines", "covered_lines", "response"}
                    or result["source_sha256"] != identity["source_sha256"]
                    or not _lines(result["executable_lines"]) or result["executable_lines"] != total
                    or not _lines(result["covered_lines"]) or not set(result["covered_lines"]) <= set(total)
                    or not isinstance(result["response"], dict) or judge(case, result["response"]).status != "pass"):
                raise ExecError("NOT_READY: coverage execution inconclusive or differs from independent oracle")
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise ExecError("NOT_READY: invalid coverage worker response") from exc
        rows.append({"id": case["id"], "criterion": case["criterion"],
                     "covered_bitmap": encode_hits(total, result["covered_lines"])})
        hits.update(result["covered_lines"])
    report = {**identity, "executable_lines": total, "covered_lines": sorted(hits), "cases": rows,
              "status": _status(total, hits, contract["minimum_percent"])}
    return validate_report(report, source, oracle, contract, path)
