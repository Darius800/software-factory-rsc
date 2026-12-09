"""Durable nonce ledger, single active task lock, task/evidence store and audit trail.

Layout of the state ref:
    nonces/<sha256(nonce)>.json          consumed nonces (never removed)
    revoked/<sha256(nonce)>.json         cancellations and revocations
    locks/active-task.json               the one active task of this repository
    tasks/<task_id>/task.json            latest governance task snapshot
    tasks/<task_id>/evidence/<hex>.json  write-once evidence records
    tasks/<task_id>/audit.jsonl          hash-chained audit trail
    tasks/<task_id>/calls/<key>.json     inference receipts (reserved, received, invalid, rejected)
    tasks/<task_id>/recoveries/<key>.json  write-once link from an invalid receipt to its recovery call

Every update is one compare-and-swap commit. A nonce is reserved together with
the repository lock in the same commit, before any inference or execution.
A consumed nonce is never released: cancellations, failures, restarts and
retries cannot reuse it.
"""

import hashlib
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable

from factory_governance.authorization import parse_time
from factory_governance.canonical import canonical_bytes, digest, load_strict
from factory_state import ConflictError, StateError
from factory_state.store import GitHubRefStore, Snapshot

TERMINAL = ("MERGED", "CANCELLED", "BLOCKED", "GO_REJECTED")
RETRIES = 5
TRANSACTION_BACKOFF = 0.2   # seconds, multiplied by the attempt number
CORE_REPOSITORY = "example-owner/software-factory"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def nonce_key(nonce: str) -> str:
    return hashlib.sha256(nonce.encode()).hexdigest()


MAX_RECOVERIES = 2


def recovery_call_key(invalid_key: str, recovery_nonce: str) -> str:
    """A new call key per recovery: never the invalid key and never reused across nonces."""
    return digest({"recovers": invalid_key, "recovery": nonce_key(recovery_nonce)})[7:]


def _run_identity(run: Any) -> dict:
    if (not isinstance(run, dict) or set(run) != {"id", "attempt", "runner"}
            or not isinstance(run["id"], str) or not re.fullmatch(r"[1-9][0-9]*", run["id"])
            or type(run["attempt"]) is not int or run["attempt"] < 1
            or not isinstance(run["runner"], str) or not run["runner"]):
        raise StateError("invalid reserving run identity")
    return {"id": run["id"], "attempt": run["attempt"], "runner": run["runner"]}


def _reservation_run(task_id: str, key: str, run: dict | None) -> dict:
    """Write-once identity of the hosted run and stage runner that reserved a call."""
    return {} if run is None else {f"tasks/{task_id}/reservations/{key}.json": _json(_run_identity(run))}


def _json(data: Any) -> bytes:
    return canonical_bytes(data) + b"\n"


def _revoked(files, key):
    if f"revoked/{key}.json" in files:
        return True
    delegated = files.get(f"delegated/{key}.json")
    return delegated is not None and (
        f"delegations/{load_strict(delegated)['grant_key']}/revoked.json" in files
    )


def core_state_book(core_api: Any, client_repository: str) -> "StateBook":
    """Bind client state to a Core-owned ref, independently of the client API."""
    client = client_repository.lower()
    if not re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", client):
        raise StateError("invalid client repository")
    if core_api.repository.lower() != CORE_REPOSITORY.lower() or client == CORE_REPOSITORY.lower():
        raise StateError("client state requires a separate Core repository credential")
    ref = f"refs/heads/factory-state/{nonce_key(client)}"
    return StateBook(GitHubRefStore(core_api, ref), client_repository)


PROJECT_STATE_REF = "refs/heads/factory-state/ledger"


def project_state_book(project_api: Any, project_repository: str) -> "StateBook":
    """OPS-02: keep a private project's state in a ref of that project (caller context).

    The credential must belong to the project itself. Private changesets,
    agent outputs and evidence then never leave the project repository.
    """
    project = project_repository.lower()
    if not re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", project):
        raise StateError("invalid project repository")
    if project_api.repository.lower() != project or project == CORE_REPOSITORY.lower():
        raise StateError("project state requires the project's own credential")
    return StateBook(GitHubRefStore(project_api, PROJECT_STATE_REF), project_repository)


def state_book(api: Any, client_repository: str) -> "StateBook":
    """Choose the state location from the credential: the project itself or the Core."""
    if api.repository.lower() == client_repository.lower():
        return project_state_book(api, client_repository)
    return core_state_book(api, client_repository)


class _StageBuffer:
    def __init__(self, snapshot: Snapshot):
        self.base = snapshot
        self.files = dict(snapshot.files)

    def snapshot(self) -> Snapshot:
        return Snapshot(self.base.head, dict(self.files))

    def commit(self, expected_head, changes, message):
        for path, data in changes.items():
            if data is None:
                self.files.pop(path, None)
            else:
                self.files[path] = data
        return expected_head

    def changes(self) -> dict[str, bytes | None]:
        return {path: self.files.get(path) for path in self.base.files.keys() | self.files.keys()
                if self.files.get(path) != self.base.files.get(path)}


class StateBook:
    """Domain operations over a CAS store. All writes retry on CAS conflicts and re-check invariants."""

    def __init__(self, store: Any, repository: str, clock: Callable[[], str] = _now):
        self.store, self.repository, self.clock = store, repository, clock

    def _update(self, build: Callable[[dict[str, bytes]], dict[str, bytes | None]], message: str) -> str:
        for _ in range(RETRIES):
            snap = self.store.snapshot()
            changes = build(snap.files)       # raises StateError if an invariant fails on fresh data
            if not changes and snap.head is not None:
                return snap.head
            try:
                return self.store.commit(snap.head, changes, message)
            except ConflictError:
                continue
        raise StateError("state update kept conflicting; giving up", [message])

    def transaction(self, action: Callable[["StateBook"], Any], message: str) -> Any:
        """Commit a stage, its evidence and its lock changes with a single CAS.

        A lost CAS (ConflictError: the ref moved, or a stale read of it) proves that
        nothing was written, so the whole action is replayed on a fresh snapshot,
        like _update: every invariant it checks (task state, lock, revocations,
        quotas, receipts) is re-read and the outcome stays one atomic commit. The
        action only reads and stages ledger data; it must never call a provider,
        so a replay cannot repeat an inference. Other failures, including a write
        of unknown outcome, are not retried.
        """
        for attempt in range(RETRIES):
            buffer = _StageBuffer(self.store.snapshot())
            result = action(StateBook(buffer, self.repository, self.clock))
            changes = buffer.changes()
            if not changes:
                return result
            try:
                self.store.commit(buffer.base.head, changes, message)
                return result
            except ConflictError:
                if attempt == RETRIES - 1:
                    raise
                time.sleep(TRANSACTION_BACKOFF * (attempt + 1))   # let a lagging ref read converge
        raise StateError("transaction retry loop exhausted", [message])

    def call_receipt(self, task_id: str, key: str) -> dict | None:
        path = f"tasks/{task_id}/calls/{key}.json"
        raw = self.store.snapshot().files.get(path)
        return load_strict(raw) if raw else None

    def admit_run(self, task_id, run_id, attempt, day, project_limit, *, grant_key=None, grant_limit=None):
        if (not re.fullmatch(r"[1-9][0-9]*", run_id) or type(attempt) is not int or attempt < 1
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day)):
            raise StateError("invalid hosted run identity")
        prefix = f"runs/{day}/"
        path = f"{prefix}{run_id}-{attempt}.json"
        record = _json({"task_id": task_id, "grant_key": grant_key})

        def build(files):
            if path in files:
                if files[path] != record:
                    raise StateError("hosted run already bound to another task")
                return {}
            admitted = [raw for name, raw in files.items() if name.startswith(prefix)]
            if len(admitted) >= project_limit:
                raise StateError("project daily run budget exhausted")
            if grant_limit is not None and sum(
                load_strict(raw)["grant_key"] == grant_key for raw in admitted
            ) >= grant_limit:
                raise StateError("delegation daily run budget exhausted")
            return {path: record}

        self._update(build, f"factory: admit hosted run for {task_id}")

    def record_call(self, task_id: str, key: str, snapshot: dict, auth: dict,
                    response: dict | None = None, *, failure: dict | None = None,
                    limit: int | None = None, run: dict | None = None) -> None:
        if failure is not None and (response is not None or failure.get("outcome") not in ("invalid", "rejected")):
            raise StateError("invalid terminal inference receipt")
        path = f"tasks/{task_id}/calls/{key}.json"
        auth_digest = digest(auth)

        def build(files):
            lock = load_strict(files.get("locks/active-task.json", b"null"))
            task = load_strict(files.get(f"tasks/{task_id}/task.json", b"null"))
            if (not lock or lock["task_id"] != task_id or lock["authorization_digest"] != auth_digest
                    or task != snapshot
                    or _revoked(files, nonce_key(auth["nonce"]))
                    or parse_time(self.clock()) >= parse_time(auth["expires_at"])):
                raise StateError("inference call lacks durable authority")
            previous = load_strict(files.get(path, b"null"))
            if response is None and failure is None:
                if previous is not None:
                    raise StateError("inference already reserved")
                prefix = f"tasks/{task_id}/calls/"
                if limit is not None and sum(name.startswith(prefix) for name in files) >= limit:
                    raise StateError("task inference budget exhausted")
                return {path: _json({"status": "reserved"}), **_reservation_run(task_id, key, run)}
            if previous != {"status": "reserved"}:
                raise StateError("inference receipt already recorded or no call reserved")
            if f"tasks/{task_id}/recoveries/{key}.json" in files:
                # An authorized recovery replaced this reservation; its outcome stays unknown forever.
                raise StateError("reservation superseded by an authorized recovery")
            if failure is not None:
                return {path: _json({"status": failure["outcome"], "diagnostic": failure}),
                        **self._audit_changes(files, task_id, "inference_failed", failure)}
            return {path: _json({"status": "received", "response": response})}

        self._update(build, f"factory: record inference for {task_id}")

    def record_tester_ready(self, task_id, call_key, auth, schedule):
        """Publish the start schedule once for the current reserved Tester call."""
        path = f"tasks/{task_id}/tester-ready.json"

        def build(files):
            task = load_strict(files.get(f"tasks/{task_id}/task.json", b"null"))
            call = load_strict(files.get(f"tasks/{task_id}/calls/{call_key}.json", b"null"))
            lock = load_strict(files.get("locks/active-task.json", b"null"))
            if (path in files or not task or task["state"] != "AUTHORIZED" or digest(task)[7:] != call_key
                    or call != {"status": "reserved"} or not lock or lock["task_id"] != task_id
                    or lock["authorization_digest"] != digest(auth) or _revoked(files, nonce_key(auth["nonce"]))
                    or not parse_time(self.clock()) < parse_time(schedule["start_utc"]) < parse_time(auth["expires_at"])):
                raise StateError("Tester schedule lacks a fresh authorized reservation")
            return {path: _json(schedule)}

        self._update(build, f"factory: schedule Tester revocation trial for {task_id}")

    def record_live_revocation(self, task_id, call_key, proof):
        """Record observation only. The reserved call remains non-replayable."""
        def build(files):
            task = load_strict(files.get(f"tasks/{task_id}/task.json", b"null"))
            call = load_strict(files.get(f"tasks/{task_id}/calls/{call_key}.json", b"null"))
            if (not task or task["state"] != "AUTHORIZED" or digest(task)[7:] != call_key
                    or call != {"status": "reserved"}):
                raise StateError("live revocation proof lacks the reserved Tester call")
            return self._audit_changes(files, task_id, "tester_revoked_in_flight", proof)

        self._update(build, f"factory: attest Tester revocation for {task_id}")

    # ---- authorized recovery of a terminally invalid inference --------------------

    def call_receipt_sha256(self, task_id: str, key: str) -> str | None:
        raw = self.store.snapshot().files.get(f"tasks/{task_id}/calls/{key}.json")
        return hashlib.sha256(raw).hexdigest() if raw else None

    def unknown_outcome(self, task_id: str, key: str) -> dict | None:
        """The diagnostic the reserving run durably recorded for a call of unknown outcome, if any."""
        raw = self.store.snapshot().files.get(f"tasks/{task_id}/outcomes/{key}.json")
        return load_strict(raw) if raw else None

    def record_unknown_outcome(self, task_id: str, key: str, snapshot: dict, auth: dict,
                               diagnostic: dict, run: dict) -> None:
        """Bind an unknown-outcome diagnostic to the reservation made by this same run.

        Observation only: the reservation stays reserved, consumed and
        non-replayable. Written at most once, and only by the run whose
        identity was stored with the reservation.
        """
        auth_digest = digest(auth)
        if diagnostic.get("outcome") != "unknown" or not isinstance(diagnostic.get("code"), str):
            raise StateError("only an outcome unknown diagnostic can be recorded")
        record = {"code": diagnostic["code"], "outcome": "unknown", "run": _run_identity(run)}
        calls, outcome = f"tasks/{task_id}/calls/{key}.json", f"tasks/{task_id}/outcomes/{key}.json"

        def build(files):
            lock = load_strict(files.get("locks/active-task.json", b"null"))
            task = load_strict(files.get(f"tasks/{task_id}/task.json", b"null"))
            if (not lock or lock["task_id"] != task_id or lock["authorization_digest"] != auth_digest
                    or task != snapshot or _revoked(files, nonce_key(auth["nonce"]))
                    or parse_time(self.clock()) >= parse_time(auth["expires_at"])):
                raise StateError("unknown outcome lacks durable task authority")
            if outcome in files or f"tasks/{task_id}/recoveries/{key}.json" in files:
                raise StateError("unknown outcome already recorded or recovered")
            reserved_by = files.get(f"tasks/{task_id}/reservations/{key}.json")
            if (load_strict(files.get(calls, b"null")) != {"status": "reserved"} or reserved_by is None
                    or load_strict(reserved_by) != record["run"]):
                raise StateError("call not reserved by this run or reserved by another run")
            return {outcome: _json(record),
                    **self._audit_changes(files, task_id, "inference_outcome_unknown",
                                          {"call_key": key, **record})}

        self._update(build, f"factory: record unknown outcome for {task_id}")

    def reserve_dispatch(self, task_id: str, spec_key: str, grant_digest: str, parent_run: str,
                         stale_after_seconds: int = 3600) -> None:
        """Reserve the scheduler's start of one batch task, once.

        Refused while any task holds the repository lock, when the task already
        exists, or when a recent unclaimed reservation is pending. A reservation
        that was never claimed (the dispatch did not start) may be replaced after
        ``stale_after_seconds``.
        """
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", task_id) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", spec_key)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", grant_digest)
                or not re.fullmatch(r"[1-9][0-9]*", parent_run)):
            raise StateError("invalid dispatch reservation")
        path = f"scheduler/dispatched/{task_id}.json"

        def build(files):
            if "locks/active-task.json" in files:
                raise StateError("another task is active in this repository")
            if f"tasks/{task_id}/task.json" in files:
                raise StateError("batch task already started")
            existing = files.get(path)
            if existing is not None:
                record = load_strict(existing)
                # A reservation that never started (unclaimed), or whose claiming run never
                # authorized the task (no task.json, no lock), may be replaced once stale.
                since = record.get("claimed_at") or record["at"]
                age = (parse_time(self.clock()) - parse_time(since)).total_seconds()
                if age < stale_after_seconds:
                    raise StateError("dispatch already reserved")
            record = {"task_id": task_id, "spec_key": spec_key, "grant_digest": grant_digest,
                      "parent": parent_run, "at": self.clock(), "claimed": None}
            return {path: _json(record)}

        self._update(build, f"factory: reserve dispatch of {task_id}")

    def claim_dispatch(self, task_id: str, spec_key: str, grant_digest: str, run_id: str, parent_run: str) -> None:
        """Bind a scheduler-dispatched run to its reservation as wave 1, once."""
        path = f"scheduler/dispatched/{task_id}.json"
        wave = f"tasks/{task_id}/continuations/1.json"

        def build(files):
            existing = files.get(path)
            if existing is None:
                raise StateError("no scheduler reservation for this task")
            record = load_strict(existing)
            if (record["spec_key"] != spec_key or record["grant_digest"] != grant_digest
                    or record["parent"] != parent_run):
                raise StateError("scheduler reservation differs from this dispatch")
            if record["claimed"] is not None:
                if record["claimed"] == run_id:
                    return {}
                raise StateError("continuation replay", ["dispatch already claimed by another run"])
            claimed = {**record, "claimed": run_id, "claimed_at": self.clock()}
            return {path: _json(claimed),
                    wave: _json({"run": run_id, "parent": parent_run, "wave": 1, "at": self.clock()})}

        self._update(build, f"factory: claim dispatch of {task_id}")

    def record_resume(self, task_id: str, spec_key: str, comment_id: str, next_wave: str, run_id: str) -> None:
        """Where a waiting task resumes: read by the review-event relay, which adds no
        authority (the engine still admits the dispatched wave against this ledger)."""
        if (not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", spec_key) or not re.fullmatch(r"[1-9][0-9]*", comment_id)
                or not re.fullmatch(r"attempt-[23]", next_wave) or not re.fullmatch(r"[1-9][0-9]*", run_id)):
            raise StateError("invalid resume record")
        record = {"spec_key": spec_key, "comment_id": comment_id, "next_wave": next_wave, "parent_run": run_id}
        self._update(lambda files: {f"tasks/{task_id}/dispatch.json": _json(record)},
                     f"factory: record resume point for {task_id}")

    def resume_record(self, task_id: str) -> dict | None:
        raw = self.store.snapshot().files.get(f"tasks/{task_id}/dispatch.json")
        return load_strict(raw) if raw else None

    def continuation_runs(self, task_id: str) -> frozenset[str]:
        """Run IDs durably admitted as automatic continuations of this task."""
        prefix = f"tasks/{task_id}/continuations/"
        return frozenset(load_strict(raw)["run"] for name, raw in self.store.snapshot().files.items()
                         if name.startswith(prefix))

    def admit_continuation(self, task_id: str, wave: int, run_id: str, parent_run: str, auth: dict,
                           max_waves: int, follow_up: frozenset[str]) -> None:
        """Admit a github-actions[bot] run as wave `wave` of an owner-authorized task, once.

        The owner's durable task authorization is the trust root. A continuation
        adds no authority: it may only advance the next permitted wave of the
        same task while its lock, authorization and follow-up state hold. The
        parent must be a run already admitted for this task. Each wave admits
        exactly one run (replays and duplicate dispatches are refused).
        """
        if (type(wave) is not int or not 2 <= wave <= max_waves or not re.fullmatch(r"[1-9][0-9]*", run_id)
                or not re.fullmatch(r"[1-9][0-9]*", parent_run) or run_id == parent_run):
            raise StateError("invalid continuation request")
        prefix = f"tasks/{task_id}/continuations/"
        path = f"{prefix}{wave}.json"
        auth_digest = digest(auth)

        def build(files):
            existing = files.get(path)
            if existing is not None:
                record = load_strict(existing)
                if record["run"] == run_id and record["parent"] == parent_run:
                    return {}                                  # later stage job of the same run
                raise StateError("continuation replay", ["wave already admitted for another run"])
            lock = load_strict(files.get("locks/active-task.json", b"null"))
            task = load_strict(files.get(f"tasks/{task_id}/task.json", b"null"))
            if (not lock or lock["task_id"] != task_id or lock["authorization_digest"] != auth_digest
                    or not task or _revoked(files, nonce_key(auth["nonce"]))
                    or parse_time(self.clock()) >= parse_time(auth["expires_at"])):
                raise StateError("continuation lacks durable task authority")
            if task["state"] not in follow_up:
                raise StateError("task state does not need a continuation", [task["state"]])
            if any(name.startswith(prefix) and int(name[len(prefix):-5]) >= wave for name in files):
                raise StateError("continuation wave out of order")
            if wave > 2 and f"{prefix}{wave - 1}.json" not in files:
                raise StateError("continuation chain is broken")
            parents = [load_strict(raw) for name, raw in files.items()
                       if name.startswith("runs/") and name.split("/")[-1].startswith(parent_run + "-")]
            if not parents or any(row["task_id"] != task_id for row in parents):
                raise StateError("continuation parent is not a run of this task")
            record = {"run": run_id, "parent": parent_run, "wave": wave, "at": self.clock()}
            return {path: _json(record),
                    **self._audit_changes(files, task_id, "continuation_admitted", record)}

        self._update(build, f"factory: admit continuation {wave} for {task_id}")

    def admitted_run_task(self, run_id: str, attempt: int) -> str | None:
        """The task a hosted run attempt was durably admitted for, if any."""
        suffix = f"/{run_id}-{attempt}.json"
        found = {load_strict(raw)["task_id"] for name, raw in self.store.snapshot().files.items()
                 if name.startswith("runs/") and name.endswith(suffix)}
        return found.pop() if len(found) == 1 else None

    def recovered_call(self, task_id: str, key: str) -> str | None:
        """The call key that an authorized recovery reserved for an invalid receipt, if any."""
        raw = self.store.snapshot().files.get(f"tasks/{task_id}/recoveries/{key}.json")
        return load_strict(raw)["call_key"] if raw else None

    def reserve_recovery(self, task_id: str, invalid_key: str, recovery: dict, snapshot: dict, auth: dict,
                         *, limit: int | None = None, run: dict | None = None) -> str:
        """Consume a recovery nonce and reserve one independent call, in a single CAS commit.

        The invalid receipt stays byte-identical. Each invalid receipt admits at
        most one recovery, each recovery nonce is consumed once, and a task admits
        at most MAX_RECOVERIES recoveries within its inference budget.

        A block with ``reserved_receipt`` recovers a reserved call of unknown
        outcome: that reservation stays byte-identical, still counts against
        the inference budget, and can no longer receive a receipt.
        """
        unknown = "reserved_receipt" in recovery
        bound = recovery["reserved_receipt" if unknown else "invalid_receipt"]
        rkey = nonce_key(recovery["nonce"])
        call_key = recovery_call_key(invalid_key, recovery["nonce"])
        calls = f"tasks/{task_id}/calls/"
        marker = f"tasks/{task_id}/recoveries/{invalid_key}.json"
        auth_digest, recovery_digest = digest(auth), digest(recovery)

        def build(files):
            lock = load_strict(files.get("locks/active-task.json", b"null"))
            task = load_strict(files.get(f"tasks/{task_id}/task.json", b"null"))
            now = parse_time(self.clock())
            if (not lock or lock["task_id"] != task_id or lock["authorization_digest"] != auth_digest
                    or task != snapshot or _revoked(files, nonce_key(auth["nonce"]))
                    or now >= parse_time(auth["expires_at"])):
                raise StateError("recovery lacks durable task authority")
            if (recovery["task_id"] != task_id or recovery["authorization_digest"] != auth_digest
                    or bound["key"] != invalid_key
                    or now < parse_time(recovery["issued_at"]) or now >= parse_time(recovery["expires_at"])
                    or parse_time(recovery["expires_at"]) > parse_time(auth["expires_at"])):
                raise StateError("recovery authorization is not bound to this receipt or is not current")
            if f"nonces/{rkey}.json" in files:
                raise StateError("recovery replay", ["nonce already consumed"])
            if _revoked(files, rkey):
                raise StateError("recovery authorization revoked")
            if marker in files:
                raise StateError("receipt already recovered")
            raw = files.get(f"{calls}{invalid_key}.json")
            if unknown:
                if raw is None or load_strict(raw) != {"status": "reserved"}:
                    raise StateError("no reserved receipt of unknown outcome to recover")
                if hashlib.sha256(raw).hexdigest() != bound["sha256"]:
                    raise StateError("reserved receipt differs from the authorized one")
                # The diagnostic must come from the run that made this reservation, not any failed run.
                observed = load_strict(files.get(f"tasks/{task_id}/outcomes/{invalid_key}.json", b"null"))
                reserved_by = load_strict(files.get(f"tasks/{task_id}/reservations/{invalid_key}.json", b"null"))
                failed = recovery["failed_run"]
                if (not observed or not reserved_by or observed["run"] != reserved_by
                        or observed["code"] != bound["code"]
                        or {"id": failed["id"], "attempt": failed["attempt"]}
                        != {"id": reserved_by["id"], "attempt": reserved_by["attempt"]}):
                    raise StateError("unknown outcome is not bound to the authorized run")
            else:
                if raw is None or load_strict(raw).get("status") != "invalid":
                    raise StateError("no invalid receipt to recover")
                if hashlib.sha256(raw).hexdigest() != bound["sha256"]:
                    raise StateError("invalid receipt differs from the authorized one")
                if load_strict(raw)["diagnostic"]["code"] != bound["code"]:
                    raise StateError("invalid receipt code differs from the authorized one")
            if sum(name.startswith(f"tasks/{task_id}/recoveries/") for name in files) >= MAX_RECOVERIES:
                raise StateError("task recovery budget exhausted")
            if f"{calls}{call_key}.json" in files:
                raise StateError("recovery call already reserved")
            if limit is not None and sum(name.startswith(calls) for name in files) >= limit:
                raise StateError("task inference budget exhausted")
            data = {"invalid_key": invalid_key, "call_key": call_key, "recovery_digest": recovery_digest}
            if unknown:
                data = {"reserved_key": invalid_key, "call_key": call_key, "recovery_digest": recovery_digest,
                        "code": bound["code"], "failed_run": recovery["failed_run"]}
            return {f"nonces/{rkey}.json": _json({"task_id": task_id, "kind": "audit-recovery",
                                                   "authorization_digest": recovery_digest,
                                                   "repository": self.repository, "at": self.clock()}),
                    marker: _json({"call_key": call_key, "recovery_digest": recovery_digest,
                                   "invalid_receipt_sha256": bound["sha256"]}),
                    f"{calls}{call_key}.json": _json({"status": "reserved"}),
                    **_reservation_run(task_id, call_key, run),
                    **self._audit_changes(files, task_id,
                                          "unknown_recovery_reserved" if unknown else "recovery_reserved", data)}

        self._update(build, f"factory: reserve recovery for {task_id}")
        return call_key

    # ---- nonces and lock -------------------------------------------------------

    def reserve(self, nonce: str, task_id: str, authorization_digest: str) -> str:
        key = nonce_key(nonce)

        def build(files):
            if f"nonces/{key}.json" in files:
                raise StateError("authorization replay", ["nonce already consumed"])
            if f"revoked/{key}.json" in files:
                raise StateError("authorization revoked")
            lock = files.get("locks/active-task.json")
            if lock is not None:
                holder = load_strict(lock)
                raise StateError("another task is active in this repository", [holder["task_id"]])
            record = {"task_id": task_id, "authorization_digest": authorization_digest,
                      "repository": self.repository, "at": self.clock()}
            return {f"nonces/{key}.json": _json(record), "locks/active-task.json": _json(record),
                    **self._audit_changes(files, task_id, "reserved", {"authorization_digest": authorization_digest})}
        return self._update(build, f"factory: reserve task {task_id}")

    def revoke(self, nonce: str, by: str, reason: str) -> str:
        key = nonce_key(nonce)

        def build(files):
            if f"revoked/{key}.json" in files:
                return {}
            if f"publishing/{key}.json" in files:
                raise StateError("publication already committed to the candidate ref")
            return {f"revoked/{key}.json": _json({"by": by, "reason": reason, "at": self.clock()})}
        return self._update(build, "factory: revoke authorization")

    def is_revoked(self, nonce: str) -> bool:
        return _revoked(self.store.snapshot().files, nonce_key(nonce))

    def active_task(self) -> dict | None:
        raw = self.store.snapshot().files.get("locks/active-task.json")
        return load_strict(raw) if raw else None

    def claim_publication(self, nonce: str, task_id: str, auth_digest: str,
                          branch: str, head: str, expected_state: str | None) -> str:
        key = nonce_key(nonce)
        path = f"publishing/{key}.json"
        record = _json({"task_id": task_id, "branch": branch, "head": head})

        def build(files):
            lock = load_strict(files.get("locks/active-task.json", b"null"))
            nonce_record = load_strict(files.get(f"nonces/{key}.json", b"null"))
            task = load_strict(files.get(f"tasks/{task_id}/task.json", b"null"))
            if (not lock or lock != nonce_record or lock["task_id"] != task_id
                    or lock["authorization_digest"] != auth_digest
                    or (task["state"] if task else None) != expected_state
                    or _revoked(files, key)):
                raise StateError("publication lost durable authority")
            if path in files and files[path] != record:
                raise StateError("publication intent differs from the recorded candidate")
            return {path: record}

        return self._update(build, f"factory: claim publication for {task_id}")

    def publication_intent(self, nonce: str) -> dict | None:
        raw = self.store.snapshot().files.get(f"publishing/{nonce_key(nonce)}.json")
        return load_strict(raw) if raw else None

    def finish_publication(self, nonce: str, task_id: str, branch: str, head: str,
                           *, release: bool = False, published: bool = True) -> str:
        path = f"publishing/{nonce_key(nonce)}.json"
        record = _json({"task_id": task_id, "branch": branch, "head": head})

        def build(files):
            if files.get(path) != record:
                raise StateError("publication receipt differs from the recorded intent")
            changes = {path: None, **self._audit_changes(
                files, task_id, "published" if published else "publication_abandoned",
                {"branch": branch, "head": head})}
            if release:
                changes["locks/active-task.json"] = None
            return changes

        return self._update(build, f"factory: confirm publication for {task_id}")

    def release(self, task_id: str, final_state: str) -> str:
        def build(files):
            lock = files.get("locks/active-task.json")
            if lock is None or load_strict(lock)["task_id"] != task_id:
                raise StateError("lock not held by this task", [task_id])
            return {"locks/active-task.json": None,
                    **self._audit_changes(files, task_id, "released", {"final_state": final_state})}
        return self._update(build, f"factory: release task {task_id}")

    # ---- task state, evidence, audit -----------------------------------------------

    def save_task(self, task_id: str, task: dict[str, Any], expected_state: str | None) -> str:
        """Persist the task snapshot only if the stored state is the one the caller started from."""
        def build(files):
            lock = files.get("locks/active-task.json")
            if lock is None or load_strict(lock)["task_id"] != task_id:
                raise StateError("task does not hold the repository lock", [task_id])
            current = files.get(f"tasks/{task_id}/task.json")
            stored = load_strict(current)["state"] if current else None
            if stored != expected_state:
                raise StateError("task state changed concurrently", [f"expected {expected_state}, found {stored}"])
            return {f"tasks/{task_id}/task.json": _json(task),
                    **self._audit_changes(files, task_id, "state", {"from": expected_state, "to": task["state"]})}
        return self._update(build, f"factory: task {task_id} -> {task['state']}")

    def load_task(self, task_id: str) -> dict | None:
        raw = self.store.snapshot().files.get(f"tasks/{task_id}/task.json")
        return load_strict(raw) if raw else None

    def add_evidence(self, task_id: str, record: dict[str, Any], producer: dict[str, Any]) -> str:
        """Write-once evidence. producer = provenance facts recorded by the trusted job (run, job, workflow)."""
        d = digest(record)[7:]

        def build(files):
            path = f"tasks/{task_id}/evidence/{d}.json"
            if path in files:
                raise StateError("evidence already recorded", [d])
            return {path: _json({"record": record, "producer": producer}),
                    **self._audit_changes(files, task_id, "evidence", {"digest": d, "kind": record["kind"]})}
        self._update(build, f"factory: evidence {record['kind']} for {task_id}")
        return d

    def evidence(self, task_id: str) -> dict[str, dict]:
        prefix = f"tasks/{task_id}/evidence/"
        return {p[len(prefix):-5]: load_strict(b) for p, b in self.store.snapshot().files.items()
                if p.startswith(prefix)}

    def audit(self, task_id: str) -> list[dict]:
        raw = self.store.snapshot().files.get(f"tasks/{task_id}/audit.jsonl", b"")
        return [load_strict(line) for line in raw.splitlines() if line]

    def verify_audit(self, task_id: str) -> list[str]:
        errors, prev = [], None
        for i, entry in enumerate(self.audit(task_id)):
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry.get("prev") != prev:
                errors.append(f"entry {i}: chain broken")
            if entry.get("hash") != digest(body):
                errors.append(f"entry {i}: hash mismatch")
            prev = entry.get("hash")
        return errors

    def _audit_changes(self, files: dict[str, bytes], task_id: str, event: str, data: dict) -> dict[str, bytes]:
        path = f"tasks/{task_id}/audit.jsonl"
        raw = files.get(path, b"")
        lines = [ln for ln in raw.splitlines() if ln]
        prev = load_strict(lines[-1])["hash"] if lines else None
        body = {"seq": len(lines), "event": event, "data": data, "at": self.clock(), "prev": prev}
        body["hash"] = digest(body)
        return {path: raw + _json(body)}


class DurableNonceLedger:
    """governance.NonceLedger backed by StateBook. consume() also takes the repository lock."""

    durable = True

    def __init__(self, book: StateBook, task_id: str, authorization_digest: str):
        self.book, self.task_id, self.authorization_digest = book, task_id, authorization_digest

    def consume(self, nonce: str) -> bool:
        try:
            self.book.reserve(nonce, self.task_id, self.authorization_digest)
        except StateError as exc:
            if "replay" in str(exc):
                return False
            raise
        return True
