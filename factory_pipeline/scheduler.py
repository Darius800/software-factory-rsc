"""Task Scheduler (v1.1.0): a persistent queue of batch-authorized tasks.

The queue (``.factory/queue.json`` on the trusted control ref) lists registered
specification keys with priorities and dependencies, and names the owner's
batch grant comment (a ``factory-delegation/v1`` grant with ``specs``). The
durable ledger holds every task's state. Selection is a pure function of the
queue, the durable states and the observed human merges:

- a task starts only when its dependencies are merged;
- while other tasks await a human merge, an independent task may start only if
  its write scope cannot overlap theirs;
- one task runs at a time per repository (the ledger lock);
- the scheduler stops on a paused queue, a BLOCKED task, or when nothing is
  eligible.

The scheduler adds no authority: every task it starts is derived from the
owner's batch grant, and each dispatch is reserved once in the ledger.
"""

import re

from factory_governance.policy import scope_conflicts
from factory_pipeline import PipelineError

SCHEMA = "factory.queue/v1"
KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,79}")
NUMBER = re.compile(r"[1-9][0-9]{0,18}")
WAITING_MERGE = ("GO", "READY_FOR_MERGE")
STOPPING = ("BLOCKED",)
FINISHED = ("CANCELLED", "MERGED")


def validate_queue(queue) -> dict:
    if (not isinstance(queue, dict) or set(queue) != {"schema_version", "grant_comment_id", "paused", "tasks"}
            or queue["schema_version"] != SCHEMA or type(queue["paused"]) is not bool
            or not isinstance(queue["grant_comment_id"], str) or not NUMBER.fullmatch(queue["grant_comment_id"])
            or not isinstance(queue["tasks"], list) or not 1 <= len(queue["tasks"]) <= 100):
        raise PipelineError("invalid task queue")
    keys = []
    for row in queue["tasks"]:
        if (not isinstance(row, dict) or set(row) != {"spec_key", "priority", "after"}
                or not isinstance(row["spec_key"], str) or not KEY.fullmatch(row["spec_key"])
                or type(row["priority"]) is not int or not 0 <= row["priority"] <= 999
                or not isinstance(row["after"], list) or len(set(row["after"])) != len(row["after"])):
            raise PipelineError("invalid task queue entry")
        keys.append(row["spec_key"])
    if len(set(keys)) != len(keys):
        raise PipelineError("duplicate task queue entry")
    deps = {row["spec_key"]: list(row["after"]) for row in queue["tasks"]}
    if any(dep not in deps or dep == key for key, after in deps.items() for dep in after):
        raise PipelineError("task queue dependency is unknown or circular")
    visiting, done = set(), set()

    def visit(key):
        if key in done:
            return
        if key in visiting:
            raise PipelineError("task queue dependency is unknown or circular")
        visiting.add(key)
        for dep in deps[key]:
            visit(dep)
        visiting.discard(key)
        done.add(key)
    for key in deps:
        visit(key)
    return queue


def select(queue: dict, states: dict, merged: set, scopes: dict, active: bool) -> tuple[str, str | None]:
    """Return (decision, spec_key). Decisions: start, busy, paused, stopped, waiting, done."""
    validate_queue(queue)
    if queue["paused"]:
        return "paused", None
    if any(states.get(row["spec_key"]) in STOPPING for row in queue["tasks"]):
        return "stopped", None
    if active:
        return "busy", None
    finished = {key for key, state in states.items() if state in FINISHED} | set(merged)
    if all(row["spec_key"] in finished for row in queue["tasks"]):
        return "done", None
    awaiting = [key for key, state in states.items() if state in WAITING_MERGE and key not in merged]
    ordered = sorted(enumerate(queue["tasks"]), key=lambda item: (item[1]["priority"], item[0]))
    for _, row in ordered:
        key = row["spec_key"]
        if states.get(key) is not None:
            continue                                   # started once in this batch
        if any(dep not in merged for dep in row["after"]):
            continue
        if any(_overlaps(scopes[key], scopes[other]) for other in awaiting):
            continue                                   # not provably independent of a pending merge
        return "start", key
    return "waiting", None


def _overlaps(first, second) -> bool:
    return any(path == other or scope_conflicts(path, [other]) or scope_conflicts(other, [path])
               for path in first for other in second)
