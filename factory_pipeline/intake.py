"""Admit a direct owner routing request. Sandbox authority is checked separately."""
import os
import re
import subprocess
from pathlib import Path

from factory_governance.canonical import load_strict
from factory_pipeline import PipelineError
from factory_pipeline.registry import registered_task

KEY = r"[a-z0-9][a-z0-9-]{0,79}"
NUMBER = r"[1-9][0-9]{0,18}"
CORE_REPO = "example-owner/software-factory"
PUSH_REF = "refs/heads/feat/factory-final-01"
SHA = r"[0-9a-f]{40}"
CONTINUATION_ACTOR = "github-actions[bot]"


def parse_push_command(message):
    if not isinstance(message, str):
        raise PipelineError("missing push routing command")
    match = re.fullmatch(rf"factory (run|cancel) ({KEY}) ({KEY}) ({NUMBER})", message.rstrip("\n"))
    if not match:
        raise PipelineError("push requires one exact routing command")
    return match.groups()


def route_push(event, actor, ref, head_sha, parent_sha, unchanged_tree):
    """A dispatch request, not an authorization. Only an empty one-parent commit."""
    head = event.get("head_commit") or {}
    sender = event.get("sender") or {}
    commits = event.get("commits")
    if (ref != PUSH_REF or event.get("ref") != ref
            or (event.get("repository") or {}).get("full_name") != CORE_REPO
            or not isinstance(head_sha, str) or not re.fullmatch(SHA, head_sha)
            or not isinstance(parent_sha, str) or not re.fullmatch(SHA, parent_sha)
            or event.get("after") != head_sha or event.get("before") != parent_sha
            or head.get("id") != head_sha or head_sha == parent_sha
            or unchanged_tree is not True
            or any(event.get(flag) is not False for flag in ("created", "deleted", "forced"))
            or sender.get("login") != actor or sender.get("type") != "User"
            or not isinstance(commits, list) or len(commits) != 1
            or not isinstance(commits[0], dict) or commits[0].get("id") != head_sha
            or commits[0].get("message") != head.get("message")):
        raise PipelineError("untrusted or non-empty push routing request")
    operation, project, spec, comment = parse_push_command(head.get("message"))
    registration = registered_task(project, spec)
    if actor != registration.owner or ref not in registration.controller_refs:
        raise PipelineError("push owner or ref differs from registration")
    return operation, project, spec, comment


def _git(*args):
    result = subprocess.run(["git", *args], stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=10, check=False)
    if result.returncode or len(result.stdout) > 1024:
        raise PipelineError("cannot prove empty routing commit")
    return result.stdout.decode("ascii").strip()


def owner_command(event, actor: str, pattern: str) -> tuple[str, ...]:
    issue = event.get("issue") or {}
    sender = event.get("sender") or {}
    label = (event.get("label") or {}).get("name")
    if (event.get("action") != "labeled" or "pull_request" in issue
            or sender.get("login") != actor or sender.get("type") != "User"
            or label not in ("factory:plan", "factory:run", "factory:cancel")
            or not isinstance(issue.get("body"), str)):
        raise PipelineError("request requires a direct owner label on an issue")
    matches = [match for line in issue["body"].splitlines()
               if (match := re.fullmatch(pattern, line.strip()))]
    if len(matches) != 1 or not matches[0].group(0).startswith("factory " + label.split(":")[1] + " "):
        raise PipelineError("issue command does not match owner label")
    return matches[0].groups()


def route(event, actor, ref):
    operation, project, spec, comment = owner_command(
        event, actor, rf"factory (run|cancel) ({KEY}) ({KEY}) ({NUMBER})")
    registration = registered_task(project, spec)
    if actor != registration.owner or ref not in registration.controller_refs:
        raise PipelineError("owner or controller ref does not match registered project")
    return operation, project, spec, comment


def main():
    from factory_pipeline.deployment import execution_context
    context = execution_context(os.environ)
    if context.mode == "project" and os.environ.get("GITHUB_EVENT_NAME") == "push":
        raise PipelineError("push routing is available only in the Core context")
    actor, ref = os.environ["GITHUB_ACTOR"], os.environ["GITHUB_REF"]
    if os.environ["GITHUB_EVENT_NAME"] == "issues":
        values = route(load_strict(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()), actor, ref)
    elif os.environ["GITHUB_EVENT_NAME"] == "push":
        event = load_strict(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        parents = _git("rev-list", "--parents", "-n", "1", "HEAD").split()
        if len(parents) != 2 or parents[0] != os.environ["GITHUB_SHA"]:
            raise PipelineError("routing commit must have exactly one parent")
        values = route_push(event, actor, ref, parents[0], parents[1],
                            _git("rev-parse", "HEAD^{tree}") == _git("rev-parse", "HEAD^1^{tree}"))
    elif os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        values = tuple(os.environ[name] for name in ("FACTORY_OPERATION", "FACTORY_PROJECT_ID",
                                                       "FACTORY_SPEC_KEY", "FACTORY_COMMENT_ID"))
        operation, project, spec, comment = values
        if operation not in ("run", "cancel", "schedule") or not re.fullmatch(NUMBER, comment):
            raise PipelineError("invalid dispatch operation or authorization ID")
        registration = registered_task(project, spec)
        if ref not in registration.controller_refs:
            raise PipelineError("untrusted dispatch context")
        if actor == CONTINUATION_ACTOR:
            # Job-token dispatches of a parent run: a continuation wave, a scheduler
            # dispatch (wave 1) or a scheduler pass. The stage jobs admit them against
            # the durable ledger; nothing here grants authority.
            parent = os.environ.get("FACTORY_PARENT_RUN", "")
            if (os.environ.get("GITHUB_TRIGGERING_ACTOR") != CONTINUATION_ACTOR
                    or not re.fullmatch(NUMBER, parent)
                    or operation == "cancel"
                    or (operation == "run" and not re.fullmatch(r"attempt-[123]", os.environ.get("FACTORY_WAVE", "")))):
                raise PipelineError("untrusted continuation dispatch")
        elif actor != registration.owner:
            raise PipelineError("untrusted dispatch context")
    else:
        raise PipelineError("unsupported routing event")
    if (context.mode == "project"
            and registered_task(values[1], values[2]).project["repository"].lower() != context.repository.lower()):
        raise PipelineError("routed project differs from the calling repository")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as outputs:
        for key, value in zip(("operation", "project", "spec_key", "comment_id"), values):
            outputs.write(f"{key}={value}\n")


if __name__ == "__main__":
    main()
