#!/usr/bin/env python3
"""Compile an owner-reviewed batch into reusable project configuration, offline.

Run from the root of the reviewed RSC engine checkout. Nothing is pushed,
no secrets are read and no authorization is posted. Input uses an explicit
per-project profile and full reviewed specifications, not a fixture repository.
"""
from __future__ import annotations
import argparse
import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from factory_governance.canonical import digest, load_strict
from factory_governance.policy import CORE_POLICY, policy_digest
from factory_governance.project import validate_project
from factory_governance.delegation import validate_delegation, check_delegated_spec, spec_content_digest
from factory_pipeline.registry import registered_task, TOOLCHAINS
from factory_pipeline.scheduler import validate_queue
from factory_state.delegation import delegation_comment

AGENTS = [
    ("architect", "factory-architect", "human", "human", "owner", "human"),
    ("tester", "factory-tester", "model", "opencode", "deepseek-v4.1-flash", "deepseek"),
    ("developer", "factory-developer", "model", "anthropic", "claude-sonnet", "anthropic"),
    ("reviewer", "factory-reviewer", "model", "openai", "codex", "openai"),
    ("auditor", "factory-auditor", "model", "opencode", "mimo-v2.6-pro", "xiaomi"),
    ("executor", "factory-executor", "tool", "deterministic", "factory-executor", "deterministic"),
]
OPS = ("generate_tests", "implement", "verify", "review", "publish_branch")


def write_json(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode())


def compile_batch(profile, tasks, target, engine_sha, *, now=None):
    """Use the real validators, and leave the queue paused until an owner grant."""
    if not re.fullmatch(r"[0-9a-f]{40}", engine_sha):
        raise ValueError("a reviewed full engine SHA is required")
    if target.exists():
        raise ValueError("output directory must be new; never overwrite active configuration")
    repository = profile["repository"]
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("repository must be owner/name")
    owner = repository.split("/")[0]
    key = profile["project_key"]
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", key):
        raise ValueError("invalid project key")
    toolchain = profile["toolchain"]
    language = TOOLCHAINS[toolchain][0]
    if not 1 <= len(tasks) <= 100:
        raise ValueError("batch must contain 1..100 tasks")
    # Use one conventional profile. Legacy schema still names the optional
    # Auditor; it is disabled in this registration, never invoked by default.
    project = {"schema_version":"factory.project/v1", "project":{"id":key,"name":profile.get("name", repository)},
               "repository":repository,"authorized_branch":profile.get("base_branch","main"),
               "profile":"standard","language":language,"adapter":language,
               "protected_paths":sorted(set(CORE_POLICY["protected_paths"] + profile.get("protected_paths", []) +
                    ["**/package.json", "**/composer.json", "**/pom.xml", "**/build.gradle", "**/build.gradle.kts",
                     "**/pyproject.toml", "**/requirements*.txt", "**/tsconfig*.json", "**/*.config.*"])),
               "agents":[dict(zip(("role","identity","kind","provider","model","model_family"), row)) for row in AGENTS],
               "required_validations":CORE_POLICY["required_validations"]["standard"],
               "max_rework":profile.get("max_rework",2),
               "budget":profile.get("budget",{"max_runs_per_day":10,"max_minutes_per_run":60,"max_agent_invocations_per_task":8}),
               "human_approval":{"approvers":[owner],"min_approvals":1,"require_codeowner":False},"auto_merge":False}
    # Existing caller trusts owner == repository_owner. Organization repos need
    # a distinct authorization policy and are not claimed as supported here.
    validate_project(project)
    agents = {a["role"]:a["identity"] for a in project["agents"] if a["role"] != "executor"}
    entry = {"contract":"project.json","owner":owner,"installation_id_variable":"FACTORY_APP_INSTALLATION_ID",
             "controller_refs":["refs/heads/factory-control"],"toolchain":toolchain,
             "execution_profile":"standard","auditor":False,
             "conventional":{"root":profile["root"],"purposes":profile["checks"]},
             "specifications":{},"allowed_write":[]}
    if "status_fragments" in profile:
        entry["status_fragments"] = profile["status_fragments"]
    specs = {}
    queue = {"schema_version":"factory.queue/v1","grant_comment_id":"1","paused":True,"tasks":[]}
    for row in tasks:
        sk = row["key"]
        if sk in specs:
            raise ValueError("duplicate task key")
        spec = copy.deepcopy(row["spec"])
        # Do not silently retarget a supplied specification or its base.
        if spec["repository"] != repository or spec["source_issue"]["repository"] != repository or spec["base_branch"] != project["authorized_branch"]:
            raise ValueError("specification belongs to another repository or base")
        if spec.get("profile") != "standard":
            raise ValueError("v2 standard onboarding does not downgrade higher-risk profiles")
        spec["agents"] = agents.copy()
        sid = spec["spec_id"]
        if not re.fullmatch(r"[A-Z]{2,6}-[0-9]{4}", sid):
            raise ValueError("invalid specification ID")
        binding = copy.deepcopy(row["binding"])
        binding["path"] = sid + ".json"
        entry["specifications"][sk] = binding
        entry["allowed_write"].extend(spec["scope"]["write"])
        specs[sk] = spec
        queue["tasks"].append({"spec_key":sk,"priority":row.get("priority",100),"after":row.get("after",[])})
    entry["allowed_write"] = sorted(set(entry["allowed_write"]))
    validate_queue(queue)
    if len({s["spec_id"] for s in specs.values()}) != len(specs):
        raise ValueError("duplicate specification ID")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    days = profile.get("grant_days",7)
    if type(days) is not int or not 1 <= days <= 30:
        raise ValueError("grant_days must be 1..30")
    stamp = lambda value: value.strftime("%Y-%m-%dT%H:%M:%SZ")
    grant = {"schema_version":"factory.delegation/v1","owner":owner,"repository":repository,
             "branch":project["authorized_branch"],"project_digest":digest(project),"policy_digest":policy_digest(),
             "nonce":uuid4().hex,"issued_at":stamp(now),"expires_at":stamp(now+timedelta(days=days)),
             "operations":list(OPS),"write_scope":entry["allowed_write"],
             "budget":{**{k:project["budget"][k] for k in ("max_runs_per_day","max_minutes_per_run","max_agent_invocations_per_task")},"max_tasks":len(specs)},
             "specs":[{"spec_id":s["spec_id"],"content_digest":spec_content_digest(s)} for s in specs.values()],
             "issue":profile["authorization_issue"]}
    validate_delegation(grant, project, now=now)
    for spec in specs.values():
        check_delegated_spec(grant,project,spec,now=now,operations=OPS)
    # Build and validate in a temporary directory, then publish the local files.
    target.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent,prefix="rsc-onboarding-") as temp:
        staging = Path(temp)/"output"
        registry = staging/".factory"
        registry.mkdir(parents=True)
        write_json(registry/"project.json",project)
        write_json(registry/"registry.json",{"schema_version":"factory.registry/v1","projects":{key:entry}})
        write_json(registry/"queue.json",queue)
        for spec in specs.values():
            write_json(registry/(spec["spec_id"]+".json"),spec)
        previous = os.environ.get("FACTORY_REGISTRY_DIR")
        try:
            os.environ["FACTORY_REGISTRY_DIR"] = str(registry.resolve())
            for sk in specs:
                registered_task(key,sk)
        finally:
            if previous is None: os.environ.pop("FACTORY_REGISTRY_DIR",None)
            else: os.environ["FACTORY_REGISTRY_DIR"]=previous
        workflows = staging/".github"/"workflows"
        workflows.mkdir(parents=True)
        template = (ROOT/"docs/templates/factory-project-v1.1.yml").read_text(encoding="utf-8")
        if "REPLACE_WITH_REVIEWED_FULL_SHA" not in template:
            raise ValueError("caller template has no pin placeholder")
        (workflows/"factory.yml").write_bytes(template.replace("REPLACE_WITH_REVIEWED_FULL_SHA",engine_sha).encode())
        # Keep grant proposal OUTSIDE the configuration copied into the repo.
        (staging/"grant-proposal.txt").write_bytes(delegation_comment(grant).encode())
        write_json(staging/"variables-proposal.json",{"FACTORY_PROJECT":key,"FACTORY_QUEUE_KEY":next(iter(specs)),"FACTORY_BATCH_COMMENT":None})
        if target.exists():
            raise ValueError("output appeared during compilation")
        staging.rename(target)
    return {"repository":repository,"project":key,"tasks":len(specs),"paused":True,"output":str(target)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile",required=True,type=Path)
    p.add_argument("--tasks",required=True,type=Path)
    p.add_argument("--engine-sha",required=True)
    p.add_argument("--out",required=True,type=Path)
    args=p.parse_args()
    print(json.dumps(compile_batch(load_strict(args.profile.read_bytes()),load_strict(args.tasks.read_bytes()),args.out.resolve(),args.engine_sha),indent=2))
    print("LOCAL CONFIGURATION VALIDATED. No GitHub writes, grants, or provider calls.")

if __name__=="__main__": main()
