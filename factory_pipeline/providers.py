"""Provider integrations: OpenCode Go (DeepSeek, MiMo), Claude Code (OAuth), Codex Cloud review.

Contracts reused from the accredited smokes in the original design prototype
(factory-smoke-opencode.yml, factory-smoke-claude.yml, PR #24 Codex review),
re-verified at run time; nothing assumes quotas or models are unchanged.

No fallback: a refused, rate-limited or over-quota call stops the stage.
No paid API keys: Claude uses the subscription OAuth token only.
"""

import http.client
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from factory_pipeline import PipelineError, StageFailure

GO_USAGE = "https://opencode.ai/inference/go/v1/usage"
GO_MODELS = "https://opencode.ai/inference/go/v1/models"
GO_CHAT = "https://opencode.ai/inference/go/openai/v1/chat/completions"
MAX_USAGE_PERCENT = 85
# OpenCode's published Go catalog supplies output limits when the inference list contains only IDs.
GO_PUBLISHED_OUTPUT = {"deepseek-v4.1-flash": 384000, "mimo-v2.6-pro": 131072, "glm-5.3": 131072,
                       "kimi-k2.7-code": 262144, "qwen3.8-max": 131072}
CLAUDE_SONNET_OUTPUT = 128000
CODEX_BOT_LOGIN = "chatgpt-codex-connector[bot]"
CODEX_BOT_ID = 199175422
CODEX_APP = "chatgpt-codex-connector"
_STATE = re.compile(r"<!--\s*codex-review-state:v1\s*(\{.*?\})\s*-->", re.S)


# ---- OpenCode Go -------------------------------------------------------------------

def _http(method: str, url: str, key: str, body: Any = None, session: str | None = None,
          timeout: int = 30) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {key}", "User-Agent": "software-factory/1",
               **({"Content-Type": "application/json"} if data else {}),
               **({"x-opencode-session": session} if session else {})}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    safe_read = method == "GET"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URLs)
                raw = resp.read(4 * 1024 * 1024)
                try:
                    result = resp.status, json.loads(raw or b"null")
                except (ValueError, UnicodeError):
                    result = resp.status, None
                if safe_read and result[0] in (408, 429, 500, 502, 503, 504) and attempt < 2:
                    time.sleep(0.05 * (2 ** attempt))
                    continue
                return result
        except urllib.error.HTTPError as exc:
            if safe_read and exc.code in (408, 429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(0.05 * (2 ** attempt))
                continue
            return exc.code, None
        except TimeoutError:
            if safe_read and attempt < 2:
                time.sleep(0.05 * (2 ** attempt))
                continue
            return 0, "timeout"
        except urllib.error.URLError as exc:
            if safe_read and attempt < 2:
                time.sleep(0.05 * (2 ** attempt))
                continue
            return 0, "timeout" if isinstance(exc.reason, TimeoutError) else None
        except (OSError, http.client.HTTPException):
            if safe_read and attempt < 2:
                time.sleep(0.05 * (2 ** attempt))
                continue
            return 0, None
    return 0, None


class OpenCodeGo:
    def __init__(self, key: str, http=_http, max_percent: int = MAX_USAGE_PERCENT):
        if not re.fullmatch(r"[A-Za-z0-9_\-.]{20,200}", key or ""):
            raise StageFailure("provider_credentials", "rejected", "OPENCODE_API_KEY missing or malformed")
        self._key, self.http, self.max_percent = key, http, min(max_percent, MAX_USAGE_PERCENT)

    def usage_gate(self) -> dict:
        status, data = self.http("GET", GO_USAGE, self._key)
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("usage"), dict):
            raise StageFailure("quota_check_timeout" if data == "timeout" else "quota_check_unavailable",
                               "rejected", "OpenCode Go usage unavailable; refusing to call", status)
        windows = [data["usage"].get(w) for w in ("rolling", "weekly", "monthly")]
        for w in windows:
            if not (isinstance(w, dict) and w.get("status") == "ok" and isinstance(w.get("percent"), (int, float))
                    and 0 <= w["percent"] < self.max_percent):
                raise StageFailure("quota_limit", "rejected",
                                   "OpenCode Go allowance at or above the limit, or rate limited")
        return {k: data["usage"][k]["percent"] for k in ("rolling", "weekly", "monthly")}

    def require_model(self, model: str) -> dict:
        status, data = self.http("GET", GO_MODELS, self._key)
        models = data.get("data") if isinstance(data, dict) else None
        matches = [item for item in models if isinstance(item, dict) and item.get("id") == model] \
            if isinstance(models, list) else []
        if status != 200 or len(matches) != 1:
            raise StageFailure("model_check_timeout" if data == "timeout" else "model_unavailable",
                               "rejected", "model not listed by OpenCode Go", status)
        return matches[0]

    def chat(self, model: str, messages: list[dict], session: str, *, schema: dict | None = None,
             schema_name: str = "submit_verdict", max_output_tokens: int | None = None,
             request_timeout_seconds: int = 300) -> dict:
        if type(request_timeout_seconds) is not int or not 1 <= request_timeout_seconds <= 720:
            raise StageFailure("request_timeout_invalid", "rejected", "request timeout must be 1..720 seconds")
        before = self.usage_gate()
        listed = self.require_model(model)
        limits = listed.get("limit")
        output = limits.get("output") if isinstance(limits, dict) else None
        if output is None:
            output = GO_PUBLISHED_OUTPUT.get(model)
        if type(output) is not int or output <= 0:
            raise StageFailure("output_limit_unavailable", "rejected", "model output limit unavailable")
        if max_output_tokens is not None:
            if type(max_output_tokens) is not int or max_output_tokens < 1:
                raise StageFailure("output_limit_invalid", "rejected", "output token cap must be a positive integer")
            output = min(output, max_output_tokens)
        mode = structured_mode(listed) if schema is not None else "none"
        status, data = self.http("POST", GO_CHAT, self._key, {
            "model": model, "messages": messages, "max_tokens": output, "stream": False,
            **({} if model == "kimi-k2.7-code" else {"temperature": 0}),
            **structured_request(mode, schema, schema_name)},
            session=session, timeout=request_timeout_seconds)
        if status != 200:
            rejected = status in (400, 401, 403, 404, 413, 422, 429)
            code = ("provider_rate_limit" if status == 429 else "provider_rejected") if rejected else (
                "provider_timeout" if status == 408 or status == 0 and data == "timeout"
                else "provider_transport" if status == 0 else "provider_http")
            raise StageFailure(code, "rejected" if rejected else "unknown",
                               "OpenCode Go call failed; no fallback", status)
        choices = data.get("choices") if isinstance(data, dict) else None
        choice = choices[0] if isinstance(choices, list) and choices else None
        if not isinstance(choice, dict):
            raise StageFailure("provider_envelope", "invalid", "OpenCode Go response envelope invalid")
        reason = choice.get("finish_reason")
        usage = data.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        details = usage.get("completion_tokens_details")
        reasoning = details.get("reasoning_tokens") if isinstance(details, dict) else None

        def count(value):
            return value if type(value) is int and value >= 0 else None

        metrics = {"max_output_tokens": output,
                   "finish_reason": reason if reason in ("stop", "length", "content_filter", "tool_calls") else "other",
                   "input_tokens": count(usage.get("prompt_tokens")),
                   "output_tokens": count(usage.get("completion_tokens")), "reasoning_tokens": count(reasoning)}
        if schema is not None:
            metrics["structured"] = mode
        if reason == "length":
            exc = StageFailure("provider_truncated", "invalid", "OpenCode Go answer incomplete: length")
            exc.diagnostic.update(metrics)
            raise exc
        message = choice.get("message")
        content = structured_content(mode, schema_name, reason, message)
        if content is None:
            exc = StageFailure("provider_incomplete", "invalid", "OpenCode Go answer incomplete")
            exc.diagnostic.update(metrics)
            raise exc
        if mode == "strict_tool":
            metrics["tool_call"] = isinstance(message, dict) and bool(message.get("tool_calls"))
        return {"content": content, "usage_before": before, "usage": metrics}


def structured_mode(listed: dict) -> str:
    """Use only what the catalog declares for this model: JSON Schema output, else a strict tool, else none."""
    capabilities = listed.get("capabilities") if isinstance(listed.get("capabilities"), dict) else {}
    if capabilities.get("structured_output") is True:
        return "json_schema"
    api = listed.get("api") if isinstance(listed.get("api"), dict) else {}
    chat = api.get("chat-completions") if isinstance(api.get("chat-completions"), dict) else {}
    chat_caps = chat.get("capabilities") if isinstance(chat.get("capabilities"), dict) else {}
    tools = chat_caps.get("tools") if isinstance(chat_caps.get("tools"), dict) else {}
    model_tools = capabilities.get("tools") if isinstance(capabilities.get("tools"), dict) else {}
    if tools.get("strict") is True and model_tools.get("supported") is True:
        return "strict_tool"
    return "none"


def structured_request(mode: str, schema: dict | None, name: str) -> dict:
    if mode == "json_schema":
        return {"response_format": {"type": "json_schema",
                                    "json_schema": {"name": name, "strict": True, "schema": schema}}}
    if mode == "strict_tool":
        return {"tools": [{"type": "function", "function": {
            "name": name, "description": "Submit the complete verdict. Call exactly once.",
            "strict": True, "parameters": schema}}], "tool_choice": "auto"}
    return {}


def structured_content(mode: str, name: str, reason: Any, message: Any) -> str | None:
    """The single verdict text. A strict tool call must be exactly one call to the declared function.

    A plain answer is still accepted as text; either way trusted code validates it strictly.
    """
    if not isinstance(message, dict):
        return None
    calls = message.get("tool_calls")
    if mode == "strict_tool" and calls:
        if reason not in ("tool_calls", "stop") or not isinstance(calls, list) or len(calls) != 1:
            return None
        call = calls[0]
        function = call.get("function") if isinstance(call, dict) else None
        if (not isinstance(function, dict) or call.get("type", "function") != "function"
                or function.get("name") != name or not isinstance(function.get("arguments"), str)):
            return None
        return function["arguments"]                    # the schema-bound channel; prose is not a verdict
    if calls or reason != "stop" or not isinstance(message.get("content"), str):
        return None
    return message["content"]


def extract_json(text: str) -> Any:
    """The single JSON object in a model answer (bare or in one ```json fence)."""
    fences = re.findall(r"```(?:json)?\s*\n(.*?)\n```", text, re.S)
    candidate = fences[0] if len(fences) == 1 else text.strip()
    try:
        return json.loads(candidate)
    except ValueError as exc:
        raise PipelineError("model answer is not one JSON object") from exc


# ---- Claude Code ------------------------------------------------------------------------

@dataclass
class ClaudeRun:
    exit_code: int
    messages: list
    stderr: bytes = b""


DEVELOPER_TOOLS = "Read,Edit,Write,Glob,Grep"
DENIED = "Bash,WebFetch,WebSearch,NotebookEdit,Task,Agent,Skill,KillShell,BashOutput"


def claude_command(cli: str, system_file: str, model: str, tools: str = DEVELOPER_TOOLS) -> list[str]:
    """Run in an empty home and cwd. Exclude settings sources, tools and MCP discovery.
    The subscription CLI reads its prompt on stdin."""
    return [cli, "-p", "--setting-sources", "", "--model", model, "--output-format", "stream-json", "--verbose",
            "--permission-mode", "dontAsk", "--strict-mcp-config", "--tools", tools,
            "--allowedTools", tools, "--disallowedTools", DENIED,
            "--append-system-prompt-file", system_file, "--no-session-persistence"]


def validate_claude_init(messages: list, allowed: str = DEVELOPER_TOOLS) -> list[str]:
    """Auth must be the subscription (apiKeySource none), tools within the role's set, no MCP servers."""
    init = [m for m in messages if isinstance(m, dict) and m.get("type") == "system" and m.get("subtype") == "init"]
    if not init:
        return ["no init message"]
    errors = []
    for m in init:
        if m.get("apiKeySource") != "none":
            errors.append("Claude is not using the subscription OAuth token")
        tools = m.get("tools", [])
        if (not isinstance(tools, list) or any(not isinstance(tool, str) for tool in tools)
                or set(tools) - set(filter(None, allowed.split(",")))):
            errors.append("tools outside the role")
        if m.get("mcp_servers"):
            errors.append("MCP servers loaded")
        if "sonnet" not in str(m.get("model", "")) and "opus" not in str(m.get("model", "")):
            errors.append("unexpected model")
    return errors


def run_claude(cmd: list[str], cwd: str, token: str, prompt: str, timeout: int = 1800) -> ClaudeRun:
    env = {"PATH": os.environ.get("PATH", ""), "HOME": cwd,
           "CLAUDE_CODE_OAUTH_TOKEN": token, "DISABLE_TELEMETRY": "1", "DISABLE_AUTOUPDATER": "1"}
    env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = str(CLAUDE_SONNET_OUTPUT)
    if not token.strip():
        raise StageFailure("developer_oauth_missing", "rejected", "Developer OAuth token missing")
    env.update(CLAUDE_CODE_MAX_RETRIES="0", CLAUDE_CODE_DISABLE_CLAUDE_MDS="1",
               CLAUDE_CODE_DISABLE_AUTO_MEMORY="1", CLAUDE_CODE_DISABLE_BACKGROUND_PLUGIN_REFRESH="1")
    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, input=prompt.encode(), capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise StageFailure("developer_timeout", "unknown", "Claude CLI timed out") from exc
    except OSError as exc:
        raise StageFailure("developer_cli_start", "rejected", "Claude CLI failed to start") from exc
    messages = []
    for line in proc.stdout.splitlines():
        try:
            messages.append(json.loads(line))
        except ValueError:
            continue
    return ClaudeRun(proc.returncode, messages, proc.stderr)


# ---- Codex Cloud review --------------------------------------------------------------------

def codex_review_state(api: Any, pr: int, candidate_sha: str) -> dict:
    """PENDING | CLEAN | FINDINGS | STALE | AMBIGUOUS, from the official bot only."""
    status, comments = api.request("GET", f"issues/{pr}/comments?per_page=100")
    if status != 200 or not isinstance(comments, list) or len(comments) >= 100:
        return {"status": "AMBIGUOUS", "detail": f"comments unreadable (HTTP {status})"}
    states = []
    for c in comments:
        user = c.get("user") or {}
        if not (user.get("login") == CODEX_BOT_LOGIN and user.get("id") == CODEX_BOT_ID and user.get("type") == "Bot"
                and (c.get("performed_via_github_app") or {}).get("slug") == CODEX_APP):
            continue
        for raw in _STATE.findall(c.get("body") or ""):
            try:
                states.append((c.get("updated_at", ""), json.loads(raw)))
            except ValueError:
                return {"status": "AMBIGUOUS", "detail": "unparseable codex-review-state"}
    if not states:
        return {"status": "PENDING", "detail": "no Codex review state yet"}
    timestamp, latest = max(states, key=lambda state: state[0])
    if any(at == timestamp and value != latest for at, value in states):
        return {"status": "AMBIGUOUS", "detail": "conflicting latest Codex states"}
    if not isinstance(latest, dict) or not isinstance(latest.get("code_review"), dict):
        return {"status": "AMBIGUOUS", "detail": "invalid Codex state"}
    review = latest["code_review"]
    if review.get("commit_sha") != candidate_sha:
        return {"status": "STALE", "detail": f"review is for {review.get('commit_sha')}"}
    if review.get("status") != "completed":
        return {"status": "PENDING", "detail": f"review status {review.get('status')}"}
    if not isinstance(review.get("has_unresolved_findings"), bool):
        return {"status": "AMBIGUOUS", "detail": "findings flag missing"}
    if review["has_unresolved_findings"]:
        status, revs = api.request("GET", f"pulls/{pr}/comments?per_page=100")
        findings = [{"path": r.get("path"), "line": r.get("line"), "body": (r.get("body") or "")[:500]}
                    for r in (revs or []) if (r.get("user") or {}).get("id") == CODEX_BOT_ID
                    and r.get("commit_id") == candidate_sha]
        return {"status": "FINDINGS", "detail": f"{len(findings)} finding(s)", "findings": findings}
    return {"status": "CLEAN", "detail": "completed with no unresolved findings"}


# ---------------------------------------------------------------------------------------
# SIMULATION OVERLAY. TEST-ONLY. NEVER MERGED, NEVER USED BY A REAL PROJECT.
# Appended by pilot-v1.1/simulation/make_sim_engine.py on a "simulation/*" engine branch.
# It replaces only the three provider boundaries. Everything else is the real engine
# code: ledger, call receipts and budget, governance, oracle, sandbox, conventional
# regression, scanners, publication, pull request, deferral, provenance, scheduler.
# - OpenCode Go (Tester): returns the canned Tester answer for the specification.
# - Claude Code CLI (Developer): returns the canned Developer answer; no CLI is run.
# - Codex Cloud review: the first observation of a candidate posts a marker comment
#   and reports PENDING (as a real deferred review); later observations report CLEAN.
# Canned answers: <FACTORY_REGISTRY_DIR>/simulation/<spec_id>.json
#   {"tester": {"oracle_tests": ..., "files": {...}}, "developer": {path: source}}
# ---------------------------------------------------------------------------------------
from pathlib import Path as _SimPath

_SIM_SPEC = re.compile(r'"spec_id"\s*:\s*"([A-Z][A-Z0-9]*-[0-9]{4})"')


def _sim_answers(text):
    found = set(_SIM_SPEC.findall(text))
    if len(found) != 1:
        raise StageFailure("simulation_spec", "invalid", "simulation could not identify the specification")
    path = _SimPath(os.environ["FACTORY_REGISTRY_DIR"]) / "simulation" / f"{found.pop()}.json"
    return json.loads(path.read_text(encoding="utf-8"))


class OpenCodeGo:  # noqa: F811 - simulation overlay
    def __init__(self, key: str, http=_http, max_percent: int = MAX_USAGE_PERCENT):
        self._key, self.http, self.max_percent = key, http, max_percent

    def chat(self, model, messages, session, **kwargs):
        answer = _sim_answers(messages[-1]["content"])["tester"]
        print(json.dumps({"simulation": "tester", "model": model, "session": session}), flush=True)
        return {"content": json.dumps(answer), "usage_before": {},
                "usage": {"max_output_tokens": 0, "finish_reason": "stop", "input_tokens": 0,
                          "output_tokens": 0, "reasoning_tokens": None}}


def run_claude(cmd, cwd, token, prompt, timeout=1800):  # noqa: F811 - simulation overlay
    files = _sim_answers(prompt)["developer"]
    print(json.dumps({"simulation": "developer", "paths": sorted(files)}), flush=True)
    init = {"type": "system", "subtype": "init", "apiKeySource": "none", "model": "claude-sonnet-5-5",
            "tools": [], "mcp_servers": []}
    result = {"type": "result", "subtype": "success", "is_error": False, "result": json.dumps(files),
              "usage": {"input_tokens": 0, "output_tokens": 0}}
    return ClaudeRun(0, [init, result], b"")


def codex_review_state(api, pr, candidate_sha):  # noqa: F811 - simulation overlay
    marker = f"<!-- simulated-codex-review {candidate_sha} -->"
    status, comments = api.request("GET", f"issues/{pr}/comments?per_page=100")
    if status != 200 or not isinstance(comments, list):
        return {"status": "AMBIGUOUS", "detail": f"comments unreadable (HTTP {status})"}
    if any(marker in (c.get("body") or "") for c in comments):
        return {"status": "CLEAN", "detail": "simulated review: completed with no unresolved findings"}
    status, _ = api.request("POST", f"issues/{pr}/comments", {
        "body": marker + "\nSimulated Codex review (simulation overlay, no real Codex). "
                         "The next observation reports CLEAN."})
    if status != 201:
        return {"status": "AMBIGUOUS", "detail": f"simulated review marker not posted (HTTP {status})"}
    return {"status": "PENDING", "detail": "no Codex review state yet"}
