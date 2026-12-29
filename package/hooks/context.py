"""Validate the small JSON context supplied by the runtime."""

import json
import os
import re
import sys

STAGES = {"app-inspect", "runtime-diagnose", "run-remediate", "launch-verify"}
SENSITIVE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + r" KEY" + r"-----"
    r"|(?:https?|ssh)://[^/\s]+:[^/\s]+@"
    r"|\b(?:password|passwd|secret|api[_ -]?key|access[_ -]?token)"
    r"[\s\"']*[:=][\s\"']*[^\s\"']+|\bBearer\s+\S+",
    re.IGNORECASE,
)
RESTRICTED = re.compile(
    r"(?:^|/)(?:\.\.?|\.ssh|\.gnupg|shadow|gshadow|passwd|credentials|secrets)(?:/|$)"
    r"|\.(?:key|p12|pfx|pem)$", re.IGNORECASE,
)
PATH = re.compile(r"/[\w.+@%/-]+", re.ASCII)


def approved_path(path, roots):
    return (isinstance(path, str) and len(path) <= 1024 and PATH.fullmatch(path)
            and "//" not in path and not RESTRICTED.search(path)
            and path.startswith(tuple(root + "/" for root in roots)))


MAX_ENVELOPE = 64 * 1024
MAX_REQUEST = 16 * 1024
COMMON = {"intent", "skill", "paths", "workspace", "target"}


def strings(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def read_context(event):
    if os.environ.get("AEGYCE_HOOK_EVENT") != event:
        raise ValueError("unexpected hook event")
    data = sys.stdin.buffer.read(MAX_ENVELOPE + 1)
    if len(data) > MAX_ENVELOPE:
        raise ValueError("oversized hook envelope")
    message = json.loads(data.decode("utf-8"))
    if not isinstance(message, dict):
        raise ValueError("invalid hook message")

    # Core dispatches a task envelope. Agent Evolution dispatches its gate directly.
    if "gate" in message:
        context = message["gate"]
        if (set(message) != {"gate", "rules", "input"} or not strings(message["rules"])
                or not isinstance(message["input"], str) or not isinstance(context, dict)
                or set(context) != COMMON | {"stage", "skills"} or context["stage"] != event
                or not strings(context["skills"])
                or context["skill"] != (context["skills"][-1] if context["skills"] else None)):
            raise ValueError("invalid task gate")
    else:
        context = message
        if (set(context) != COMMON | {"knowledge", "memory_schema", "shared_memory"}
                or not strings(context["knowledge"]) or not strings(context["shared_memory"])
                or not isinstance(context["memory_schema"], bool)):
            raise ValueError("invalid workflow gate")
    target = context["target"]
    if (not isinstance(target, dict) or set(target) != {"agent_id"}
            or not isinstance(target["agent_id"], str) or not target["agent_id"]
            or not isinstance(context["workspace"], str) or not context["workspace"]):
        raise ValueError("invalid task scope")
    request = {key: context[key] for key in ("intent", "skill", "paths")}
    if len(json.dumps(request, ensure_ascii=False, separators=(",", ":"))) > MAX_REQUEST:
        raise ValueError("oversized compatibility request")
    intent, skill, paths = (context[key] for key in ("intent", "skill", "paths"))
    if (not isinstance(intent, str) or not intent.strip() or len(intent) > 8192
            or SENSITIVE.search(intent) or (skill is not None and (not isinstance(skill, str) or len(skill) > 120))
            or not strings(paths) or not all(paths) or len(paths) > 32):
        raise ValueError("invalid compatibility request")
    # Tool grants and changed files use the runtime's workspace-relative names.
    return intent, skill, [
        path if path.startswith("/") else "/workspace/" + ("" if path == "." else path)
        for path in paths
    ]
