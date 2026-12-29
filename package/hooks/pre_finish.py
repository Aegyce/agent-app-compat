"""Check the schema and sensitive content of application runtime reports."""

import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).parent))
from context import SENSITIVE, STAGES, approved_path, read_context

HEX = re.compile(r"[0-9a-f]{64}")
BASE = {"schema_version", "sample_id", "stage", "sha256"}
KINDS = ("elf", "script", "package", "installed")
FIELDS = {
    "app-inspect": {"kind", "sample", "host", "inspection"},
    "runtime-diagnose": {"analysis"},
    "run-remediate": {"remediation"},
    "launch-verify": {
        "baseline_compatible",
        "candidate_compatible",
        "remediation",
        "candidate",
        "candidate_remediation",
        "launch_check",
        "launch_ready",
    },
}
INSPECTION = {
    "elf": {
        "artifact_type": str,
        "header": dict,
        "interpreter": (str, type(None)),
        "direct_dependencies": list,
    },
    "script": {
        "artifact_type": str,
        "shebang": (str, type(None)),
        "via_env": bool,
        "interpreter": (str, type(None)),
        "interpreter_args": list,
        "executable": bool,
        "uses_bare_python": bool,
        "python_minor": (str, type(None)),
    },
    "package": {
        "artifact_type": str,
        "name": (str, type(None)),
        "version": (str, type(None)),
        "architecture": (str, type(None)),
    },
}
ANALYSIS = {
    "elf": {
        "header": dict,
        "architecture_mismatch": bool,
        "interpreter": (str, type(None)),
        "missing_interpreter": (str, type(None)),
        "direct_dependencies": list,
        "bindings": list,
        "missing_libraries": list,
        "missing_versions": list,
        "missing_symbols": list,
        "tested_library_dirs": list,
    },
    "script": {
        "shebang": (str, type(None)),
        "interpreter": (str, type(None)),
        "resolved_interpreter": (str, type(None)),
        "executable": bool,
        "uses_bare_python": bool,
        "python_minor": (str, type(None)),
        "managed_python_match": bool,
        "tested_interpreter": (str, type(None)),
        "issues": list,
    },
    "package": {
        "providers": dict,
        "missing_requirements": list,
        "package_engine_requirements": list,
        "unresolved_requirements": list,
    },
}
ANALYSIS_BASE = {
    "kind": str,
    "sample": str,
    "compatible": bool,
    "coverage": str,
    "runtime_limits": list,
}
MAX_REPORT = 1024 * 1024


def valid_host(value):
    return (
        isinstance(value, dict)
        and set(value) == {"os", "architecture", "default_python", "managed_pythons"}
        and isinstance(value["os"], str)
        and isinstance(value["architecture"], str)
        and isinstance(value["default_python"], str)
        and isinstance(value["managed_pythons"], dict)
        and all(
            isinstance(k, str) and isinstance(v, str)
            for k, v in value["managed_pythons"].items()
        )
    )


def valid_inspection(kind, value):
    if not isinstance(value, dict) or kind not in KINDS:
        return False
    key = kind if kind in INSPECTION else "package"
    fields = INSPECTION[key]
    return (
        set(value) == set(fields)
        and all(isinstance(value[k], t) for k, t in fields.items())
        and value["artifact_type"] == kind
    )


def valid_analysis(value):
    if not isinstance(value, dict):
        return False
    kind = value.get("kind")
    if kind not in KINDS:
        return False
    key = kind if kind in ANALYSIS else "package"
    fields = ANALYSIS_BASE | ANALYSIS[key]
    return (
        set(value) == set(fields)
        and all(isinstance(value[k], t) for k, t in fields.items())
        and all(isinstance(item, str) for item in value["runtime_limits"])
    )


def valid_remediation(value):
    return (
        isinstance(value, dict)
        and set(value) == {"status", "actions"}
        and isinstance(value["actions"], list)
        and all(
            isinstance(action, dict)
            and isinstance(action.get("kind"), str)
            and isinstance(action.get("strategy"), str)
            and isinstance(action.get("guidance"), str)
            for action in value["actions"]
        )
        and value["status"]
        == ("remediation-required" if value["actions"] else "ready-to-run")
    )


def valid_launch_check(value):
    return (
        isinstance(value, dict)
        and set(value) == {"executed", "passed", "exit_code", "command", "summary"}
        and isinstance(value["executed"], bool)
        and isinstance(value["passed"], (bool, type(None)))
        and (value["exit_code"] is None or type(value["exit_code"]) is int)
        and isinstance(value["command"], list)
        and all(isinstance(arg, str) for arg in value["command"])
        and isinstance(value["summary"], str)
    )


def public(value):
    if isinstance(value, str):
        return not SENSITIVE.search(value)
    if isinstance(value, dict):
        return all(
            not re.fullmatch(
                r"(?i)password|passwd|secret|(?:api.?key|access.?token)", key
            )
            and public(key)
            and public(item)
            for key, item in value.items()
        )
    return not isinstance(value, list) or all(map(public, value))


def valid_report(report):
    stage = report.get("stage") if isinstance(report, dict) else None
    if (
        stage not in FIELDS
        or set(report) != BASE | FIELDS[stage]
        or type(report["schema_version"]) is not int
        or report["schema_version"] != 1
        or not all(
            isinstance(report[key], str) and HEX.fullmatch(report[key])
            for key in ("sample_id", "sha256")
        )
        or not public(report)
    ):
        return False
    if stage == "app-inspect":
        return (
            report["kind"] in KINDS
            and isinstance(report["sample"], str)
            and valid_host(report["host"])
            and valid_inspection(report["kind"], report["inspection"])
        )
    if stage == "runtime-diagnose":
        return valid_analysis(report["analysis"])
    if stage == "run-remediate":
        return valid_remediation(report["remediation"])
    return (
        isinstance(report["baseline_compatible"], bool)
        and isinstance(report["candidate_compatible"], bool)
        and valid_remediation(report["remediation"])
        and valid_analysis(report["candidate"])
        and valid_remediation(report["candidate_remediation"])
        and valid_launch_check(report["launch_check"])
        and isinstance(report["launch_ready"], bool)
        and report["candidate_compatible"] == report["candidate"]["compatible"]
        and report["launch_ready"]
        == (report["candidate_compatible"] and report["launch_check"]["passed"] is not False)
    )


def check_reports(files):
    report_dirs = {path.parent for path in files if path.suffix == ".json"}
    for path in files:
        if path.resolve(strict=True) != path or not path.is_file():
            return False
        # The tool updates its state database alongside the report.
        if path.name == "state.sqlite3" and path.parent in report_dirs:
            continue
        if path.suffix != ".json":
            return False
        with path.open("rb") as stream:
            data = stream.read(MAX_REPORT + 1)
        if len(data) > MAX_REPORT or not valid_report(json.loads(data)):
            return False
    return True


if __name__ == "__main__":
    try:
        _, skill, paths = read_context("pre_finish")
        if (not paths and skill in STAGES) or not all(approved_path(p, ("/workspace",)) for p in paths):
            sys.exit(1)
        sys.exit(0 if check_reports([Path(p) for p in paths]) else 1)
    except (KeyError, OSError, TypeError, ValueError, RecursionError):
        sys.exit(1)
