"""Run the signed package's hook entry points as isolated Python processes."""

import json
from pathlib import Path
import subprocess
import sys
import unittest


HOOKS = Path(__file__).resolve().parents[1] / "package" / "hooks"
EVENTS = ("pre_task", "pre_finish")
STAGES = ("app-inspect", "runtime-diagnose", "run-remediate", "launch-verify")


def context(**fields):
    return {"intent": "Diagnose application launch", "workspace": "work1",
            "target": {"agent_id": "app-compat"}, "skill": None, "paths": [], **fields}


def core(event, **fields):
    return {"gate": context(stage=event, skills=[]) | fields,
            "rules": ["Check reported files."], "input": "A supplied input."}


def evolution(**fields):
    return context(knowledge=[], memory_schema=False, shared_memory=[]) | fields


class HookTests(unittest.TestCase):
    def invoke(self, event, payload, expected):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        result = subprocess.run(
            [sys.executable, "-I", "-B", HOOKS / f"{event}.py"],
            env={"AEGYCE_HOOK_EVENT": event}, input=raw, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, expected)
        self.assertEqual((result.stdout, result.stderr), (b"", b""))

    def test_accepts_both_runtime_callers(self):
        for event in EVENTS:
            with self.subTest(event=event):
                self.invoke(event, core(event), 0)
                self.invoke(event, evolution(), 0)
        self.invoke(
            "pre_task",
            core(
                "pre_task",
                paths=["/inputs/app.bin", "/opt/aegyce-python/3.12/bin/python3.12", "/tmp/demo.rpm", "/home/user/app"],
                skill="app-inspect",
                skills=["app-inspect"],
            ),
            0,
        )

    def test_runtime_workspace_paths_are_relative_to_the_mount(self):
        for paths in (["."], ["audit/"], ["audit/report.json"]):
            self.invoke("pre_task", core("pre_task", paths=paths), 0)
        self.invoke("pre_task", evolution(paths=["audit/report.json"]), 0)
        self.invoke("pre_task", core("pre_task", intent="Use /workspace for reports"), 0)
        for path in ("", 3, "audit/../other", "audit//other", ".ssh/config", "audit/key.pem"):
            self.invoke("pre_task", core("pre_task", paths=[path]), 1)

    def test_rejects_malformed_or_misbound_input(self):
        valid = core("pre_task")
        for invalid in (b"", b"{", b"\xff", b"[" * 2000, valid["gate"],
                        valid | {"paths": []}, valid | {"input": "x" * 65536},
                        core("pre_finish"), core("pre_task", skills=["app-inspect"]),
                        evolution(memory_schema="false"), context(), []):
            self.invoke("pre_task", invalid, 1)

    def test_rejects_sensitive_and_out_of_scope_requests(self):
        for event in EVENTS:
            for caller in (lambda **fields: core(event, **fields), evolution):
                for values in ({"intent": "secret=example"}, {"paths": ["/etc/passwd"]},
                               {"paths": ["../sample"]}, {"paths": ["x"] * 33},
                               {"paths": ["/inputs/" + "a" * 900] * 20}):
                    self.invoke(event, caller(**values), 1)
        self.invoke("pre_task", core("pre_task", intent="Inspect /root/private"), 1)
        for stage in STAGES:
            with self.subTest(stage=stage):
                self.invoke("pre_finish", core("pre_finish", skill=stage, skills=[stage]), 1)
                self.invoke("pre_finish", evolution(skill=stage), 1)
