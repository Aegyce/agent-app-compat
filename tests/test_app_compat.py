"""Exercise the AppCompat 1.0 package across all four workflow stages, inputs, and MCP."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
PACKAGE = REPO / "package"
SCRIPT = PACKAGE / "tools/app-compat/app_compat.py"
MCP_SERVER = PACKAGE / "mcp/servers/compat_mcp.py"
STAGES = ("app-inspect", "runtime-diagnose", "run-remediate", "launch-verify")


class PackageStructureTests(unittest.TestCase):
    def test_manifest_skills_rules_and_metadata_align(self):
        manifest = tomllib.loads((PACKAGE / "agent.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "aegyce-agent/1")
        self.assertEqual(manifest["agent_id"], "app-compat")
        self.assertEqual(manifest["version"], "1.0")
        self.assertEqual(manifest["display_name"], "AppCompat")
        self.assertEqual(manifest["source"]["namespace"], "aegyce")
        self.assertEqual(manifest["source"]["name"], "app-compat")
        self.assertEqual(manifest["skills"], list(STAGES))
        self.assertEqual(manifest["runtime"]["python"]["version"], "3.12")
        self.assertEqual(
            set(manifest["permissions"]["capabilities"]),
            {
                "knowledge.read",
                "memory.read",
                "memory.write",
                "system.inspect.readonly",
                "workspace.read",
                "workspace.write",
                "workspace.python",
                "system.exec",
            },
        )
        for key in ("domains", "intents", "keywords", "scope", "excludes"):
            terms = manifest["routing"][key]
            self.assertLessEqual(len(terms), 48)
            for term in terms:
                self.assertTrue(1 <= len(term) <= 120)

        self.assertFalse((PACKAGE / "scripts/app_compat.py").exists())
        tool_dirs = sorted(p.name for p in (PACKAGE / "tools").iterdir() if p.is_dir())
        self.assertEqual(tool_dirs, ["app-compat", "elf-probe"])
        app_tool = tomllib.loads((PACKAGE / "tools/app-compat/tool.toml").read_text(encoding="utf-8"))
        self.assertEqual(app_tool["name"], "app_compat")
        self.assertEqual(app_tool["builder"], "python")
        self.assertEqual(app_tool["entrypoint"], "tools/app-compat/app_compat.py")
        self.assertEqual(app_tool["sources"], ["app_compat.py"])
        self.assertTrue((PACKAGE / app_tool["entrypoint"]).is_file())
        elf_tool = tomllib.loads((PACKAGE / "tools/elf-probe/tool.toml").read_text(encoding="utf-8"))
        self.assertEqual(elf_tool["builder"], "cc")
        self.assertEqual(elf_tool["sources"], ["elf_probe.c"])
        self.assertTrue((PACKAGE / "tools/elf-probe/elf_probe.c").is_file())

        skill_dirs = sorted(p.name for p in (PACKAGE / "skills").iterdir() if p.is_dir())
        self.assertEqual(skill_dirs, sorted(STAGES))
        for skill in STAGES:
            skill_md = PACKAGE / "skills" / skill / "SKILL.md"
            self.assertTrue(skill_md.is_file())
            skill_text = skill_md.read_text(encoding="utf-8")
            self.assertNotIn("AEGYCE_AGENT_PYTHON", skill_text)
            self.assertNotIn("/agent/scripts", skill_text)
            self.assertIn("invoke_controlled_tool", skill_text)
            self.assertIn("tools/app-compat/app_compat.py", skill_text)
            self.assertTrue((PACKAGE / "skills" / skill / "references/evidence.md").is_file())

        conditionals = manifest["rules"]["conditional"]
        self.assertEqual(len(conditionals), 1)
        self.assertEqual(conditionals[0]["path"], "rules/conditional/package-deps.md")
        self.assertEqual(conditionals[0]["skill"], "run-remediate")
        self.assertTrue((PACKAGE / conditionals[0]["path"]).is_file())

        knowledge = tomllib.loads((PACKAGE / "knowledge/index.toml").read_text(encoding="utf-8"))
        for entry in knowledge["entries"]:
            self.assertTrue((PACKAGE / entry["path"]).is_file())

        for mem in (PACKAGE / "memory/shared").glob("*.toml"):
            parsed = tomllib.loads(mem.read_text(encoding="utf-8"))
            self.assertEqual(parsed["id"], mem.stem)
            self.assertTrue(parsed["sanitized"])


class RemediationAndValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = runpy.run_path(str(SCRIPT))
        cls.hook = runpy.run_path(str(PACKAGE / "hooks/pre_finish.py"))

    def test_package_remediation_keeps_version_constraints_and_rich_deps(self):
        result = self.mod["remediate"]({
            "kind": "package",
            "missing_requirements": ["libfoo.so.2()(64bit) >= 2.0"],
            "unresolved_requirements": ["(liba or libb)"],
        })
        self.assertEqual(result["status"], "remediation-required")
        self.assertEqual(
            [(a["kind"], a["strategy"], a["requirement"]) for a in result["actions"]],
            [
                ("install-runtime-dependency", "install-package-or-library", "libfoo.so.2()(64bit) >= 2.0"),
                ("verify-rich-dependency", "package-solver", "(liba or libb)"),
            ],
        )
        self.assertTrue(self.hook["valid_remediation"](result))

    def test_elf_remediation_covers_loader_arch_soname_version_and_symbols(self):
        result = self.mod["remediate"]({
            "kind": "elf",
            "header": {"Class": "ELF64", "Data": "little", "Machine": "AArch64"},
            "architecture_mismatch": True,
            "missing_interpreter": "/lib/ld-linux-aarch64.so.1",
            "missing_libraries": ["libdemo.so.1"],
            "missing_versions": [{"consumer": "/inputs/app", "soname": "libc.so.6", "version": "GLIBC_2.99"}],
            "missing_symbols": ["demo_entry"],
        })
        self.assertEqual(result["status"], "remediation-required")
        kinds = [action["kind"] for action in result["actions"]]
        self.assertEqual(kinds, [
            "rebuild-for-host-architecture",
            "rebuild-for-host-loader",
            "provide-shared-library",
            "bridge-or-rebuild-symbol-version",
            "resolve-missing-symbols",
        ])
        self.assertTrue(self.hook["valid_remediation"](result))

    def test_finish_hook_checks_digest_stage_and_sensitive_data(self):
        validate = self.hook["valid_report"]
        report = {
            "schema_version": 1,
            "stage": "app-inspect",
            "sample_id": "a" * 64,
            "sha256": "b" * 64,
            "kind": "elf",
            "sample": "/inputs/sample",
            "host": {
                "os": "Aegyce OS",
                "architecture": "x86_64",
                "default_python": "3.12",
                "managed_pythons": {"3.12": "/usr/bin/python3.12"},
            },
            "inspection": {
                "artifact_type": "elf",
                "header": {"Class": "ELF64", "Data": "little", "Machine": "X86-64"},
                "interpreter": "/lib64/ld-linux-x86-64.so.2",
                "direct_dependencies": ["libc.so.6"],
            },
        }
        self.assertTrue(validate(report))
        self.assertFalse(validate(report | {"sha256": "1234"}))
        self.assertFalse(validate(report | {"stage": "run-remediate"}))
        self.assertFalse(validate(report | {"sample": "/inputs/secret=leak"}))

    def test_package_four_stage_workflow_with_mocked_provider_queries(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            pkg = workspace / "demo-1.0.rpm"
            pkg.write_bytes(b"synthetic-package-bytes")

            def fake_tool(*args):
                if "--qf" in args:
                    return "demo\t1.0-1\tx86_64\n"
                if "--requires" in args:
                    return "rpmlib(CompressedFileNames) <= 3.0.4-1\nlibpresent.so.1()(64bit)\nlibmissing.so.2()(64bit) >= 2.0\n(libx or liby)\n"
                raise AssertionError(f"unexpected tool call: {args}")

            def fake_run(cmd, **_kwargs):
                req = cmd[-1]
                if req == "libpresent.so.1()(64bit)":
                    return subprocess.CompletedProcess(cmd, 0, stdout="libpresent.x86_64\n", stderr="")
                if req == "libmissing.so.2()(64bit) >= 2.0":
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
                raise AssertionError(f"unexpected subprocess call: {cmd}")

            db = sqlite3.connect(workspace / "state.sqlite3")
            try:
                db.executescript("""
                    CREATE TABLE samples(id TEXT PRIMARY KEY, kind TEXT, source TEXT, digest TEXT);
                    CREATE TABLE reports(id INTEGER PRIMARY KEY, sample TEXT, stage TEXT, at INTEGER, report TEXT);
                """)
                ns = self.mod["argparse"].Namespace
                with mock.patch.dict(self.mod["command"].__globals__, {"tool": fake_tool}), \
                     mock.patch.object(self.mod["subprocess"], "run", side_effect=fake_run):
                    r1 = self.mod["command"](db, ns(
                        command="app-inspect", elf=None, script=None,
                        package=str(pkg), installed=None, package_db=None,
                    ))
                    self.assertTrue(self.hook["valid_report"](r1))
                    self.assertEqual(r1["kind"], "package")
                    self.assertEqual(r1["inspection"]["name"], "demo")

                    sid = r1["sample_id"]
                    r2 = self.mod["command"](db, ns(
                        command="runtime-diagnose", sample=sid, package_db=None,
                    ))
                    self.assertTrue(self.hook["valid_report"](r2))
                    self.assertFalse(r2["analysis"]["compatible"])
                    self.assertEqual(r2["analysis"]["missing_requirements"], ["libmissing.so.2()(64bit) >= 2.0"])
                    self.assertEqual(r2["analysis"]["unresolved_requirements"], ["(libx or liby)"])
                    self.assertEqual(r2["analysis"]["providers"], {"libpresent.so.1()(64bit)": ["libpresent.x86_64"]})

                    r3 = self.mod["command"](db, ns(
                        command="run-remediate", sample=sid, package_db=None,
                    ))
                    self.assertTrue(self.hook["valid_report"](r3))
                    self.assertEqual(r3["remediation"]["status"], "remediation-required")

                    r4 = self.mod["command"](db, ns(
                        command="launch-verify", sample=sid, package_db=None,
                        library_dir=[], interpreter=None, smoke_check=True, smoke_arg=[],
                    ))
                    self.assertTrue(self.hook["valid_report"](r4))
                    self.assertFalse(r4["baseline_compatible"])
                    self.assertFalse(r4["candidate_compatible"])
                    self.assertFalse(r4["launch_ready"])
                    self.assertFalse(r4["launch_check"]["executed"])
            finally:
                db.close()


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validate = staticmethod(runpy.run_path(str(PACKAGE / "hooks/pre_finish.py"))["valid_report"])

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name)

    def stage(self, *args, check=True):
        return subprocess.run(
            [sys.executable, "-I", "-B", SCRIPT, "--work-dir", self.workspace, *args],
            check=check, capture_output=True, text=True, timeout=30,
        )

    def test_elf_four_stage_workflow_with_library_dir_and_smoke_check(self):
        sample = Path(shutil.which("readelf")).resolve()
        candidate_dir = self.workspace / "libs"
        candidate_dir.mkdir()
        initial = json.loads(self.stage("app-inspect", "--elf", sample).stdout)
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        self.assertEqual(initial["sha256"], digest)
        self.assertEqual(initial["host"]["default_python"], "3.12")
        self.assertTrue(self.validate(initial))
        sample_id = initial["sample_id"]

        diag = json.loads(self.stage("runtime-diagnose", "--sample", sample_id).stdout)
        self.assertEqual(diag["stage"], "runtime-diagnose")
        self.assertTrue(diag["analysis"]["compatible"])
        self.assertTrue(self.validate(diag))

        rem = json.loads(self.stage("run-remediate", "--sample", sample_id).stdout)
        self.assertEqual(rem["stage"], "run-remediate")
        self.assertEqual(rem["remediation"]["status"], "ready-to-run")
        self.assertTrue(self.validate(rem))

        verify = json.loads(self.stage(
            "launch-verify", "--sample", sample_id,
            "--library-dir", candidate_dir,
            "--smoke-check", "--smoke-arg=--version",
        ).stdout)
        self.assertEqual(verify["stage"], "launch-verify")
        self.assertEqual(verify["sha256"], digest)
        self.assertEqual(verify["candidate"]["sample"], str(sample))
        self.assertEqual(verify["candidate"]["tested_library_dirs"], [str(candidate_dir.resolve())])
        self.assertTrue(verify["baseline_compatible"])
        self.assertTrue(verify["candidate_compatible"])
        self.assertTrue(verify["launch_check"]["executed"])
        self.assertTrue(verify["launch_check"]["passed"])
        self.assertEqual(verify["launch_check"]["exit_code"], 0)
        self.assertTrue(verify["launch_ready"])
        self.assertTrue(self.validate(verify))

        for stage in STAGES:
            saved = self.workspace / f"{sample_id}-{stage}.json"
            self.assertTrue(saved.is_file())
            self.assertTrue(self.validate(json.loads(saved.read_text(encoding="utf-8"))))

        check = runpy.run_path(str(PACKAGE / "hooks/pre_finish.py"))["check_reports"]
        reports = list(self.workspace.glob("*.json"))
        state = self.workspace / "state.sqlite3"
        self.assertTrue(check([state, *reports]))
        self.assertFalse(check([state]))
        self.assertFalse(check([state, candidate_dir]))
        other = candidate_dir / state.name
        other.touch()
        self.assertFalse(check([other, *reports]))
        saved.write_text("{}", encoding="utf-8")
        self.assertFalse(check([state, *reports]))

    def test_script_bare_python_diagnosed_remediated_and_verified_with_managed_interpreter(self):
        script = self.workspace / "app_entry.py"
        bare_shebang = "".join(("#!", "/usr/bin/env ", "python", "3\n"))
        script.write_text(bare_shebang + "print('appcompat-smoke-ok')\n", encoding="utf-8")
        os.chmod(script, 0o644)

        initial = json.loads(self.stage("app-inspect", "--script", script).stdout)
        self.assertTrue(self.validate(initial))
        self.assertEqual(initial["kind"], "script")
        self.assertTrue(initial["inspection"]["uses_bare_python"])
        self.assertFalse(initial["inspection"]["executable"])

        sid = initial["sample_id"]
        diag = json.loads(self.stage("runtime-diagnose", "--sample", sid).stdout)
        self.assertTrue(self.validate(diag))
        self.assertFalse(diag["analysis"]["compatible"])
        issue_codes = {item["code"] for item in diag["analysis"]["issues"]}
        self.assertIn("bare-python-shebang", issue_codes)
        self.assertIn("not-executable", issue_codes)

        rem = json.loads(self.stage("run-remediate", "--sample", sid).stdout)
        self.assertTrue(self.validate(rem))
        self.assertEqual(rem["remediation"]["status"], "remediation-required")
        action_kinds = {action["kind"] for action in rem["remediation"]["actions"]}
        self.assertIn("bind-managed-python-shebang", action_kinds)
        self.assertIn("enable-execute-permission", action_kinds)

        verify = json.loads(self.stage(
            "launch-verify", "--sample", sid,
            "--interpreter", sys.executable,
            "--smoke-check",
        ).stdout)
        self.assertTrue(self.validate(verify))
        self.assertFalse(verify["baseline_compatible"])
        self.assertTrue(verify["candidate_compatible"])
        self.assertTrue(verify["candidate"]["managed_python_match"])
        self.assertEqual(verify["candidate_remediation"]["status"], "ready-to-run")
        self.assertTrue(verify["launch_check"]["executed"])
        self.assertTrue(verify["launch_check"]["passed"])
        self.assertIn("appcompat-smoke-ok", verify["launch_check"]["summary"])
        self.assertTrue(verify["launch_ready"])

    def test_script_compliant_managed_python_passes_baseline(self):
        script = self.workspace / "clean_entry.py"
        script.write_text("#!/usr/bin/env python3.12\nprint('ready')\n", encoding="utf-8")
        os.chmod(script, 0o755)

        initial = json.loads(self.stage("app-inspect", "--script", script).stdout)
        sid = initial["sample_id"]
        diag = json.loads(self.stage("runtime-diagnose", "--sample", sid).stdout)
        self.assertTrue(diag["analysis"]["compatible"])
        self.assertTrue(diag["analysis"]["managed_python_match"])
        self.assertEqual(diag["analysis"]["issues"], [])
        rem = json.loads(self.stage("run-remediate", "--sample", sid).stdout)
        self.assertEqual(rem["remediation"]["status"], "ready-to-run")

    def test_script_unmanaged_python_missing_shebang_and_failing_smoke_check(self):
        unmanaged = self.workspace / "legacy.py"
        unmanaged.write_text("#!/usr/bin/env python3.9\nimport sys\nsys.exit(3)\n", encoding="utf-8")
        os.chmod(unmanaged, 0o755)
        u_init = json.loads(self.stage("app-inspect", "--script", unmanaged).stdout)
        u_sid = u_init["sample_id"]
        u_diag = json.loads(self.stage("runtime-diagnose", "--sample", u_sid).stdout)
        self.assertFalse(u_diag["analysis"]["compatible"])
        self.assertIn("unmanaged-python-version", {i["code"] for i in u_diag["analysis"]["issues"]})
        u_rem = json.loads(self.stage("run-remediate", "--sample", u_sid).stdout)
        self.assertIn("migrate-to-managed-python", {a["kind"] for a in u_rem["remediation"]["actions"]})
        u_ver = json.loads(self.stage(
            "launch-verify", "--sample", u_sid,
            "--interpreter", sys.executable,
            "--smoke-check",
        ).stdout)
        self.assertTrue(self.validate(u_ver))
        self.assertTrue(u_ver["candidate_compatible"])
        self.assertTrue(u_ver["launch_check"]["executed"])
        self.assertFalse(u_ver["launch_check"]["passed"])
        self.assertEqual(u_ver["launch_check"]["exit_code"], 3)
        self.assertFalse(u_ver["launch_ready"])

        no_shebang = self.workspace / "plain.py"
        no_shebang.write_text("print('plain')\n", encoding="utf-8")
        p_init = json.loads(self.stage("app-inspect", "--script", no_shebang).stdout)
        p_diag = json.loads(self.stage("runtime-diagnose", "--sample", p_init["sample_id"]).stdout)
        self.assertIn("missing-shebang", {i["code"] for i in p_diag["analysis"]["issues"]})
        p_rem = json.loads(self.stage("run-remediate", "--sample", p_init["sample_id"]).stdout)
        self.assertIn("add-explicit-shebang", {a["kind"] for a in p_rem["remediation"]["actions"]})

    def test_script_rejects_binary_file_and_mismatched_options(self):
        sample = Path(shutil.which("readelf")).resolve()
        bad = self.stage("app-inspect", "--script", sample, check=False)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("binary file", bad.stderr)

        initial = json.loads(self.stage("app-inspect", "--elf", sample).stdout)
        sid = initial["sample_id"]
        self.stage("runtime-diagnose", "--sample", sid)
        wrong_opt = self.stage(
            "launch-verify", "--sample", sid, "--interpreter", sys.executable, check=False,
        )
        self.assertEqual(wrong_opt.returncode, 1)
        self.assertIn("--interpreter requires a script sample", wrong_opt.stderr)

    def test_changed_sample_requires_reinspect(self):
        sample = self.workspace / "sample"
        shutil.copyfile(shutil.which("readelf"), sample)
        initial = json.loads(self.stage("app-inspect", "--elf", sample).stdout)
        sample.write_bytes(b"changed input")
        result = self.stage("runtime-diagnose", "--sample", initial["sample_id"], check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("sample changed since app-inspect", result.stderr)
        self.assertFalse(list(self.workspace.glob("*-runtime-diagnose.json")))


class McpServerTests(unittest.TestCase):
    def test_compat_inspector_mcp_serves_runtime_baseline(self):
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "abi_baseline", "arguments": {}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "unknown_tool", "arguments": {}},
            },
        ]
        payload = "".join(json.dumps(msg) + "\n" for msg in messages)
        result = subprocess.run(
            [sys.executable, "-I", "-B", MCP_SERVER],
            input=payload, capture_output=True, text=True, check=True, timeout=10,
        )
        self.assertEqual(result.stderr, "")
        responses = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5])
        self.assertEqual(responses[0]["result"]["serverInfo"], {"name": "compat-inspector", "version": "1.0"})
        self.assertEqual(responses[1]["result"], {})
        self.assertEqual(responses[2]["result"]["tools"][0]["name"], "abi_baseline")
        baseline = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertEqual(baseline["target"], "Aegyce OS")
        self.assertEqual(baseline["workflow_stages"], list(STAGES))
        self.assertEqual(baseline["managed_python"]["default"], "3.12")
        self.assertEqual(responses[4]["error"]["code"], -32602)
