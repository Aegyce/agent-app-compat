"""Inspect, diagnose, remediate, and verify applications on Aegyce OS."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time


SEARCH_PATH = (
    "/opt/aegyce-python/3.12/bin:/opt/aegyce-python/3.13/bin:"
    "/opt/aegyce-python/3.14/bin:/usr/sbin:/usr/bin:/bin"
)
TOOL_ENV = {"PATH": SEARCH_PATH, "LC_ALL": "C"}
MANAGED_PYTHONS = ("3.11", "3.12", "3.13", "3.14")
DEFAULT_PYTHON = "3.12"
BARE_PYTHON_NAMES = frozenset({"python", "python3"})
ELF_MACHINE_ARCH = {
    "Advanced Micro Devices X86-64": "x86_64",
    "Intel 80386": "i386",
    "AArch64": "aarch64",
    "ARM": "arm",
    "RISC-V": "riscv64",
}
ELF_RUNTIME_LIMITS = [
    "dlopen and runtime-loaded plugins",
    "custom loader configuration or LD_PRELOAD",
    "application configuration, file permissions, and network ports",
]
SCRIPT_RUNTIME_LIMITS = [
    "third-party libraries and native extensions imported at runtime",
    "runtime environment variables and working directory",
    "application configuration, file permissions, and network ports",
]
PACKAGE_RUNTIME_LIMITS = [
    "package transaction solver and rich boolean dependencies",
    "post-install scripts and runtime service configuration",
    "dlopen plugins, file permissions, and network ports",
]


def tool(*args):
    result = subprocess.run(
        args, env=TOOL_ENV, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, errors="replace", timeout=30,
    )
    if result.returncode:
        raise ValueError(f"{args[0]}: {result.stderr.strip() or 'query failed'}")
    return result.stdout


def normalize_arch(value):
    lowered = value.strip().lower()
    if lowered in {"amd64", "x86_64"}:
        return "x86_64"
    if lowered in {"arm64", "aarch64"}:
        return "aarch64"
    if lowered in {"i386", "i486", "i586", "i686", "x86"}:
        return "i386"
    if lowered.startswith("arm"):
        return "arm"
    return lowered


def detect_managed_pythons():
    found = {}
    for minor in MANAGED_PYTHONS:
        if minor == "3.11":
            candidates = (
                Path("/usr/bin/python3.11"),
                Path("/opt/aegyce-python/3.11/bin/python3.11"),
            )
        else:
            candidates = (
                Path(f"/opt/aegyce-python/{minor}/bin/python{minor}"),
                Path(f"/usr/bin/python{minor}"),
            )
        for candidate in candidates:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                found[minor] = str(candidate)
                break
    return found


def host_baseline():
    return {
        "os": "Aegyce OS",
        "architecture": normalize_arch(platform.machine()),
        "default_python": DEFAULT_PYTHON,
        "managed_pythons": detect_managed_pythons(),
    }


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pkg_args(dbpath):
    return ["rpm", "--dbpath", str(dbpath)] if dbpath else ["rpm"]


def provenance(kind, source, dbpath):
    if kind == "installed":
        header = tool(
            *pkg_args(dbpath), "-q", "--qf", "%{NEVRA} %{SHA256HEADER}\\n",
            "--", source,
        )
        return hashlib.sha256(header.encode()).hexdigest()
    return sha(Path(source))


def elf(path):
    raw = tool("readelf", "-W", "-h", "-l", "-d", "--dyn-syms", "--version-info", "--", str(path))
    headers = dict(re.findall(r"^\s*(Class|Data|Machine):\s*(.+)$", raw, re.MULTILINE))
    if len(headers) != 3:
        raise ValueError(f"invalid ELF header in {path}")
    interpreter = re.search(r"Requesting program interpreter: ([^\]]+)", raw)
    tags = {}
    for key, value in re.findall(r"\((NEEDED|RPATH|RUNPATH|SONAME)\).*?\[([^\]]+)\]", raw):
        tags.setdefault(key, []).append(value)
    undefined, exports = set(), set()
    symbols = re.findall(
        r"^\s*\d+:\s+\S+\s+\d+\s+\S+\s+(GLOBAL|WEAK|UNIQUE)\s+(\S+)\s+(\S+)\s+(\S+)",
        raw, re.MULTILINE,
    )
    for bind, visibility, ndx, symbol in symbols:
        if ndx == "UND":
            if bind != "WEAK":
                undefined.add(symbol)
        elif visibility in {"DEFAULT", "PROTECTED"}:
            exports.add(symbol.replace("@@", "@"))
            if "@@" in symbol:
                exports.add(symbol.split("@@", 1)[0])
    definitions, needs = set(), {}
    section = None
    library = None
    for line in raw.splitlines():
        if line.startswith("Version definition section"):
            section = "definitions"
        elif line.startswith("Version needs section"):
            section = "needs"
        elif line.startswith("Version "):
            section = None
        if section == "definitions":
            name = re.search(r"\bName: (\S+)", line)
            if name:
                definitions.add(name[1])
        elif section == "needs":
            target = re.search(r"\bFile: (\S+)", line)
            if target:
                library = target[1]
            name = re.search(r"\bName: (\S+)", line)
            if library and name and "Flags: WEAK" not in line:
                needs.setdefault(library, set()).add(name[1])
    return {
        "header": headers,
        "interpreter": interpreter[1] if interpreter else None,
        "tags": tags,
        "undefined": undefined,
        "exports": exports,
        "definitions": definitions,
        "needs": needs,
    }


def embedded_paths(path, value):
    result = []
    for directories in value:
        for directory in directories.split(":"):
            directory = re.sub(r"\$\{ORIGIN\}|\$ORIGIN(?=/|$)", str(path.parent), directory)
            if directory.startswith("/") and "$" not in directory:
                result.append(Path(directory))
    return result


def parse_shebang(path):
    with path.open("rb") as stream:
        head = stream.read(512)
    if head.startswith(b"\x7fELF") or b"\x00" in head:
        raise ValueError("script sample appears to be a binary file")
    text = head.decode("utf-8", errors="replace")
    first_line = text.splitlines()[0] if text.splitlines() else ""
    shebang = None
    via_env = False
    interpreter = None
    interpreter_args = []
    if first_line.startswith("#!"):
        shebang = first_line.strip()
        body = first_line[2:].strip()
        try:
            tokens = shlex.split(body)
        except ValueError:
            tokens = body.split()
        if tokens:
            if Path(tokens[0]).name == "env":
                via_env = True
                index = 1
                while index < len(tokens) and (
                    tokens[index].startswith("-") or "=" in tokens[index]
                ):
                    index += 1
                if index < len(tokens):
                    interpreter = tokens[index]
                    interpreter_args = tokens[index + 1:]
            else:
                interpreter = tokens[0]
                interpreter_args = tokens[1:]
    base = Path(interpreter).name if interpreter else ""
    uses_bare_python = base in BARE_PYTHON_NAMES
    match = re.fullmatch(r"python(\d+\.\d+)", base)
    python_minor = match.group(1) if match else None
    return {
        "artifact_type": "script",
        "shebang": shebang,
        "via_env": via_env,
        "interpreter": interpreter,
        "interpreter_args": interpreter_args,
        "executable": os.access(path, os.X_OK),
        "uses_bare_python": uses_bare_python,
        "python_minor": python_minor,
    }


def resolve_interpreter(interpreter, via_env, managed_pythons):
    if not interpreter:
        return None
    if not via_env and "/" in interpreter:
        candidate = Path(interpreter)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
        return None
    base = Path(interpreter).name
    match = re.fullmatch(r"python(\d+\.\d+)", base)
    if match and match.group(1) in managed_pythons:
        return managed_pythons[match.group(1)]
    found = shutil.which(base, path=SEARCH_PATH)
    return str(Path(found).resolve()) if found else None


def inspect_artifact(kind, source, dbpath):
    if kind == "elf":
        info = elf(Path(source))
        return {
            "artifact_type": "elf",
            "header": info["header"],
            "interpreter": info["interpreter"],
            "direct_dependencies": info["tags"].get("NEEDED", []),
        }
    if kind == "script":
        return parse_shebang(Path(source))
    argv = pkg_args(dbpath)
    query = "-qp" if kind == "package" else "-q"
    raw = tool(*argv, query, "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n", "--", source)
    parts = (raw.splitlines()[0] if raw.splitlines() else "").split("\t")
    return {
        "artifact_type": kind,
        "name": parts[0] if len(parts) > 0 and parts[0] else None,
        "version": parts[1] if len(parts) > 1 and parts[1] else None,
        "architecture": parts[2] if len(parts) > 2 and parts[2] else None,
    }


def analyze_elf(path, overlays):
    metadata = {path: elf(path)}
    header = metadata[path]["header"]
    host_arch = normalize_arch(platform.machine())
    elf_arch = ELF_MACHINE_ARCH.get(header.get("Machine", "").strip())
    architecture_mismatch = bool(elf_arch and elf_arch != host_arch)
    interpreter = metadata[path]["interpreter"]
    missing_interpreter = None
    pending = [(path, [])]
    if interpreter:
        loader = Path(interpreter).resolve()
        if not loader.is_file():
            missing_interpreter = interpreter
        else:
            metadata[loader] = elf(loader)
            if metadata[loader]["header"] == header:
                pending.append((loader, []))
            else:
                missing_interpreter = interpreter
    bindings, requirements, missing, versions = [], set(), set(), []
    visited = set()
    providers = {}
    while pending:
        current, inherited = pending.pop(0)
        if current in visited:
            continue
        visited.add(current)
        if len(visited) > 256:
            raise ValueError("ELF dependency graph exceeds 256 objects")
        obj = metadata[current]
        requirements.update(obj["undefined"])
        tags = obj["tags"]
        runpath = embedded_paths(current, tags.get("RUNPATH", []))
        rpath = [] if "RUNPATH" in tags else embedded_paths(current, tags.get("RPATH", []))
        for name in tags.get("NEEDED", []):
            if "/" in name:
                candidates = [Path(name)] if name.startswith("/") else []
            else:
                directories = rpath + inherited + overlays + runpath
                defaults = [Path("/lib64"), Path("/usr/lib64"), Path("/lib"), Path("/usr/lib")]
                defaults.extend(sorted(Path("/lib").glob("*-linux-*")))
                candidates = [directory / name for directory in directories + defaults]
            provider = providers.get(name)
            for candidate in candidates if provider is None else ():
                if not candidate.is_file():
                    continue
                candidate = candidate.resolve()
                if candidate not in metadata:
                    try:
                        metadata[candidate] = elf(candidate)
                    except ValueError:
                        continue
                if metadata[candidate]["header"] == header:
                    provider = providers[name] = candidate
                    break
            if provider is None:
                missing.add(name)
                continue
            pending.append((provider, rpath + inherited))
            bindings.append({"consumer": str(current), "soname": name, "provider": str(provider)})
            for version in sorted(obj["needs"].get(name, set()) - metadata[provider]["definitions"]):
                versions.append({"consumer": str(current), "soname": name, "version": version})
    exports = set().union(*(metadata[p]["exports"] for p in visited))
    undefined = sorted(requirements - exports)
    return {
        "kind": "elf",
        "sample": str(path),
        "header": header,
        "architecture_mismatch": architecture_mismatch,
        "interpreter": interpreter,
        "missing_interpreter": missing_interpreter,
        "direct_dependencies": metadata[path]["tags"].get("NEEDED", []),
        "bindings": bindings,
        "missing_libraries": sorted(missing),
        "missing_versions": versions,
        "missing_symbols": undefined,
        "tested_library_dirs": [str(p) for p in overlays],
        "compatible": not (
            architecture_mismatch or missing or versions or undefined or missing_interpreter
        ),
        "coverage": "static ELF loader, shared library (SONAME), and symbol version checks",
        "runtime_limits": list(ELF_RUNTIME_LIMITS),
    }


def analyze_script(path, override_interpreter=None):
    info = parse_shebang(path)
    managed = detect_managed_pythons()
    issues = []
    if override_interpreter is not None:
        tested = str(override_interpreter)
        base = Path(tested).name
        uses_bare = base in BARE_PYTHON_NAMES
        match = re.fullmatch(r"python(\d+\.\d+)", base)
        py_minor = match.group(1) if match else None
        resolved = resolve_interpreter(tested, "/" not in tested, managed)
        if uses_bare:
            issues.append({
                "code": "bare-python-shebang",
                "detail": (
                    f"Candidate interpreter '{tested}' uses unversioned '{base}'; "
                    "select an explicit managed Python (3.11-3.14)."
                ),
            })
        if py_minor and py_minor not in MANAGED_PYTHONS:
            issues.append({
                "code": "unmanaged-python-version",
                "detail": (
                    f"Candidate Python {py_minor} is outside Aegyce OS "
                    "managed runtimes (3.11-3.14)."
                ),
            })
        if resolved is None:
            issues.append({
                "code": "missing-interpreter",
                "detail": (
                    f"Candidate interpreter '{tested}' was not found or is not "
                    "executable on the current host."
                ),
            })
        managed_match = (
            not uses_bare
            and resolved is not None
            and (py_minor is None or py_minor in MANAGED_PYTHONS)
        )
        return {
            "kind": "script",
            "sample": str(path),
            "shebang": info["shebang"],
            "interpreter": info["interpreter"],
            "resolved_interpreter": resolved,
            "executable": info["executable"],
            "uses_bare_python": uses_bare,
            "python_minor": py_minor,
            "managed_python_match": managed_match,
            "tested_interpreter": tested,
            "issues": issues,
            "compatible": not issues,
            "coverage": "static script interpreter resolution with candidate runtime override",
            "runtime_limits": list(SCRIPT_RUNTIME_LIMITS),
        }

    uses_bare = info["uses_bare_python"]
    py_minor = info["python_minor"]
    resolved = resolve_interpreter(info["interpreter"], info["via_env"], managed)
    if info["shebang"] is None or info["interpreter"] is None:
        issues.append({
            "code": "missing-shebang",
            "detail": "Script has no shebang line specifying an interpreter.",
        })
    else:
        if uses_bare:
            issues.append({
                "code": "bare-python-shebang",
                "detail": (
                    f"Script shebang uses bare '{Path(info['interpreter']).name}'; "
                    "bind explicitly to a managed Python (default 3.12)."
                ),
            })
        if py_minor and py_minor not in MANAGED_PYTHONS:
            issues.append({
                "code": "unmanaged-python-version",
                "detail": (
                    f"Script requests Python {py_minor}, outside Aegyce OS "
                    "managed runtimes (3.11-3.14)."
                ),
            })
        if resolved is None:
            issues.append({
                "code": "missing-interpreter",
                "detail": (
                    f"Declared interpreter '{info['interpreter']}' was not found "
                    "or is not executable on the current host."
                ),
            })
    if not info["executable"]:
        issues.append({
            "code": "not-executable",
            "detail": "Script file does not have execute (+x) permission for direct launch.",
        })
    managed_match = (
        info["interpreter"] is not None
        and not uses_bare
        and resolved is not None
        and (py_minor is None or py_minor in MANAGED_PYTHONS)
    )
    return {
        "kind": "script",
        "sample": str(path),
        "shebang": info["shebang"],
        "interpreter": info["interpreter"],
        "resolved_interpreter": resolved,
        "executable": info["executable"],
        "uses_bare_python": uses_bare,
        "python_minor": py_minor,
        "managed_python_match": managed_match,
        "tested_interpreter": None,
        "issues": issues,
        "compatible": not issues,
        "coverage": "static script shebang, execute permission, and host interpreter resolution",
        "runtime_limits": list(SCRIPT_RUNTIME_LIMITS),
    }


def analyze_package(kind, source, dbpath):
    argv = pkg_args(dbpath)
    query = "-qp" if kind == "package" else "-q"
    requirements = set(tool(*argv, query, "--requires", "--", source).splitlines())
    engine, unresolved, missing, providers = [], [], [], {}
    for requirement in sorted(requirements):
        if requirement.startswith("rpmlib("):
            engine.append(requirement)
        elif requirement.startswith("("):
            unresolved.append(requirement)
        else:
            result = subprocess.run(
                [*argv, "-q", "--whatprovides", "--qf", "%{NAME}.%{ARCH}\\n", "--", requirement],
                env=TOOL_ENV, capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0:
                providers[requirement] = sorted(set(result.stdout.splitlines()))
            elif result.returncode == 1 and not result.stderr:
                missing.append(requirement)
            else:
                raise ValueError("package provider query failed")
    return {
        "kind": kind,
        "sample": source,
        "providers": providers,
        "missing_requirements": missing,
        "package_engine_requirements": engine,
        "unresolved_requirements": unresolved,
        "compatible": not (missing or unresolved),
        "coverage": "declared package runtime dependencies compared against installed host providers",
        "runtime_limits": list(PACKAGE_RUNTIME_LIMITS),
    }


def remediate(analysis):
    actions = []
    kind = analysis["kind"]
    if kind == "elf":
        if analysis.get("architecture_mismatch"):
            actions.append({
                "kind": "rebuild-for-host-architecture",
                "strategy": "rebuild",
                "host_architecture": normalize_arch(platform.machine()),
                "binary_machine": analysis.get("header", {}).get("Machine", "unknown"),
                "guidance": (
                    "Application CPU architecture differs from the current host; "
                    "obtain a matching build or rebuild from source on Aegyce OS."
                ),
            })
        if analysis.get("missing_interpreter"):
            actions.append({
                "kind": "rebuild-for-host-loader",
                "strategy": "rebuild",
                "path": analysis["missing_interpreter"],
                "guidance": (
                    "Dynamic loader is unavailable or incompatible on this host; "
                    "rebuild from source against the current Aegyce OS loader."
                ),
            })
        for name in analysis.get("missing_libraries", []):
            actions.append({
                "kind": "provide-shared-library",
                "strategy": "isolated-library-dir-or-install",
                "soname": name,
                "guidance": (
                    "Install the missing runtime library package or stage a compatible "
                    "library in an isolated side-by-side directory launched via a wrapper "
                    "(LD_LIBRARY_PATH or RPATH)."
                ),
            })
        for item in analysis.get("missing_versions", []):
            actions.append({
                "kind": "bridge-or-rebuild-symbol-version",
                "strategy": "isolated-library-dir-or-rebuild",
                **item,
                "guidance": (
                    "Stage a compatible library exporting the required symbol version in an "
                    "isolated directory, or rebuild the application against current host "
                    "libraries when the ABI cannot be bridged."
                ),
            })
        if analysis.get("missing_symbols"):
            actions.append({
                "kind": "resolve-missing-symbols",
                "strategy": "isolated-library-dir-or-rebuild",
                "symbols": analysis["missing_symbols"],
                "guidance": (
                    "Provide the runtime library exporting the missing symbols in an isolated "
                    "directory or rebuild from source against current host libraries."
                ),
            })
    elif kind == "script":
        managed = detect_managed_pythons()
        default_path = managed.get(DEFAULT_PYTHON, "/opt/aegyce-python/3.12/bin/python3.12")
        for issue in analysis.get("issues", []):
            code = issue["code"]
            if code == "bare-python-shebang":
                actions.append({
                    "kind": "bind-managed-python-shebang",
                    "strategy": "shebang-rebind",
                    "recommended_python": DEFAULT_PYTHON,
                    "recommended_interpreter": default_path,
                    "guidance": (
                        "Update the script shebang to an explicit Aegyce OS managed Python "
                        "minor version (default 3.12: #!/usr/bin/env python3.12) or invoke "
                        "the script through the managed interpreter."
                    ),
                })
            elif code == "unmanaged-python-version":
                actions.append({
                    "kind": "migrate-to-managed-python",
                    "strategy": "interpreter-migration",
                    "requested_version": analysis.get("python_minor"),
                    "supported_versions": list(MANAGED_PYTHONS),
                    "recommended_python": DEFAULT_PYTHON,
                    "guidance": (
                        "Switch to an Aegyce OS managed Python runtime (3.11-3.14; 3.12 "
                        "default) and verify script dependencies."
                    ),
                })
            elif code == "missing-shebang":
                actions.append({
                    "kind": "add-explicit-shebang",
                    "strategy": "wrapper-or-shebang",
                    "guidance": (
                        "Add an explicit shebang naming the required interpreter or launch "
                        "the script through a wrapper script."
                    ),
                })
            elif code == "missing-interpreter":
                actions.append({
                    "kind": "install-or-rebind-interpreter",
                    "strategy": "install-or-wrapper",
                    "interpreter": analysis.get("tested_interpreter") or analysis.get("interpreter"),
                    "guidance": (
                        "Install the required interpreter on the current host or launch the "
                        "script via an available equivalent interpreter."
                    ),
                })
            elif code == "not-executable":
                actions.append({
                    "kind": "enable-execute-permission",
                    "strategy": "chmod",
                    "guidance": (
                        "Grant execute permission (chmod +x) on a writable copy or invoke "
                        "the script explicitly through its interpreter."
                    ),
                })
    else:
        for name in analysis.get("missing_requirements", []):
            actions.append({
                "kind": "install-runtime-dependency",
                "strategy": "install-package-or-library",
                "requirement": name,
                "guidance": (
                    "Install a host package providing this runtime dependency, or stage "
                    "the required library in an isolated side-by-side directory."
                ),
            })
        for name in analysis.get("unresolved_requirements", []):
            actions.append({
                "kind": "verify-rich-dependency",
                "strategy": "package-solver",
                "requirement": name,
                "guidance": (
                    "Evaluate this rich boolean dependency with the host package "
                    "transaction solver before installing."
                ),
            })
    return {
        "status": "remediation-required" if actions else "ready-to-run",
        "actions": actions,
    }


def sanitize_output(stdout, stderr):
    combined = (stdout.strip() or stderr.strip() or "completed with no output")
    single_line = re.sub(r"[\x00-\x1f\x7f]+", " ", combined).strip()
    return single_line[:240]


def run_smoke_check(kind, source, candidate, overlays, smoke_args):
    if kind in ("package", "installed"):
        return {
            "executed": False,
            "passed": None,
            "exit_code": None,
            "command": [],
            "summary": "package metadata check only; launch binary or script artifacts directly",
        }
    env = dict(TOOL_ENV)
    if kind == "elf":
        cmd = [str(source), *smoke_args]
        if not candidate["compatible"]:
            return {
                "executed": False,
                "passed": False,
                "exit_code": None,
                "command": cmd,
                "summary": "skipped smoke launch because static ELF checks reported blockers",
            }
        if overlays:
            env["LD_LIBRARY_PATH"] = ":".join(str(path) for path in overlays)
    else:
        interpreter = candidate.get("resolved_interpreter")
        if not interpreter:
            return {
                "executed": False,
                "passed": False,
                "exit_code": None,
                "command": [],
                "summary": "skipped smoke launch because no runnable interpreter resolved",
            }
        cmd = [interpreter, str(source), *smoke_args]
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {
            "executed": True,
            "passed": False,
            "exit_code": None,
            "command": cmd,
            "summary": sanitize_output("", str(error)),
        }
    return {
        "executed": True,
        "passed": proc.returncode == 0,
        "exit_code": proc.returncode,
        "command": cmd,
        "summary": sanitize_output(proc.stdout, proc.stderr),
    }


def record(db, sample, stage, details):
    report = {"schema_version": 1, "sample_id": sample, "stage": stage, **details}
    db.execute(
        "INSERT INTO reports(sample,stage,at,report) VALUES(?,?,?,?)",
        (sample, stage, int(time.time()), json.dumps(report, ensure_ascii=False)),
    )
    return report


def command(db, args):
    stage = args.command
    if stage == "app-inspect":
        kind, value = next(
            (key, getattr(args, key))
            for key in ("elf", "script", "package", "installed")
            if getattr(args, key)
        )
        if kind == "installed" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,127}", value):
            raise ValueError("invalid installed package name")
        source = value if kind == "installed" else str(Path(value).resolve(strict=True))
        if kind != "installed" and not Path(source).is_file():
            raise ValueError("sample must be a regular file")
        fingerprint = provenance(kind, source, args.package_db)
        inspection = inspect_artifact(kind, source, args.package_db)
        sample = hashlib.sha256(json.dumps([kind, source, fingerprint]).encode()).hexdigest()
        db.execute(
            "INSERT OR IGNORE INTO samples VALUES(?,?,?,?)",
            (sample, kind, source, fingerprint),
        )
        return record(
            db,
            sample,
            stage,
            {
                "kind": kind,
                "sample": source,
                "sha256": fingerprint,
                "host": host_baseline(),
                "inspection": inspection,
            },
        )

    row = db.execute("SELECT kind,source,digest FROM samples WHERE id=?", (args.sample,)).fetchone()
    if row is None:
        raise ValueError("sample is not inspected; run app-inspect first")
    kind, source, fingerprint = row
    if provenance(kind, source, args.package_db) != fingerprint:
        raise ValueError("sample changed since app-inspect")

    payload = db.execute(
        "SELECT report FROM reports WHERE sample=? AND stage='runtime-diagnose' ORDER BY id DESC LIMIT 1",
        (args.sample,),
    ).fetchone()
    if stage == "runtime-diagnose":
        if kind == "elf":
            analysis = analyze_elf(Path(source), [])
        elif kind == "script":
            analysis = analyze_script(Path(source))
        else:
            analysis = analyze_package(kind, source, args.package_db)
        result = {"analysis": analysis}
    elif payload is None:
        raise ValueError("run runtime-diagnose for the sample first")
    else:
        baseline = json.loads(payload[0])["analysis"]
        baseline_remediation = remediate(baseline)
        if stage == "run-remediate":
            result = {"remediation": baseline_remediation}
        else:
            overlays = [Path(p).resolve(strict=True) for p in args.library_dir]
            if any(not path.is_dir() for path in overlays) or (overlays and kind != "elf"):
                raise ValueError("candidate library directories require an ELF sample")
            if args.interpreter and kind != "script":
                raise ValueError("--interpreter requires a script sample")
            if kind == "elf":
                candidate = analyze_elf(Path(source), overlays)
            elif kind == "script":
                candidate = analyze_script(Path(source), override_interpreter=args.interpreter)
            else:
                candidate = analyze_package(kind, source, args.package_db)
            if args.smoke_check:
                launch_check = run_smoke_check(
                    kind, Path(source), candidate, overlays, args.smoke_arg
                )
            else:
                launch_check = {
                    "executed": False,
                    "passed": None,
                    "exit_code": None,
                    "command": [],
                    "summary": "static runtime check only; pass --smoke-check for isolated launch probe",
                }
            launch_ready = bool(candidate["compatible"] and launch_check["passed"] is not False)
            result = {
                "baseline_compatible": baseline["compatible"],
                "candidate_compatible": candidate["compatible"],
                "remediation": baseline_remediation,
                "candidate": candidate,
                "candidate_remediation": remediate(candidate),
                "launch_check": launch_check,
                "launch_ready": launch_ready,
            }

    if provenance(kind, source, args.package_db) != fingerprint:
        raise ValueError("sample changed during workflow")
    return record(db, args.sample, stage, {"sha256": fingerprint, **result})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--work-dir", type=Path, default=Path("/workspace"),
        help="writable directory allocated for this workflow (default: /workspace)",
    )
    parser.add_argument(
        "--package-db", type=Path,
        help="approved read-only package database directory for isolated execution",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    inspect_cmd = commands.add_parser("app-inspect")
    sample = inspect_cmd.add_mutually_exclusive_group(required=True)
    for option in ("elf", "script", "package", "installed"):
        sample.add_argument(f"--{option}")
    for name in ("runtime-diagnose", "run-remediate", "launch-verify"):
        sub = commands.add_parser(name)
        sub.add_argument("--sample", required=True)
        if name == "launch-verify":
            sub.add_argument("--library-dir", action="append", default=[])
            sub.add_argument("--interpreter")
            sub.add_argument("--smoke-check", action="store_true")
            sub.add_argument("--smoke-arg", action="append", default=[])
    args = parser.parse_args()
    workspace = args.work_dir.resolve(strict=True)
    if not workspace.is_dir():
        raise ValueError("work directory must already exist")
    db = sqlite3.connect(workspace / "state.sqlite3", timeout=30)
    try:
        with db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS samples(id TEXT PRIMARY KEY, kind TEXT, source TEXT, digest TEXT);
                CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, sample TEXT REFERENCES samples,
                    stage TEXT, at INTEGER, report TEXT);
                CREATE INDEX IF NOT EXISTS reports_sample_stage ON reports(sample,stage,id);
            """)
            result = command(db, args)
        encoded = json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n"
        report = workspace / f"{result['sample_id']}-{result['stage']}.json"
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=workspace, delete=False
        ) as staged:
            temporary = Path(staged.name)
            try:
                staged.write(encoded)
                staged.flush()
                os.replace(temporary, report)
            finally:
                temporary.unlink(missing_ok=True)
        print(encoded, end="")
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as error:
        print(f"AppCompat: {error}", file=sys.stderr)
        sys.exit(1)
