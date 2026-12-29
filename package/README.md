# AppCompat

[![English (current)](https://img.shields.io/badge/English-8C2F39?style=flat-square)](README.md)

AppCompat (`1.0`) is the Aegyce OS domain agent for inspecting, diagnosing, remediating, and verifying applications so they run cleanly on the current host. It evaluates read-only ELF binaries/libraries, runnable scripts, local packages, and installed packages, storing structured JSON reports and SQLite state in the runtime-allocated `/workspace`.

## Verify and Import

For a standalone signed `app-compat-1.0.agt` archive, verify its signature against the Aegyce OS publisher trust directory and inspect its descriptor:

```sh
agt verify --trust-dir ./trust app-compat-1.0.agt
agt inspect --json app-compat-1.0.agt
```

Sign in to the Aegyce OS TUI, run `/agents` to import the signed package path, and confirm any authorization prompt. Once imported, submit a requirement describing the application you want to diagnose or run on the current system.

## Four-Stage Workflow

Run the four packaged skills in order with the runtime-bound Python `3.12` interpreter (`-I`), reusing `/workspace` and the `sample_id` returned by `app-inspect`:

1. [`app-inspect`](skills/app-inspect/SKILL.md) — Record artifact SHA-256, host architecture/managed Python baseline, and ELF, script, or package metadata (`--elf`, `--script`, `--package`, or `--installed`).
2. [`runtime-diagnose`](skills/runtime-diagnose/SKILL.md) — Diagnose why the application cannot start on the current host (loader, architecture, `SONAME`, symbol versions, strong imports, bare/missing script interpreter, or missing package providers).
3. [`run-remediate`](skills/run-remediate/SKILL.md) — Generate concrete adaptation steps (isolated side-by-side library directory with `LD_LIBRARY_PATH`/RPATH/wrapper launcher, binding script shebangs to managed Python `3.12`, installing runtime dependencies, or rebuilding from source).
4. [`launch-verify`](skills/launch-verify/SKILL.md) — Re-evaluate candidate runtime settings (`--library-dir`, `--interpreter`, optional bounded `--smoke-check`) against baseline and record before/after launch readiness evidence.

The `pre_task` hook guards input path scope before execution, and the `pre_finish` hook validates every emitted JSON report under `/workspace`.

## Scope and Local Capabilities

Static analysis covers ELF headers, loader paths, `DT_NEEDED` dependencies, symbol versions, strong imports, script shebangs/interpreters, and declared package requirements. Runtime-only behavior such as `dlopen` plugins, custom loader configuration, configuration files, permissions, and network ports must be verified in an isolated target environment.

The local [`compat-inspector`](mcp/mcp.toml) MCP server returns the packaged runtime baseline offline, [`app-compat`](tools/app-compat/tool.toml) executes the four-stage compatibility workflow in isolated Python `3.12`, and the runtime compiles [`elf-probe`](tools/elf-probe/tool.toml) locally on the target machine.

## License

Licensed under [CC BY-NC 4.0](LICENSE).
