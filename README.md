# AppCompat

[![English (current)](https://img.shields.io/badge/English-8C2F39?style=flat-square)](README.md) [![简体中文 (available)](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-555555?style=flat-square)](README.zh-CN.md)

AppCompat (`1.0`, `agent_id = "app-compat"`) is the [Aegyce OS](https://github.com/Aegyce/Aegyce) ([aegyce.com](https://aegyce.com)) domain agent for getting applications to run cleanly on the current system. It inspects local ELF binaries and libraries, runnable scripts, and software packages, diagnoses why an application cannot start on the current host, recommends bounded runtime remediation steps, and verifies the adapted runtime environment with JSON reports and workspace SQLite evidence.

## Distribution & Installation (.agt)

AppCompat comes with Aegyce OS 1.0. Open `/agents` to manage it. For a standalone installation, run `agt install app-compat`.

For offline verification, download the [signed 1.0 package and checksum from Aegyce Marketplace](https://github.com/Aegyce/aegyce-marketplace/releases/tag/cert-app-compat-v1.0-cca4e45a3868). Save the [public verification files](https://github.com/Aegyce/aegyce-marketplace/tree/main/trust) in a local `trust/` directory.

```sh
sha256sum -c app-compat-1.0.agt.sha256
agt inspect app-compat-1.0.agt
agt verify --trust-dir ./trust app-compat-1.0.agt
```

## Usage

Provide a read-only ELF binary/library (`--elf`), runnable script (`--script`), local package file (`--package`), or installed package name (`--installed`) together with a runtime-allocated `/workspace`. Run the four workflow skills in order using the same workspace and the `sample_id` returned by `app-inspect`. The package runs on Aegyce OS managed Python `3.12` in isolated mode (`-I`).

## Skills

| Skill | Entry | Summary |
| --- | --- | --- |
| `app-inspect` | [`SKILL.md`](package/skills/app-inspect/SKILL.md) | Record the artifact SHA-256, metadata (ELF architecture/loader, script shebang/interpreter, or package identity), and current host baseline. |
| `runtime-diagnose` | [`SKILL.md`](package/skills/runtime-diagnose/SKILL.md) | Diagnose missing loaders, shared libraries (`SONAME`), symbol versions, strong imports, bare or missing script interpreters, and unresolved package dependencies while separating static checks from runtime-only behavior. |
| `run-remediate` | [`SKILL.md`](package/skills/run-remediate/SKILL.md) | Generate concrete runtime adaptation steps, including isolated side-by-side library directories (`LD_LIBRARY_PATH` / RPATH / wrapper launcher), managed Python `3.12` shebang binding, dependency installation, or source rebuild guidance. |
| `launch-verify` | [`SKILL.md`](package/skills/launch-verify/SKILL.md) | Compare the adapted runtime environment (`--library-dir`, `--interpreter`, and optional `--smoke-check`) against baseline and record before/after launch readiness evidence. |

## MCP Server

- [compat-inspector](package/mcp/mcp.toml) — Serves the packaged Aegyce OS ELF, SONAME, symbol version, and managed Python runtime baseline over local stdio.

## Tools

- [app-compat](package/tools/app-compat/tool.toml) — Runs the four-stage compatibility inspection, diagnosis, remediation, and launch-verification workflow on managed Python `3.12`.
- [elf-probe](package/tools/elf-probe/tool.toml) — Compiles locally to read ELF headers and report class, byte order, and CPU architecture.

## Packaging from Source

The `.agt` source tree lives under [`package/`](package/) (see [`package/README.md`](package/README.md)). From the repository root, build and inspect an unsigned `1.0` archive with `agt`:

```sh
agt pack package --output app-compat-1.0.agt
agt inspect --json app-compat-1.0.agt
```

## License

Original materials are licensed under [CC BY-NC 4.0](LICENSE). Commercial use requires [separate written permission](COMMERCIAL-LICENSE.md).
