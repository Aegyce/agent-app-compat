# AppCompat

[![English (current)](https://img.shields.io/badge/English-8C2F39?style=flat-square)](README.md) [![简体中文 (available)](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-555555?style=flat-square)](README.zh-CN.md)

This repository maintains **AppCompat**, the domain agent (`kind = "domain"`, version `1.0`, `agent_id = "app-compat"`) for diagnosing and adapting applications so they run cleanly on [Aegyce OS](https://github.com/Aegyce/Aegyce) ([aegyce.com](https://aegyce.com)). It inspects local ELF binaries and shared libraries, executable scripts, and software packages, identifies why an application cannot launch on the current host, produces bounded runtime adaptation steps, and verifies the adapted environment with structured JSON reports and workspace SQLite evidence.

AppCompat is distributed in Aegyce's signed **`.agt`** agent package format (`aegyce-agent/1`, version `1.0`, publisher namespace `aesy`) via [GitHub Releases](https://github.com/Aegyce/agent-app-compat/releases), indexed with official trust roots and cross-AI `.agt` usage documentation in [Aegyce Marketplace](https://github.com/Aegyce/aegyce-marketplace).

## Release Distribution (.agt)

Signed `.agt` release packages are published on [GitHub Releases](https://github.com/Aegyce/agent-app-compat/releases) and tracked under [`packaging/dist/`](packaging/dist/):

- **Package archive**: [`packaging/dist/app-compat-1.0.agt`](packaging/dist/app-compat-1.0.agt) (deterministic ZIP `.agt` bundle with `META-INF/descriptor.pb`, `META-INF/manifest.json`, and RFC 5652 CMS signature)
- **Integrity checksum**: [`packaging/dist/app-compat-1.0.agt.sha256`](packaging/dist/app-compat-1.0.agt.sha256)
- **Publisher trust metadata**: [`packaging/dist/official-publisher-ca.pem`](packaging/dist/official-publisher-ca.pem) and [`packaging/dist/official-publisher-crl.pem`](packaging/dist/official-publisher-crl.pem)

After downloading `app-compat-1.0.agt` and `app-compat-1.0.agt.sha256` from [GitHub Releases](https://github.com/Aegyce/agent-app-compat/releases), verify integrity and inspect or verify the `.agt` bundle before importing it in Aegyce OS via `/agents` or `agt`:

```bash
sha256sum -c app-compat-1.0.agt.sha256
agt inspect app-compat-1.0.agt
agt verify app-compat-1.0.agt
```

To verify against a local publisher trust directory (such as `trust/` from [Aegyce Marketplace](https://github.com/Aegyce/aegyce-marketplace)), pass `--trust-dir <trust-dir>` to `agt verify`. To reuse the `.agt` bundle outside Aegyce OS, see the [Using `.agt` Packages with Other AI Tools](https://github.com/Aegyce/aegyce-marketplace/blob/main/docs/using-agt-with-other-ai-tools.md) guide.

## Source Layout (package/)

The `.agt` package source tree lives under [`package/`](package/) (see also [`package/README.md`](package/README.md)) and is defined by [`package/agent.toml`](package/agent.toml):

- **Manifest**: `schema_version = "aegyce-agent/1"`, `agent_id = "app-compat"`, `version = "1.0"`, `kind = "domain"`, publisher namespace `aesy`, managed runtime **Python `3.12`** (requires `readelf` and `rpm` binaries on host)
- **Knowledge**: [`package/knowledge/index.toml`](package/knowledge/index.toml) indexing [`package/knowledge/abi-baseline.json`](package/knowledge/abi-baseline.json) and [`package/knowledge/adaptation-playbook.md`](package/knowledge/adaptation-playbook.md)
- **Memory**: [`package/memory/schema.toml`](package/memory/schema.toml) (`aegyce-memory/1`, shared workspace evidence guidance under [`package/memory/shared/`](package/memory/shared/))
- **Rules & Hooks**: Base rules in [`package/rules/AGENT.md`](package/rules/AGENT.md), conditional rules in [`package/rules/conditional/package-deps.md`](package/rules/conditional/package-deps.md), and lifecycle hooks [`package/hooks/pre_task.py`](package/hooks/pre_task.py) and [`package/hooks/pre_finish.py`](package/hooks/pre_finish.py)
- **Assets**: Agent icon in [`package/assets/icon.svg`](package/assets/icon.svg)

### Built-in Skills

Provide a read-only ELF binary or library (`--elf`), runnable script (`--script`), local package file (`--package`), or installed package name (`--installed`) together with `/workspace`, and run the four skills in order using the `sample_id` returned by `app-inspect`:

| Skill | Entry | Summary |
| --- | --- | --- |
| `app-inspect` | [`SKILL.md`](package/skills/app-inspect/SKILL.md) | Record the artifact SHA-256, metadata (ELF architecture and loader, script shebang and interpreter, or package identity), and current host baseline. |
| `runtime-diagnose` | [`SKILL.md`](package/skills/runtime-diagnose/SKILL.md) | Diagnose missing loaders, shared libraries (`SONAME`), symbol versions, strong imports, bare or missing script interpreters, and unresolved package dependencies. |
| `run-remediate` | [`SKILL.md`](package/skills/run-remediate/SKILL.md) | Generate concrete runtime adaptation steps, including isolated side-by-side library directories (`LD_LIBRARY_PATH` / RPATH / launcher wrapper), managed Python `3.12` shebang binding, or rebuild guidance. |
| `launch-verify` | [`SKILL.md`](package/skills/launch-verify/SKILL.md) | Compare the adapted runtime environment (`--library-dir`, `--interpreter`, and optional `--smoke-check`) against baseline and record before/after launch readiness evidence. |

### Built-in Tools

| Tool Directory | Tool Name | Entry | Summary |
| --- | --- | --- | --- |
| `elf-probe` | `elf-probe` | [`tool.toml`](package/tools/elf-probe/tool.toml) | Compiled C helper that reads ELF headers and reports class, byte order, and CPU architecture. |

### MCP Integrations

| Server | Entry | Summary |
| --- | --- | --- |
| `compat-inspector` | [`mcp.toml`](package/mcp/mcp.toml) | Local stdio MCP server exposing the packaged Aegyce OS ELF, SONAME, symbol version, and managed Python `3.12` baseline. |

### Running Tests

Run the AppCompat workflow and hook unit tests with Python `3.12`:

```bash
python3.12 -m unittest discover -s tests -v
```

### Component Reuse

Other AI tools can reuse AppCompat's skills, rules, baseline knowledge, MCP server, and inspection scripts by unpacking the signed `.agt` release package (see [Aegyce Marketplace — Using `.agt` Packages with Other AI Tools](https://github.com/Aegyce/aegyce-marketplace/blob/main/docs/using-agt-with-other-ai-tools.md)). Whether and how components load depends on the formats and interfaces supported by the host AI tool.

## License

Original materials are licensed under [CC BY-NC 4.0](LICENSE). Commercial use requires [separate written permission](COMMERCIAL-LICENSE.md).
