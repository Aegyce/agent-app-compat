# AppCompat

[![简体中文（当前）](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-8C2F39?style=flat-square)](README.zh-CN.md) [![English (available)](https://img.shields.io/badge/English-555555?style=flat-square)](README.md)

本仓库维护 [Aegyce OS](https://github.com/Aegyce/Aegyce)（[aegyce.com](https://aegyce.com)）的应用运行适配领域 Agent **AppCompat**（`kind = "domain"`，版本 `1.0`，`agent_id = "app-compat"`）。它面向本机 ELF 可执行程序与共享库、可执行脚本及本地或已安装软件包，完成基础信息采集、启动阻塞诊断、受控环境适配方案生成与启动就绪验证，并将结构化 JSON 报告和状态记录写入工作区 SQLite。

AppCompat 采用 Aegyce 签名 **`.agt`** 能力包格式（`aegyce-agent/1`，版本 `1.0`，发布者命名空间 `aesy`），通过 [GitHub Releases](https://github.com/Aegyce/agent-app-compat/releases) 分发，并在 [Aegyce Marketplace](https://github.com/Aegyce/aegyce-marketplace) 登记官方目录、公开信任根与跨 AI 工具复用指南。

## .agt 发行包与验证安装

已签名的 `.agt` 交付包发布于 [GitHub Releases](https://github.com/Aegyce/agent-app-compat/releases)，并同步保存于 [`packaging/dist/`](packaging/dist/) 目录：

- **`.agt` 交付包**：[`packaging/dist/app-compat-1.0.agt`](packaging/dist/app-compat-1.0.agt)（确定性 ZIP 格式，清单与 RFC 5652 CMS 签名绑定至 `META-INF/descriptor.pb` 与 `META-INF/manifest.json`）
- **完整性校验文件**：[`packaging/dist/app-compat-1.0.agt.sha256`](packaging/dist/app-compat-1.0.agt.sha256)
- **发布者信任元数据**：[`packaging/dist/official-publisher-ca.pem`](packaging/dist/official-publisher-ca.pem) 与 [`packaging/dist/official-publisher-crl.pem`](packaging/dist/official-publisher-crl.pem)

从 [GitHub Releases](https://github.com/Aegyce/agent-app-compat/releases) 下载 `app-compat-1.0.agt` 与 `app-compat-1.0.agt.sha256` 后，可先核验完整性与签名，再在 Aegyce OS 中通过 `/agents` 或 `agt` 导入安装：

```bash
sha256sum -c app-compat-1.0.agt.sha256
agt inspect app-compat-1.0.agt
agt verify app-compat-1.0.agt
```

如需对照本地发布者信任目录（例如 [Aegyce Marketplace](https://github.com/Aegyce/aegyce-marketplace) 中的 `trust/`）校验证书链与吊销列表，可为 `agt verify` 追加 `--trust-dir <trust-dir>` 参数。若需在 Aegyce OS 之外复用 `.agt` 能力包，请参阅[在其他 AI 工具中使用 `.agt` 能力包](https://github.com/Aegyce/aegyce-marketplace/blob/main/docs/using-agt-with-other-ai-tools.zh-CN.md)。

## .agt 源码目录结构（package/）

`.agt` 能力包的完整源码位于 [`package/`](package/)（另见 [`package/README.md`](package/README.md)），包清单定义于 [`package/agent.toml`](package/agent.toml)：

- **包清单**：`schema_version = "aegyce-agent/1"`，`agent_id = "app-compat"`，`version = "1.0"`，`kind = "domain"`，发布者命名空间 `aesy`，受控运行时为 **Python `3.12`**（依赖宿主机 `readelf` 与 `rpm` 命令）
- **知识库**：[`package/knowledge/index.toml`](package/knowledge/index.toml) 索引 [`package/knowledge/abi-baseline.json`](package/knowledge/abi-baseline.json) 与 [`package/knowledge/adaptation-playbook.md`](package/knowledge/adaptation-playbook.md)
- **记忆结构**：[`package/memory/schema.toml`](package/memory/schema.toml)（`aegyce-memory/1`，共享校验规则位于 [`package/memory/shared/`](package/memory/shared/)）
- **规则与钩子**：基础规则见 [`package/rules/AGENT.md`](package/rules/AGENT.md)，条件规则见 [`package/rules/conditional/package-deps.md`](package/rules/conditional/package-deps.md)，生命周期钩子位于 [`package/hooks/pre_task.py`](package/hooks/pre_task.py) 与 [`package/hooks/pre_finish.py`](package/hooks/pre_finish.py)
- **图标资源**：[`package/assets/icon.svg`](package/assets/icon.svg)

### 内置 Skill

提供只读 ELF 可执行程序或共享库（`--elf`）、可执行脚本（`--script`）、本地软件包（`--package`）或已安装软件包名（`--installed`）及 `/workspace` 工作区后，沿同一工作区和 `app-inspect` 返回的 `sample_id` 顺序执行以下四项 Skill：

| Skill | 入口 | 职责简介 |
| --- | --- | --- |
| `app-inspect` | [`SKILL.md`](package/skills/app-inspect/SKILL.md) | 记录待检样本的 SHA-256、基础元数据（ELF 架构与加载器、脚本 shebang 与解释器、软件包标识）及当前主机基线。 |
| `runtime-diagnose` | [`SKILL.md`](package/skills/runtime-diagnose/SKILL.md) | 诊断当前主机无法启动应用的原因（动态加载器缺失、共享库 `SONAME` 缺失、符号版本或强引用符号缺失、解释器缺失或裸用、未满足依赖）。 |
| `run-remediate` | [`SKILL.md`](package/skills/run-remediate/SKILL.md) | 生成具体的运行适配步骤，包括隔离并存共享库目录（`LD_LIBRARY_PATH` / RPATH / 启动包装脚本）、绑定受控 Python `3.12` shebang 或源码重编建议。 |
| `launch-verify` | [`SKILL.md`](package/skills/launch-verify/SKILL.md) | 将适配后的运行环境（`--library-dir`、`--interpreter` 及可选 `--smoke-check`）与基线对比，记录适配前后的启动就绪证据。 |

### 内置工具

| 工具目录 | 工具名称 | 入口 | 职责简介 |
| --- | --- | --- | --- |
| `elf-probe` | `elf-probe` | [`tool.toml`](package/tools/elf-probe/tool.toml) | 本机编译运行的 C 辅助工具，用于解析 ELF 文件头并输出位宽、字节序与 CPU 架构。 |

### MCP 集成

| 服务名称 | 入口 | 职责简介 |
| --- | --- | --- |
| `compat-inspector` | [`mcp.toml`](package/mcp/mcp.toml) | 本地 stdio MCP 服务，提供随包携带的 Aegyce OS ELF、SONAME、符号版本与受控 Python `3.12` 运行基线。 |

### 运行测试

使用 Python `3.12` 运行 AppCompat 工作流与生命周期钩子单元测试：

```bash
python3.12 -m unittest discover -s tests -v
```

### 组件复用说明

其他 AI 工具可解包已签名的 `.agt` 发行包以复用 AppCompat 的 Skill、规则、基线知识、MCP 服务及检测脚本（详见 [Aegyce Marketplace — 在其他 AI 工具中使用 `.agt` 能力包](https://github.com/Aegyce/aegyce-marketplace/blob/main/docs/using-agt-with-other-ai-tools.zh-CN.md)）。具体能否加载及接入方式取决于目标 AI 工具支持的格式与接口规范。

## 许可协议

本仓库原创内容采用 [CC BY-NC 4.0](LICENSE) 许可协议。商业用途须另行取得[书面授权](COMMERCIAL-LICENSE.md)。
