# AppCompat

[![简体中文（当前）](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-8C2F39?style=flat-square)](README.zh-CN.md) [![English (available)](https://img.shields.io/badge/English-555555?style=flat-square)](README.md)

AppCompat（`1.0`，`agent_id = "app-compat"`）是[Aegyce OS](https://github.com/Aegyce/Aegyce)（[aegyce.com](https://aegyce.com)）面向“让应用程序在当前系统顺利运行”的领域智能体。它面向本机ELF可执行程序与共享库、可执行脚本及本地/已安装软件包，完成基础检查、运行阻塞诊断、隔离环境适配建议与启动就绪验证，并将结构化JSON报告和状态写入工作区SQLite。

## .agt发行与安装

Aegyce OS 1.0内置AppCompat。打开`/agents`即可管理。单独安装时，运行`agt install app-compat`。

如需离线验证，请从[Aegyce Marketplace下载1.0签名包和校验文件](https://github.com/Aegyce/aegyce-marketplace/releases/tag/cert-app-compat-v1.0-cca4e45a3868)，把[公开验签文件](https://github.com/Aegyce/aegyce-marketplace/tree/main/trust)保存到当前目录下的`trust/`目录。

```sh
sha256sum -c app-compat-1.0.agt.sha256
agt inspect app-compat-1.0.agt
agt verify --trust-dir ./trust app-compat-1.0.agt
```

## 基本使用

提供只读的ELF可执行程序或共享库（`--elf`）、可执行脚本（`--script`）、本地软件包文件（`--package`）或已安装软件包名称（`--installed`），以及运行时分配的`/workspace`工作区。沿同一工作区和`app-inspect`返回的`sample_id`依次执行以下四项Skill。工具默认在内置Python3.12的隔离模式（`-I`）下运行。

## Skill清单

| Skill | 入口 | 职责简介 |
| --- | --- | --- |
| `app-inspect` | [`SKILL.md`](package/skills/app-inspect/SKILL.md) | 记录应用目标的SHA-256、基础元数据（ELF架构与加载器、脚本shebang与解释器、软件包信息）及当前主机运行基线。 |
| `runtime-diagnose` | [`SKILL.md`](package/skills/runtime-diagnose/SKILL.md) | 诊断当前主机无法启动应用的原因（动态加载器缺失、共享库`SONAME`缺失、符号版本或强引用符号缺失、裸用或缺失脚本解释器、未满足软件包依赖），并明确区分静态检查与动态运行行为。 |
| `run-remediate` | [`SKILL.md`](package/skills/run-remediate/SKILL.md) | 生成具体的当前系统运行适配方案，包括独立并存共享库目录（`LD_LIBRARY_PATH`/RPATH/启动包装脚本）、绑定内置Python3.12 shebang、补齐运行依赖或源码重编建议。 |
| `launch-verify` | [`SKILL.md`](package/skills/launch-verify/SKILL.md) | 将适配后的运行环境（`--library-dir`、`--interpreter`及可选`--smoke-check`）与基线对照，记录适配前后的兼容状态与启动就绪证据。 |

## MCP服务

- [compat-inspector](package/mcp/mcp.toml) — 通过本地stdio提供随包携带的Aegyce OS ELF、SONAME、符号版本与内置Python3.12运行基线。

## 内置工具

- [app-compat](package/tools/app-compat/tool.toml) — 在内置Python3.12隔离模式下执行检查、诊断、适配建议与启动验证四阶段工作流。
- [elf-probe](package/tools/elf-probe/tool.toml) — 在本机编译运行，读取ELF文件头并输出位宽、字节序与CPU架构信息。

## 从源码打包

`.agt`智能体包源码位于[`package/`](package/)（另见[`package/README.md`](package/README.md)）。在仓库根目录可使用`agt`构建并检查未签名的`1.0`归档：

```sh
agt pack package --output app-compat-1.0.agt
agt inspect --json app-compat-1.0.agt
```

## 许可协议

本仓库原创内容采用[CC BY-NC 4.0](LICENSE)许可协议。商业用途须另行取得[书面授权](COMMERCIAL-LICENSE.md)。
