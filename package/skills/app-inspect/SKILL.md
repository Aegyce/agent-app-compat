---
name: app-inspect
description: Inspect a local ELF binary/library, runnable script, local package, or installed package and record its digest, metadata, and host baseline.
---

# app-inspect

Invoke the packaged `app_compat` tool (`tools/app-compat/app_compat.py`) in the sandbox through `invoke_controlled_tool` using capability `workspace.python` (the runtime executes it with managed Python 3.12 in isolated `-I` mode):

```json
{
  "capability": "workspace.python",
  "job": {
    "type": "agent_tool",
    "entry": "tools/app-compat/app_compat.py",
    "args": ["--work-dir", "/workspace", "app-inspect", "--elf", "/inputs/sample"]
  },
  "paths": ["."]
}
```

Supported input modes (choose one):

- `--elf /inputs/sample` for an ELF executable or shared library.
- `--script /inputs/run.py` for a runnable script (checks shebang, interpreter binding, and execute permission).
- `--package /inputs/app.rpm` for a local software package file.
- `--installed NAME` for a package already installed on the current host.

Pass `--package-db /inputs/pkgdb` before the subcommand when querying an approved isolated package database. Save the returned `sample_id` for the remaining stages.

See [evidence fields](references/evidence.md).
