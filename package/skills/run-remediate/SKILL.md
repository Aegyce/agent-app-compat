---
name: run-remediate
description: Generate concrete runtime adaptation actions so an application can run cleanly on the current Aegyce OS host.
---

# run-remediate

Invoke the packaged `app_compat` tool (`tools/app-compat/app_compat.py`) in the sandbox through `invoke_controlled_tool` using capability `workspace.python` (the runtime executes it with managed Python 3.12 in isolated `-I` mode):

```json
{
  "capability": "workspace.python",
  "job": {
    "type": "agent_tool",
    "entry": "tools/app-compat/app_compat.py",
    "args": ["--work-dir", "/workspace", "run-remediate", "--sample", "<SAMPLE_ID>"]
  },
  "paths": ["."]
}
```

Map each finding from `runtime-diagnose` to a concrete adaptation step: staging compatible shared libraries in an isolated side-by-side directory (`LD_LIBRARY_PATH` / RPATH / wrapper launcher), installing missing runtime libraries or packages, rebinding script shebangs to Aegyce OS managed Python (`3.12` default), or rebuilding from source when the loader, architecture, or ABI cannot be bridged.

See [evidence fields](references/evidence.md).
