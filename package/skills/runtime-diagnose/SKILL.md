---
name: runtime-diagnose
description: Diagnose why an inspected application cannot run on the current Aegyce OS host and separate static findings from runtime-only behavior.
---

# runtime-diagnose

Invoke the packaged `app_compat` tool (`tools/app-compat/app_compat.py`) in the sandbox through `invoke_controlled_tool` using capability `workspace.python` (the runtime executes it with managed Python 3.12 in isolated `-I` mode):

```json
{
  "capability": "workspace.python",
  "job": {
    "type": "agent_tool",
    "entry": "tools/app-compat/app_compat.py",
    "args": ["--work-dir", "/workspace", "runtime-diagnose", "--sample", "<SAMPLE_ID>"]
  },
  "paths": ["."]
}
```

Confirm the artifact digest still matches `app-inspect`. Separate static findings — mismatched CPU architecture, missing dynamic loader, missing shared libraries (`SONAME`), missing symbol versions or strong imports, bare or missing script interpreters, and missing or rich package dependencies — from runtime-only behavior (`dlopen` plugins, configuration files, file permissions, and network ports).

See [evidence fields](references/evidence.md).
