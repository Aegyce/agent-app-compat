---
name: runtime-diagnose
description: Diagnose why an inspected application cannot run on the current Aegyce OS host and separate static findings from runtime-only behavior.
---

# runtime-diagnose

Use the runtime-bound Python 3.12 interpreter in isolated mode and the allocated workspace.

```sh
"$AEGYCE_AGENT_PYTHON" -I /agent/scripts/app_compat.py --work-dir /workspace runtime-diagnose --sample "$SAMPLE_ID"
```

Confirm the artifact digest still matches `app-inspect`. Separate static findings — mismatched CPU architecture, missing dynamic loader, missing shared libraries (`SONAME`), missing symbol versions or strong imports, bare or missing script interpreters, and missing or rich package dependencies — from runtime-only behavior (`dlopen` plugins, configuration files, file permissions, and network ports).

See [evidence fields](references/evidence.md).
