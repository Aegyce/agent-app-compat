---
name: run-remediate
description: Generate concrete runtime adaptation actions so an application can run cleanly on the current Aegyce OS host.
---

# run-remediate

Use the runtime-bound Python 3.12 interpreter in isolated mode and the allocated workspace.

```sh
"$AEGYCE_AGENT_PYTHON" -I /agent/scripts/app_compat.py --work-dir /workspace run-remediate --sample "$SAMPLE_ID"
```

Map each finding from `runtime-diagnose` to a concrete adaptation step: staging compatible shared libraries in an isolated side-by-side directory (`LD_LIBRARY_PATH` / RPATH / wrapper launcher), installing missing runtime libraries or packages, rebinding script shebangs to Aegyce OS managed Python (`3.12` default), or rebuilding from source when the loader, architecture, or ABI cannot be bridged.

See [evidence fields](references/evidence.md).
