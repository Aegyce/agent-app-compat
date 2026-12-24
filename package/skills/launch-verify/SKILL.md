---
name: launch-verify
description: Verify an adapted runtime environment against baseline and record before/after compatibility and launch readiness evidence.
---

# launch-verify

Use the runtime-bound Python 3.12 interpreter in isolated mode and the allocated workspace.

```sh
"$AEGYCE_AGENT_PYTHON" -I /agent/scripts/app_compat.py --work-dir /workspace launch-verify --sample "$SAMPLE_ID"
```

Candidate verification options:

- `--library-dir /inputs/libs` (repeatable) to test isolated side-by-side shared library directories for an ELF sample.
- `--interpreter /opt/aegyce-python/3.12/bin/python3.12` to test a candidate interpreter for a script sample.
- `--smoke-check` (with optional repeatable `--smoke-arg=ARG`, e.g. `--smoke-arg=--version`) to run a bounded isolated launch probe and record exit status.

Retain both baseline and candidate evidence, and verify full application behavior separately when plugins, configuration, or network services are involved.

See [evidence fields](references/evidence.md).
