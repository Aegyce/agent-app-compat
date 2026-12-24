# Application runtime adaptation playbook

1. **Inspect (`app-inspect`)**: Capture the read-only artifact SHA-256, host architecture, and managed Python baseline (`3.11`–`3.14`, default `3.12`) for an ELF binary/library, runnable script, local package, or installed package.
2. **Diagnose (`runtime-diagnose`)**: Identify why the application cannot start on the current host — mismatched CPU architecture or missing dynamic loader, missing `DT_NEEDED` shared libraries (`SONAME`), missing glibc/library symbol versions or strong imports, bare or missing script interpreters, or missing package providers. Record static coverage limits explicitly (`dlopen` plugins, custom loader rules, configuration, permissions, and network ports).
3. **Remediate (`run-remediate`)**: Match each blocker to a bounded runtime fix:
   - Missing shared library or symbol version: install the missing runtime library, or stage a compatible side-by-side library directory and launch through a wrapper (`LD_LIBRARY_PATH` / RPATH). Rebuild from source when loader, architecture, or ABI cannot be bridged.
   - Script interpreter mismatch or bare Python shebang: rebind the script to an explicit Aegyce OS managed Python minor version (`3.12` default) or run it via the managed interpreter.
   - Missing or rich package dependencies: install the missing provider package and verify boolean dependencies with the host package transaction solver.
4. **Verify (`launch-verify`)**: Re-evaluate against the adapted environment (`--library-dir`, `--interpreter`, and optional isolated `--smoke-check`) and compare before/after compatibility evidence before rolling out to a target environment.
