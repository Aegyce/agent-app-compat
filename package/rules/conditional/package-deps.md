# Runtime dependency and library remediation

When recommending remediation steps so an application can run on the current Aegyce OS host:

- For missing shared libraries (`SONAME`) or symbol versions on an ELF binary, prefer installing the missing host runtime library or placing a compatible library in an isolated side-by-side directory launched with a wrapper (`LD_LIBRARY_PATH` / RPATH). Recommend rebuilding from source when the dynamic loader, CPU architecture, or symbol ABI cannot be bridged cleanly.
- For runnable scripts, require an explicit interpreter path or an explicit Aegyce OS managed Python minor version (`3.11`–`3.14`, default `3.12`) instead of unversioned `python` or `python3` shebangs.
- For package metadata, compare declared requirements against installed host providers, preserve version constraints in the evidence, and treat rich boolean dependencies or transaction conflicts as requiring a separate package solver check.
