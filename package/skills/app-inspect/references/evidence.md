# app-inspect evidence

`app-inspect` keeps every input read-only and records:

- `sample_id` and `sha256` fingerprint of the inspected artifact.
- `host`: current Aegyce OS architecture, default managed Python (`3.12`), and detected managed Python interpreters (`3.11`–`3.14`).
- `inspection`: artifact-specific metadata (ELF header/loader/direct dependencies, script shebang/interpreter/permissions, or package identity and architecture).

The tool writes `<sample_id>-app-inspect.json` under `/workspace`. Pass its workspace path to the pre-finish hook before returning results.
