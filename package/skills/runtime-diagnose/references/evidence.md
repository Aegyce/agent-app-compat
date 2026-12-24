# runtime-diagnose evidence

`runtime-diagnose` verifies the artifact digest matches `app-inspect` and emits an `analysis` object containing:

- `compatible`: boolean result of static host checks.
- `coverage` and `runtime_limits`: explicit scope of static checks versus runtime-only behavior (`dlopen`/plugins, custom loader config, environment variables, permissions, and network ports).
- Kind-specific findings: missing loader, `SONAME`s, symbol versions, and strong symbols for ELF; shebang, bare Python detection, managed Python match, and missing interpreter issues for scripts; missing or rich dependency expressions for packages.

The tool writes `<sample_id>-runtime-diagnose.json` under `/workspace`. Pass its workspace path to the pre-finish hook before returning results.
