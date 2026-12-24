# launch-verify evidence

`launch-verify` re-verifies artifact provenance and records before/after launch readiness:

- `baseline_compatible` and `candidate_compatible`: static compatibility before and after candidate adaptation.
- `remediation` and `candidate_remediation`: remaining blockers before and after adaptation.
- `candidate`: full candidate diagnosis (`--library-dir` overlays for ELF or `--interpreter` resolution for scripts).
- `launch_check` and `launch_ready`: isolated smoke launch status (when `--smoke-check` is requested) and overall launch readiness flag.

The tool writes `<sample_id>-launch-verify.json` under `/workspace`. Pass its workspace path to the pre-finish hook before returning results.
