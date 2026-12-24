# run-remediate evidence

`run-remediate` produces a `remediation` object containing:

- `status`: `"ready-to-run"` when no static blockers were found, or `"remediation-required"` when actions are needed.
- `actions`: ordered list of adaptation items, each specifying `kind`, `strategy`, finding-specific targets, and concrete `guidance`.

Keep candidate runtime libraries in an approved, isolated directory instead of overwriting system libraries. Pass `<sample_id>-run-remediate.json` to the pre-finish hook before returning results.
