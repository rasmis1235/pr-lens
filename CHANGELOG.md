# Changelog

## 0.1.0 - 2026-12-14

- Initial release of `pr-lens` (zero runtime dependencies, zero LLM calls).
- Deterministic unified diff parser classifying CI/workflow edits, DB migrations, dependency/lockfile changes, deleted test cases, and unsafe code additions.
- Outputs ready-to-paste Markdown PR checklists, terminal summaries, and JSON with `--fail-on` risk gating.
