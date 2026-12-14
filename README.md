# pr-lens

Zero-LLM deterministic git diff summarizer that classifies risky changes (DB migrations, CI/workflow edits, dependency/lockfile bumps, deleted tests, and unsafe code patterns) into an actionable PR checklist.

## Why pr-lens?

Most PR assistants require external LLM API keys, send code off-machine, or give non-deterministic summaries. `pr-lens` runs 100% locally and offline in milliseconds:

- **High-Signal Risk Classification**: Flags CI workflow edits, DB migrations/DDL, lockfile bumps, deleted tests, and unsafe sink additions (`shell=True`, `eval(`, `verify=False`, `dangerouslySetInnerHTML`).
- **PR Checklist Generator**: Outputs clean Markdown summaries ready to paste into pull requests or CI job summaries.
- **CI Risk Gate**: Fail PR builds automatically with `--fail-on high` when unexpected high-risk patterns appear.

## Usage

```bash
pip install pr-lens

# Summarize diff against origin/main
pr-lens origin/main

# Output Markdown checklist
pr-lens origin/main --format markdown

# Analyze a saved unified diff patch offline
pr-lens --diff-file changes.patch --format json

# Enforce CI risk gate
pr-lens origin/main --fail-on high
```
