"""Output formatters (text, markdown, json) for pr-lens."""

from __future__ import annotations

import json

from pr_lens import __version__
from pr_lens.analyzer import PrSummary


def format_text(summary: PrSummary) -> str:
    lines: list[str] = [
        f"pr-lens summary vs {summary.base_ref}: {len(summary.files)} file(s), "
        f"+{summary.total_additions}/-{summary.total_deletions}, highest risk: {summary.highest_risk.upper()}"
    ]
    if summary.alerts:
        lines.append("")
        lines.append("Risk Alerts:")
        for a in summary.alerts:
            lines.append(f"  [{a.severity.upper()}] ({a.category}) {a.path}: {a.message}")
    if summary.files:
        lines.append("")
        lines.append("Changed Files:")
        for f in summary.files:
            cats = ", ".join(sorted(f.categories))
            lines.append(f"  {f.change_type:8s} {f.path} (+{f.additions}/-{f.deletions}) [{cats}]")
    return "\n".join(lines)


def format_markdown(summary: PrSummary) -> str:
    lines: list[str] = [
        f"## PR Diff Summary (`{summary.base_ref}`)",
        "",
        f"- **Files changed**: {len(summary.files)} (`+{summary.total_additions}` / `-{summary.total_deletions}`)",
        f"- **Highest risk**: `{summary.highest_risk}`",
        "",
    ]
    if summary.alerts:
        lines.append("### Risk Alerts")
        lines.append("")
        for a in summary.alerts:
            lines.append(f"- **{a.severity.upper()}** (`{a.category}`) `{a.path}`: {a.message}")
        lines.append("")
    lines.append("### Review Checklist")
    lines.append("")
    lines.extend(summary.checklist)
    return "\n".join(lines)


def format_json(summary: PrSummary) -> str:
    return json.dumps(
        {
            "version": __version__,
            "base_ref": summary.base_ref,
            "files_changed": len(summary.files),
            "total_additions": summary.total_additions,
            "total_deletions": summary.total_deletions,
            "highest_risk": summary.highest_risk,
            "alerts": [
                {
                    "severity": a.severity,
                    "category": a.category,
                    "path": a.path,
                    "message": a.message,
                }
                for a in summary.alerts
            ],
            "files": [
                {
                    "path": f.path,
                    "change_type": f.change_type,
                    "additions": f.additions,
                    "deletions": f.deletions,
                    "categories": sorted(f.categories),
                }
                for f in summary.files
            ],
            "checklist": summary.checklist,
        },
        indent=2,
    )
