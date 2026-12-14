"""Unified diff parser and deterministic PR risk classifier."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}

LOCKFILE_NAMES = frozenset(
    {
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "yarn.lock",
    }
)

MANIFEST_NAMES = frozenset(
    {
        "cargo.toml",
        "go.mod",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "setup.cfg",
        "setup.py",
    }
)

UNSAFE_ADDITION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("subprocess with shell=True", re.compile(r"\bshell\s*=\s*True\b")),
    ("TLS verification disabled (verify=False)", re.compile(r"\bverify\s*=\s*False\b")),
    ("dynamic eval/exec call", re.compile(r"\b(?:eval|exec)\s*\(")),
    ("unsafe React HTML injection (dangerouslySetInnerHTML)", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("unsafe yaml.load without SafeLoader", re.compile(r"\byaml\.load\s*\((?!.*Loader\s*=.*SafeLoader)")),
)

SQL_DDL_PATTERN = re.compile(r"\b(?:DROP\s+TABLE|DROP\s+COLUMN|ALTER\s+TABLE|TRUNCATE\s+TABLE)\b", re.IGNORECASE)
REMOVED_TEST_PATTERN = re.compile(r"^\s*(?:def\s+test_|async\s+def\s+test_|(?:it|test)\s*\(|#\[test\])")


@dataclass
class FileChange:
    """Stats and risk tags for one changed file in a unified diff."""

    path: str
    change_type: str  # modified | added | deleted | renamed
    additions: int = 0
    deletions: int = 0
    categories: set[str] = field(default_factory=set)
    findings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RiskAlert:
    """High-signal checklist alert triggered by the diff."""

    severity: str  # low | medium | high
    category: str
    path: str
    message: str


@dataclass
class PrSummary:
    """Structured analysis of a git diff or patch."""

    base_ref: str
    files: list[FileChange]
    alerts: list[RiskAlert]
    total_additions: int
    total_deletions: int
    highest_risk: str
    checklist: list[str]


def _classify_path(path: str) -> set[str]:
    norm = path.replace("\\", "/")
    lower = norm.lower()
    name = lower.rsplit("/", 1)[-1]
    cats: set[str] = set()

    if (
        lower.startswith(".github/workflows/")
        or name in {".gitlab-ci.yml", "jenkinsfile", "dockerfile", "docker-compose.yml", "compose.yml"}
        or lower.endswith(".dockerfile")
    ):
        cats.add("ci-workflow")

    if (
        "/migrations/" in f"/{lower}"
        or "/alembic/" in f"/{lower}"
        or name.endswith(".sql")
    ):
        cats.add("database-migration")

    if name in LOCKFILE_NAMES or name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
        cats.add("dependencies")

    if (
        "/test" in f"/{lower}"
        or "/tests/" in f"/{lower}"
        or name.startswith("test_")
        or name.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js", "_test.py", "_test.go", "_test.rs"))
    ):
        cats.add("tests")

    if any(tok in lower for tok in ("auth", "token", "secret", "crypto", "permission", "security", "oauth")):
        cats.add("security-sensitive")

    if lower.endswith((".md", ".rst", ".txt")) or lower.startswith("docs/"):
        cats.add("docs")

    if not cats:
        cats.add("source")
    return cats


def _clean_diff_path(raw: str) -> str:
    trimmed = raw.strip()
    if trimmed.startswith(("a/", "b/")):
        return trimmed[2:]
    return trimmed


def analyze_unified_diff(diff_text: str, base_ref: str = "HEAD") -> PrSummary:
    """Parse a git unified diff deterministically into file stats, risk alerts, and PR checklist."""
    files_by_path: dict[str, FileChange] = {}
    current: FileChange | None = None
    in_hunk = False
    alerts: list[RiskAlert] = []
    seen_alerts: set[tuple[str, str, str]] = set()

    def add_alert(severity: str, category: str, path: str, message: str) -> None:
        key = (category, path, message)
        if key not in seen_alerts:
            seen_alerts.add(key)
            alerts.append(RiskAlert(severity=severity, category=category, path=path, message=message))

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            rest = line[len("diff --git ") :].strip()
            parts = rest.split(" ")
            candidate = _clean_diff_path(parts[-1]) if parts else "unknown"
            current = files_by_path.get(candidate)
            if current is None:
                current = FileChange(path=candidate, change_type="modified", categories=_classify_path(candidate))
                files_by_path[candidate] = current
            continue

        if current is None:
            continue

        if line.startswith("new file mode "):
            current.change_type = "added"
        elif line.startswith("deleted file mode "):
            current.change_type = "deleted"
        elif line.startswith("rename to "):
            new_path = _clean_diff_path(line[len("rename to ") :])
            old_path = current.path
            current.path = new_path
            current.change_type = "renamed"
            current.categories = _classify_path(new_path)
            if old_path in files_by_path and old_path != new_path:
                del files_by_path[old_path]
                files_by_path[new_path] = current
        elif line.startswith("+++ ") and not line.startswith("+++ /dev/null"):
            target = _clean_diff_path(line[4:])
            if target != current.path:
                if current.path in files_by_path:
                    del files_by_path[current.path]
                current.path = target
                current.categories = _classify_path(target)
                files_by_path[target] = current
        elif line.startswith("@@ "):
            in_hunk = True
        elif in_hunk and line.startswith("+") and not line.startswith("+++"):
            current.additions += 1
            added_code = line[1:]
            if "tests" not in current.categories:
                for label, pat in UNSAFE_ADDITION_PATTERNS:
                    if pat.search(added_code):
                        current.categories.add("security-sensitive")
                        add_alert("high", "security-sensitive", current.path, f"Added {label}.")
            if SQL_DDL_PATTERN.search(added_code):
                current.categories.add("database-migration")
                add_alert("high", "database-migration", current.path, "Added destructive or schema-altering SQL DDL.")
        elif in_hunk and line.startswith("-") and not line.startswith("---"):
            current.deletions += 1
            removed_code = line[1:]
            if "tests" in current.categories and REMOVED_TEST_PATTERN.match(removed_code):
                add_alert("high", "deleted-tests", current.path, "Removed test case definition; verify coverage.")

    file_list = sorted(files_by_path.values(), key=lambda f: f.path)
    for fc in file_list:
        if "ci-workflow" in fc.categories:
            add_alert("high", "ci-workflow", fc.path, "Modified CI/workflow or container build definition.")
        if fc.change_type == "deleted" and "tests" in fc.categories:
            add_alert("high", "deleted-tests", fc.path, "Deleted entire test file.")
        if "database-migration" in fc.categories:
            add_alert("medium", "database-migration", fc.path, "Database migration or SQL script changed; verify rollback safety.")
        if "dependencies" in fc.categories:
            add_alert("medium", "dependencies", fc.path, "Dependency manifest or lockfile changed.")
        if "security-sensitive" in fc.categories and not any(a.path == fc.path and a.category == "security-sensitive" for a in alerts):
            add_alert("medium", "security-sensitive", fc.path, "Modified auth/token/permission-related path.")
        if fc.additions + fc.deletions >= 300 and "dependencies" not in fc.categories:
            add_alert("low", "large-change", fc.path, f"Large diff ({fc.additions}+ / {fc.deletions}- lines).")

    alerts.sort(key=lambda a: (-RISK_ORDER[a.severity], a.path, a.category, a.message))
    highest = "none"
    for a in alerts:
        if RISK_ORDER[a.severity] > RISK_ORDER[highest]:
            highest = a.severity

    total_add = sum(f.additions for f in file_list)
    total_del = sum(f.deletions for f in file_list)

    checklist: list[str] = []
    cats_present = {c for f in file_list for c in f.categories}
    if "tests" in cats_present:
        checklist.append("- [ ] Verified automated tests cover changed behavior cleanly")
    else:
        checklist.append("- [ ] Added or ran unit tests for code changes (no test file diff detected)")
    if "ci-workflow" in cats_present:
        checklist.append("- [ ] Audited workflow/container permissions and pinned action versions")
    if "database-migration" in cats_present:
        checklist.append("- [ ] Verified schema migration is backwards-compatible and reversible")
    if "dependencies" in cats_present:
        checklist.append("- [ ] Audited dependency updates and lockfile changes")
    if "security-sensitive" in cats_present:
        checklist.append("- [ ] Reviewed security-sensitive code paths and input validation")
    if not file_list:
        checklist = ["- [ ] No changes detected against base ref"]

    return PrSummary(
        base_ref=base_ref,
        files=file_list,
        alerts=alerts,
        total_additions=total_add,
        total_deletions=total_del,
        highest_risk=highest,
        checklist=checklist,
    )
