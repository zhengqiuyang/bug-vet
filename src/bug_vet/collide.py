"""GitHub unclaimed-issue scanner, timeline/PR collision gate, and repo admission gate."""

from __future__ import annotations

import json
import statistics
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from bug_vet.paths import ensure_run

GATE0_QUERY = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    isArchived
    isLocked
    hasPullRequestsEnabled
    pullRequestCreationPolicy
    viewerCanCreateIssues
    interactionAbility { limit expiresAt origin }
  }
}
"""

GATE1_QUERY = """
query($q: String!) {
  search(query: $q, type: ISSUE, first: 100) {
    nodes {
      ... on PullRequest {
        number
        title
        mergedAt
        createdAt
        author { login }
        mergedBy { login }
      }
    }
  }
}
"""

#: Interaction limits that stop outside contributors before a probe is worth writing.
HARD_INTERACTION_LIMITS = frozenset({"COLLABORATORS_ONLY", "ORG_MEMBERS_ONLY"})
#: Authors/mergers at or above this many merged PRs in the sample are quasi-core.
QUASI_CORE_MIN_PRS = 4
#: Minimum sampled merged PRs before the ratio is trusted.
MIN_SAMPLE = 3
EXTERNAL_RATIO_REJECT = 0.20
EXTERNAL_RATIO_CAUTION = 0.35
EXTERNAL_MEDIAN_DAYS_CAUTION = 30.0


def _gh_json(*args: str) -> object:
    try:
        completed = subprocess.run(
            ["gh", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("gh CLI is not installed on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("gh CLI timed out") from exc
    if completed.returncode != 0:
        err = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(f"gh {' '.join(args[:2])} failed: {err}")
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON from gh: {exc}") from exc


def _split_repo(repo: str) -> tuple[str, str]:
    owner, sep, name = repo.strip().partition("/")
    if not sep or not owner.strip() or not name.strip() or "/" in name:
        raise ValueError(f"invalid repository {repo!r}: expected owner/name")
    return owner.strip(), name.strip()


def _login(node: object) -> str:
    """Extract a lower-cased login from a GraphQL ``author``/``mergedBy`` node."""
    if isinstance(node, dict):
        value = node.get("login")
        if isinstance(value, str):
            return value.strip().lower()
    return ""


def is_bot_login(login: str) -> bool:
    """True for GitHub App accounts and the usual automation suspects."""
    low = login.strip().lower()
    return (
        low.endswith("[bot]")
        or low in {"dependabot", "renovate", "github-actions", "web-flow"}
        or low.startswith(("dependabot-", "renovate-", "github-actions-"))
    )


def _org_members(owner: str) -> set[str]:
    """Member logins for an org; user-owned repos simply return an empty set."""
    try:
        data = _gh_json("api", f"orgs/{owner}/members?per_page=100")
    except RuntimeError:
        return set()
    if not isinstance(data, list):
        return set()
    return {_login(item) for item in data if _login(item)}


def _parse_ts(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _gate0_data(repo: str) -> dict:
    owner, name = _split_repo(repo)
    response = _gh_json(
        "api",
        "graphql",
        "-f",
        f"query={GATE0_QUERY}",
        "-f",
        f"owner={owner}",
        "-f",
        f"name={name}",
    )
    if not isinstance(response, dict):
        raise RuntimeError("gh graphql returned a non-object for repository admission")
    if response.get("errors"):
        raise RuntimeError(f"gh graphql repository query failed: {response['errors']}")
    data = response.get("data") or {}
    repository = data.get("repository") if isinstance(data, dict) else None
    if not isinstance(repository, dict):
        raise RuntimeError(f"repository {repo!r} is not visible to this token")
    return repository


def _gate0_reasons(repository: dict) -> tuple[list[str], list[str]]:
    """Return ``(hard_reasons, caution_reasons)`` for the real-time admission gate."""
    hard: list[str] = []
    caution: list[str] = []
    if repository.get("isArchived") is True:
        hard.append("repository is archived")
    if repository.get("isLocked") is True:
        hard.append("repository conversations are locked")
    if repository.get("hasPullRequestsEnabled") is False:
        hard.append("pull requests are disabled")
    policy = repository.get("pullRequestCreationPolicy")
    if isinstance(policy, str) and policy != "ALL":
        hard.append(f"pullRequestCreationPolicy is {policy}")
    if repository.get("viewerCanCreateIssues") is False:
        caution.append("viewer cannot create issues; PR-only contribution may still be open")

    interaction = repository.get("interactionAbility")
    limit = interaction.get("limit") if isinstance(interaction, dict) else None
    if isinstance(limit, str) and limit:
        if limit in HARD_INTERACTION_LIMITS:
            hard.append(f"interaction limit is {limit}")
        elif limit != "CONTRIBUTORS_ONLY":
            caution.append(f"interaction limit is {limit}")
    return hard, caution


def _gate1_sample(repo: str, *, days: int) -> list[dict]:
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    query = f"repo:{repo} is:pr is:merged merged:>{since}"
    response = _gh_json("api", "graphql", "-f", f"query={GATE1_QUERY}", "-f", f"q={query}")
    if not isinstance(response, dict):
        raise RuntimeError("gh graphql returned a non-object for the merged-PR sample")
    if response.get("errors"):
        raise RuntimeError(f"gh graphql merged-PR search failed: {response['errors']}")
    data = response.get("data") or {}
    search = data.get("search") if isinstance(data, dict) else None
    nodes = search.get("nodes") if isinstance(search, dict) else None
    if not isinstance(nodes, list):
        raise RuntimeError("unexpected gh graphql shape for the merged-PR sample")
    return [node for node in nodes if isinstance(node, dict)]


def _gate1_metrics(repo: str, nodes: list[dict], *, days: int) -> dict:
    owner, _name = _split_repo(repo)
    members = _org_members(owner)

    merged_by_set: set[str] = set()
    authors: list[str] = []
    for node in nodes:
        merger = _login(node.get("mergedBy"))
        author = _login(node.get("author"))
        if merger and not is_bot_login(merger):
            merged_by_set.add(merger)
        authors.append(author)

    author_counts: dict[str, int] = {}
    for author in authors:
        if author:
            author_counts[author] = author_counts.get(author, 0) + 1

    now = datetime.now(timezone.utc)
    sample: list[dict] = []
    external: list[dict] = []
    for node in nodes:
        author = _login(node.get("author"))
        merger = _login(node.get("mergedBy"))
        # A merge queue / bot account is a normal way for a maintainer to land a
        # human PR; only the author identity decides whether the PR is external.
        if not author or is_bot_login(author):
            continue
        internal = (
            author in members
            or author in merged_by_set
            or author_counts.get(author, 0) >= QUASI_CORE_MIN_PRS
        )
        merged_at = _parse_ts(node.get("mergedAt"))
        created_at = _parse_ts(node.get("createdAt"))
        age_days = round((now - (merged_at or now)).total_seconds() / 86400, 1)
        latency_days = (
            round(((merged_at - created_at).total_seconds() / 86400), 1)
            if merged_at and created_at
            else None
        )
        row = {
            "number": node.get("number"),
            "author": author,
            "merged_by": merger,
            "merged_at": node.get("mergedAt"),
            "internal": internal,
            "age_days": age_days,
            "latency_days": latency_days,
        }
        sample.append(row)
        if not internal:
            external.append(row)

    latencies = [row["latency_days"] for row in external if row["latency_days"] is not None]
    external_ratio = round(len(external) / len(sample), 3) if sample else 0.0
    return {
        "window_days": days,
        "sampled_prs": len(sample),
        "external_prs": len(external),
        "internal_prs": len(sample) - len(external),
        "external_ratio": external_ratio,
        "external_median_days": round(statistics.median(latencies), 1) if latencies else None,
        "sample_floor": MIN_SAMPLE,
        "ratio_floor": EXTERNAL_RATIO_REJECT,
        "members_checked": len(members),
        "external": external,
    }


def _gate1_verdict(metrics: dict, caution_reasons: list[str]) -> tuple[str, list[str]]:
    reasons = list(caution_reasons)
    if metrics["sampled_prs"] < MIN_SAMPLE:
        reasons.append(f"only {metrics['sampled_prs']} merged PR(s) sampled in the window")
        return "CAUTION", reasons
    ratio = metrics["external_ratio"]
    if ratio < EXTERNAL_RATIO_REJECT:
        reasons.append(f"external merge ratio {ratio:.0%} is below the 20% floor")
        return "REJECTED", reasons
    if ratio < EXTERNAL_RATIO_CAUTION:
        reasons.append(f"external merge ratio {ratio:.0%} is below the 35% comfort line")
    median = metrics["external_median_days"]
    if median is not None and median > EXTERNAL_MEDIAN_DAYS_CAUTION:
        reasons.append(f"external median merge latency {median}d exceeds {EXTERNAL_MEDIAN_DAYS_CAUTION:.0f}d")
    return ("CAUTION" if reasons else "PASS"), reasons


def check_admission(
    repo: str,
    *,
    days: int = 30,
    runs_dir: str | Path | None = None,
    name: str | None = None,
) -> dict:
    """Run Gate 0 (live repo policy) and Gate 1 (real external merged-PR mix).

    Gate 0 is a one-vote veto: archived/locked repos, disabled PRs, non-``ALL``
    PR creation policy, or a hard interaction limit are ``REJECTED`` before any
    mining. Gate 1 samples merged PRs from the last ``days`` days, removes bots,
    hidden core mergers, org members, and quasi-core authors (>= 4 PRs), then
    scores the external share and median merge latency.
    """
    if days < 1:
        raise ValueError("days must be a positive integer")
    _split_repo(repo)

    gate0: dict = {"checked": False}
    gate0_reasons: list[str] = []
    caution_reasons: list[str] = []
    try:
        repository = _gate0_data(repo)
    except RuntimeError as exc:
        gate0 = {"checked": False, "error": str(exc)}
        gate0_reasons.append(f"Gate 0 could not be evaluated: {exc}")
    else:
        hard, caution_reasons = _gate0_reasons(repository)
        gate0 = {
            "checked": True,
            "is_archived": bool(repository.get("isArchived")),
            "is_locked": bool(repository.get("isLocked")),
            "has_pull_requests_enabled": repository.get("hasPullRequestsEnabled"),
            "pull_request_creation_policy": repository.get("pullRequestCreationPolicy"),
            "viewer_can_create_issues": repository.get("viewerCanCreateIssues"),
            "interaction_ability": repository.get("interactionAbility"),
        }
        gate0_reasons.extend(hard)

    gate1: dict = {"checked": False}
    gate1_reasons: list[str] = []
    if gate0_reasons:
        verdict = "REJECTED"
    else:
        try:
            nodes = _gate1_sample(repo, days=days)
        except RuntimeError as exc:
            gate1 = {"checked": False, "error": str(exc)}
            verdict = "CAUTION"
            gate1_reasons = [*caution_reasons, f"Gate 1 could not be sampled: {exc}"]
        else:
            gate1 = {"checked": True, **_gate1_metrics(repo, nodes, days=days)}
            verdict, gate1_reasons = _gate1_verdict(gate1, caution_reasons)
    gate1["reasons"] = gate1_reasons

    run_name = name or repo.replace("/", "__")
    out_dir = ensure_run(run_name, runs_dir=runs_dir)
    record = {
        "run": run_name,
        "repo": repo,
        "days": days,
        "verdict": verdict,
        "gate0": gate0,
        "gate0_reasons": gate0_reasons,
        "gate1": gate1,
        "reasons": [*gate0_reasons, *gate1_reasons],
    }
    artifact = out_dir / "admission-results.json"
    artifact.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    record["artifact"] = str(artifact)
    return record


def check_collision(
    repo: str,
    *,
    issue: int | None = None,
    keywords: list[str] | None = None,
    files: list[str] | None = None,
    runs_dir: str | Path | None = None,
    name: str | None = None,
    require_clear: bool = False,
) -> dict:
    """Check issue timeline cross-references, open PRs, and merged PRs for collisions."""
    verdict = "CLEAR"
    related = False
    findings: list[dict] = []

    def add(kind: str, number: int, title: str, url: str) -> None:
        findings.append({"kind": kind, "number": number, "title": title, "url": url})

    if issue is not None:
        timeline = _gh_json(
            "api",
            "-H",
            "Accept: application/vnd.github+json",
            f"repos/{repo}/issues/{issue}/timeline?per_page=100",
        )
        if isinstance(timeline, list):
            for event in timeline:
                if not isinstance(event, dict) or event.get("event") != "cross-referenced":
                    continue
                item = event.get("source", {}).get("issue") or {}
                if item.get("state") == "open":
                    add(
                        "linked-open-pr",
                        item.get("number", 0),
                        item.get("title", ""),
                        item.get("html_url", ""),
                    )
        if any(f["kind"] == "linked-open-pr" for f in findings):
            verdict = "BLOCKED"

    queries: list[tuple[str, str]] = []
    for keyword in keywords or []:
        queries.append(("keyword", keyword))
    for filename in files or []:
        queries.append(("file", Path(filename).name))

    target_names = list(files or [])
    for _kind, value in queries:
        for state in ("is:open", "is:merged"):
            label = "open" if state == "is:open" else "merged"
            result = _gh_json(
                "api",
                "search/issues?q=" + quote(f"repo:{repo} is:pr {state} {value}") + "&per_page=20",
            )
            items = result.get("items", []) if isinstance(result, dict) else []
            for item in items:
                number = item["number"]
                touches = False
                if target_names and state == "is:open":
                    pr_files = _gh_json("api", f"repos/{repo}/pulls/{number}/files?per_page=100")
                    changed = [f.get("filename", "") for f in pr_files] if isinstance(pr_files, list) else []
                    touches = any(
                        any(
                            path.endswith(spec) if "/" in spec else Path(path).name == spec
                            for path in changed
                        )
                        for spec in target_names
                    )
                add(f"{label}-pr", number, item["title"], item.get("html_url", ""))
                if state == "is:open" and (touches or not target_names):
                    verdict = "BLOCKED"
                elif state == "is:open" and not touches:
                    related = True

    unique = {(f["kind"], f["number"]): f for f in findings}
    findings = sorted(unique.values(), key=lambda f: (f["kind"], f["number"]))
    has_merged = any(f["kind"] == "merged-pr" for f in findings)

    run_name = name or repo.replace("/", "__")
    out_dir = ensure_run(run_name, runs_dir=runs_dir)
    record = {
        "run": run_name,
        "repo": repo,
        "issue": issue,
        "keywords": list(keywords or []),
        "files": list(files or []),
        "verdict": verdict,
        "merged_candidates": has_merged,
        "related_open_prs": related,
        "findings": findings,
    }
    artifact = out_dir / "collision-results.json"
    artifact.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    record["artifact"] = str(artifact)
    record["blocked"] = bool(require_clear and (verdict != "CLEAR" or has_merged))
    return record


def scan_issues(
    repo: str,
    *,
    runs_dir: str | Path | None = None,
    name: str | None = None,
    label: str | None = None,
    limit: int = 50,
    show: int = 25,
) -> dict:
    """List open issues and mark unclaimed targets (no linked PR, assignee, or comments)."""
    issues: list[dict] = []
    page = 1
    while len(issues) < limit:
        batch = _gh_json("api", f"repos/{repo}/issues?state=open&per_page=100&page={page}")
        if not isinstance(batch, list) or not batch:
            break
        issues.extend(item for item in batch if "pull_request" not in item)
        if len(batch) < 100:
            break
        page += 1
    if label:
        wanted = label.lower()
        issues = [
            item
            for item in issues
            if any(str(entry.get("name", "")).lower() == wanted for entry in item.get("labels", []))
        ]
    issues = issues[:limit]

    rows = []
    for issue in issues:
        timeline = _gh_json(
            "api",
            "-H",
            "Accept: application/vnd.github+json",
            f"repos/{repo}/issues/{issue['number']}/timeline?per_page=100",
        )
        refs = []
        if isinstance(timeline, list):
            for event in timeline:
                if not isinstance(event, dict) or event.get("event") != "cross-referenced":
                    continue
                source = event.get("source", {}).get("issue", {})
                if source.get("number"):
                    refs.append(
                        {
                            "number": source["number"],
                            "state": source.get("state"),
                            "title": source.get("title", ""),
                        }
                    )
        open_refs = [ref for ref in refs if ref["state"] == "open"]
        unclaimed = not refs and not issue.get("assignees") and issue["comments"] == 0
        rows.append(
            {
                "number": issue["number"],
                "title": issue["title"],
                "created": (issue.get("created_at") or "")[:10],
                "comments": issue["comments"],
                "assignees": [person.get("login") for person in issue.get("assignees", [])],
                "linked_prs": refs,
                "open_linked_prs": open_refs,
                "unclaimed": unclaimed,
            }
        )
    rows.sort(key=lambda row: (not row["unclaimed"], row["created"]))

    run_name = name or repo.replace("/", "__")
    out_dir = ensure_run(run_name, runs_dir=runs_dir)
    artifact = out_dir / "issues-results.json"
    payload = {"repo": repo, "label": label, "rows": rows}
    artifact.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    free = [row for row in rows if row["unclaimed"]]
    return {
        "run": run_name,
        "repo": repo,
        "artifact": str(artifact),
        "total": len(rows),
        "unclaimed": len(free),
        "rows": rows[:show],
    }
