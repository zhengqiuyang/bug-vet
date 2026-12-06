from __future__ import annotations

import json
import subprocess
from pathlib import Path

from bug_vet import bench, gate, ledger as ledger_mod, report, runner


def test_extract_all_falls_back_on_python_without_tar_filter(tmp_path: Path) -> None:
    class FakeArchive:
        def __init__(self) -> None:
            self.calls: list[object] = []

        def extractall(self, path: object, filter: str | None = None) -> None:
            if filter is not None:
                raise TypeError("extractall() got an unexpected keyword argument 'filter'")
            self.calls.append(path)

    archive = FakeArchive()
    bench._extract_all(archive, tmp_path)  # type: ignore[arg-type]
    assert archive.calls == [tmp_path]


def test_report_generates_markdown_json_sarif_and_pr(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run = runs_dir / "rep-run"
    (run / "probes").mkdir(parents=True)

    ledger_mod.sync_obligations(
        run,
        [
            {
                "id": "c-0001",
                "text": "encode/decode preserves string type",
                "source": "src/codec.py",
                "line": 12,
                "symbol": "decode",
                "kind": "roundtrip",
                "visibility": "public",
            },
            {
                "id": "c-0002",
                "text": "env fallback missing",
                "source": "src/leaf.py",
                "line": 44,
                "symbol": "call",
                "kind": "sibling-asymmetry",
                "visibility": "public",
            },
        ],
    )
    ledger_mod.record_probe_run(
        run,
        [{"probe": "p1.py", "claim": "c-0001", "verdict": "FAIL", "exit_code": 1, "output": "type changed"}],
        "python",
        tmp_path,
    )
    ledger_mod.record_falsification(
        run,
        "ob-c-0002",
        reason="caller resolves env",
        category="compensated-upstream",
        source_location="router.py:9",
    )
    gate.evaluate_gate("rep-run", runs_dir=runs_dir)

    res = report.generate_report(
        "rep-run",
        runs_dir=runs_dir,
        formats=("markdown", "json", "sarif"),
        include_pr=True,
    )
    assert res["state"] == "ready"
    assert res["finding_count"] == 1
    assert res["falsified_count"] == 1
    assert res["sarif_results"] == 1

    sarif = json.loads(Path(res["artifacts"]["sarif"]).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "bug-vet"
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/codec.py"
    assert loc["region"]["startLine"] == 12

    md = Path(res["artifacts"]["markdown"]).read_text(encoding="utf-8")
    assert "Confirmed Findings" in md
    assert "Falsified Hypotheses" in md
    assert "compensated-upstream" in md
    assert Path(res["artifacts"]["pr"]).exists()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def test_contractbench_materialize_and_eval_on_synthetic_git_repo(tmp_path: Path) -> None:
    repo = tmp_path / "mini_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")

    pkg = repo / "pkg"
    pkg.mkdir()
    target_file = pkg / "deser.py"
    target_file.write_text(
        "def load_config(data):\n"
        "    return list(data.get('items', {}).items())\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "buggy commit")
    parent_sha = _git(repo, "rev-parse", "HEAD")

    target_file.write_text(
        "def load_config(data):\n"
        "    items = data.get('items', {})\n"
        "    if not isinstance(items, dict):\n"
        "        raise ValueError('items must be a mapping')\n"
        "    return list(items.items())\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix commit")
    fix_sha = _git(repo, "rev-parse", "HEAD")

    cases_path = tmp_path / "cases.json"
    cases_path.write_text(
        json.dumps(
            [
                {
                    "id": "synthetic-deser",
                    "repo": "mini_repo",
                    "fix_ref": fix_sha,
                    "parent_ref": parent_sha,
                    "paths": ["pkg"],
                    "target": {"files": ["pkg/deser.py"], "symbol": "load_config"},
                    "why": "unsafe .get('items', {}).items()",
                }
            ]
        ),
        encoding="utf-8",
    )

    out_json = tmp_path / "out.json"
    out_md = tmp_path / "BENCH.md"
    res = bench.run_benchmark(
        cases_path,
        cache_dir=tmp_path / "cache",
        json_out=out_json,
        markdown_out=out_md,
        repos_root=tmp_path,
    )
    assert res["summary"]["recall_at_5_count"] == 1
    assert res["summary"]["post_fix_cleared_count"] == 1
    assert res["summary"]["skipped_count"] == 0
    assert out_json.exists()
    assert "HIT" in out_md.read_text(encoding="utf-8")


def test_bench_negative_control_requires_falsified_without_target_hits(monkeypatch, tmp_path: Path) -> None:
    cases = [
        {
            "id": name,
            "repo": "repo",
            "fix_ref": "a",
            "target": {"files": ["x.py"]},
            "expect": "falsified",
        }
        for name in ("neg-cleared", "neg-target-hit", "neg-not-filtered")
    ]
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(json.dumps(cases), encoding="utf-8")

    def fake_evaluate(case, cache_dir=None, repos_root=None):
        metrics = {
            "neg-cleared": (1, 0),
            "neg-target-hit": (1, 2),
            "neg-not-filtered": (0, 0),
        }
        falsified, target_hits = metrics[case["id"]]
        return {
            "id": case["id"],
            "repo": "repo",
            "fix_ref": "a",
            "parent_ref": "a",
            "why": "",
            "status": "evaluated",
            "expect": "falsified",
            "pre_fix": {
                "total_candidates": 0,
                "falsified_filtered": falsified,
                "target_hits": target_hits,
                "has_structural_hit": False,
                "rank_of_first_hit": None,
                "recall_at_5": False,
                "firing_oracles": [],
                "top_hit": None,
            },
            "post_fix": {
                "total_candidates": 0,
                "falsified_filtered": 0,
                "cleared_signatures": 0,
                "remaining_signatures": 0,
                "same_rule_hits": 0,
                "cleared": False,
                "fully_cleared": False,
            },
        }

    monkeypatch.setattr(bench, "evaluate_case", fake_evaluate)
    res = bench.run_benchmark(cases_path, cache_dir=tmp_path / "cache")
    assert res["summary"]["negative_control_count"] == 3
    assert res["summary"]["negative_control_cleared"] == 1
    assert res["summary"]["total_falsified_filtered"] == 2


def test_bench_negative_control_scopes_target_by_env_var(monkeypatch, tmp_path: Path) -> None:
    from bug_vet.oracles.base import Candidate

    fake_tree = tmp_path / "tree"
    fake_tree.mkdir()
    monkeypatch.setattr(bench, "resolve_repo", lambda raw, root=None: tmp_path)
    monkeypatch.setattr(bench, "materialize_ref", lambda *a, **kw: fake_tree)

    def fake_collect(tree, *, claim_tier="A"):
        surviving = [
            Candidate(
                oracle="siblings",
                family="env-asymmetry",
                file="mod.py",
                line=20,
                symbol="dispatch",
                detail="unrelated surviving bar",
                confidence="high",
                evidence={"rule": "env-asymmetry", "env_var": "BAR_API_BASE"},
            )
        ]
        falsified = [
            {
                "file": "mod.py",
                "line": 10,
                "symbol": "dispatch",
                "env_var": "FOO_API_BASE",
                "category": "compensated-upstream",
                "reason": "compensated",
            }
        ]
        return surviving, falsified

    monkeypatch.setattr(bench, "_collect_discovery_candidates", fake_collect)
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(
        json.dumps(
            [
                {
                    "id": "neg-scoped",
                    "repo": "repo",
                    "fix_ref": "a",
                    "target": {"files": ["mod.py"], "symbol": "dispatch", "env_var": "FOO_API_BASE"},
                    "expect": "falsified",
                }
            ]
        ),
        encoding="utf-8",
    )
    res = bench.run_benchmark(cases_path, cache_dir=tmp_path / "cache")
    assert res["cases"][0]["pre_fix"]["target_hits"] == 0
    assert res["cases"][0]["pre_fix"]["target_falsified"] == 1
    assert res["summary"]["negative_control_cleared"] == 1


def test_bench_skips_missing_repo_and_resolves_slug(tmp_path: Path) -> None:
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(
        json.dumps(
            [
                {
                    "id": "missing-repo",
                    "repo": "owner/absent-repo",
                    "fix_ref": "deadbeef",
                    "paths": [],
                    "target": {"files": ["x.py"]},
                    "why": "should be skipped",
                }
            ]
        ),
        encoding="utf-8",
    )
    out_md = tmp_path / "BENCH.md"
    res = bench.run_benchmark(
        cases_path,
        cache_dir=tmp_path / "cache",
        markdown_out=out_md,
        repos_root=tmp_path,
    )
    assert res["summary"]["total_cases"] == 0
    assert res["summary"]["skipped_count"] == 1
    assert res["cases"][0]["status"] == "SKIPPED"
    assert "SKIPPED" in out_md.read_text(encoding="utf-8")
    assert bench.resolve_repo("owner/absent-repo", tmp_path) is None


def test_report_sarif_suppresses_settled_candidates(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run = runs_dir / "sarif-sup"
    (run / "probes").mkdir(parents=True)

    (run / "candidates.json").write_text(
        json.dumps(
            {
                "run": "sarif-sup",
                "target": str(tmp_path / "repo"),
                "candidates": [
                    {
                        "oracle": "siblings",
                        "family": "sibling-asymmetry",
                        "file": "pkg/a.py",
                        "line": 10,
                        "symbol": "foo",
                        "detail": "settled as falsified",
                        "confidence": "high",
                    },
                    {
                        "oracle": "contracts",
                        "family": "type-contract",
                        "file": "pkg/b.py",
                        "line": 20,
                        "symbol": "bar",
                        "detail": "unsettled candidate",
                        "confidence": "high",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ledger_mod.sync_obligations(
        run,
        [
            {
                "id": "c-settled",
                "text": "settled as falsified",
                "source": str(tmp_path / "repo" / "pkg" / "a.py"),
                "line": 10,
                "symbol": "foo",
                "kind": "sibling-asymmetry",
                "visibility": "public",
            }
        ],
    )
    ledger_mod.record_falsification(
        run,
        "ob-c-settled",
        reason="false positive",
        category="false-positive",
        source_location="pkg/a.py:10",
    )

    rep = report.generate_report("sarif-sup", runs_dir=runs_dir, include_candidates=True)
    assert rep["sarif_results"] == 1
    sarif = json.loads(Path(rep["artifacts"]["sarif"]).read_text(encoding="utf-8"))
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]]
    assert uris == ["pkg/b.py"]
