from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

from bug_vet import gate, ledger as ledger_mod, runner, shrinker, verify

NODE = shutil.which("node")


def test_unclassified_exit_code_counts_as_failure(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    probes = runs_dir / "exit7" / "probes"
    probes.mkdir(parents=True)
    (probes / "p_exit7.py").write_text(
        'OBLIGATION = "ob-manual-1"\nimport sys\nsys.exit(7)\n',
        encoding="utf-8",
    )
    res = runner.run_probes("exit7", runs_dir=runs_dir, python=sys.executable)
    row = res["results"][0]
    assert row["verdict"] == "ERROR(7)"
    assert res["failures"] == 1


def test_baseline_verify_red_to_green_and_test_evidence(tmp_path: Path) -> None:
    target = tmp_path / "repo"
    target.mkdir()
    mod = target / "calc.py"
    mod.write_text(
        "def normalize(text: str) -> str:\n"
        "    return text.strip()\n",
        encoding="utf-8",
    )
    test_file = target / "test_calc.py"
    test_file.write_text(
        "from calc import normalize\n\n"
        "def test_normalize_idempotent():\n"
        "    assert normalize(normalize('  hi  ')) == normalize('  hi  ')\n",
        encoding="utf-8",
    )

    runs_dir = tmp_path / "runs"
    run_path = runs_dir / "calc-run"
    (run_path / "probes").mkdir(parents=True)

    ledger_mod.sync_obligations(
        run_path,
        [
            {
                "id": "c-0001",
                "text": "normalize collapses internal whitespace",
                "source": "calc.py",
                "line": 1,
                "symbol": "normalize",
                "kind": "idempotence",
                "visibility": "public",
                "required_observation": "test",
            }
        ],
    )

    probe_file = runner.scaffold_probe(
        "calc-run",
        "c-0001",
        runs_dir=runs_dir,
        family="idempotence",
        out="probe_norm.py",
    )
    probe_file.write_text(
        'CLAIM = "c-0001"\n'
        "from calc import normalize\n\n"
        "def self_check():\n"
        "    return [] if normalize('a') == 'a' else ['broken']\n\n"
        "def main():\n"
        "    if self_check():\n"
        "        return 3\n"
        "    # expects collapsed internal whitespace\n"
        "    if normalize('a   b') != 'a b':\n"
        "        print('FAIL: internal whitespace kept')\n"
        "        return 1\n"
        "    print('PASS')\n"
        "    return 0\n\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n",
        encoding="utf-8",
    )

    # Baseline on unpatched tree fails
    base = verify.snapshot_baseline(
        "calc-run",
        runs_dir=runs_dir,
        python=sys.executable,
        cwd=target,
        env_pairs=[f"PYTHONPATH={target}"],
    )
    assert base["failing"] == ["probe_norm.py"]

    # Record probe run BEFORE patch as well
    runner.run_probes(
        "calc-run",
        runs_dir=runs_dir,
        python=sys.executable,
        cwd=target,
        env_pairs=[f"PYTHONPATH={target}"],
    )

    # Patch the bug
    mod.write_text(
        "def normalize(text: str) -> str:\n"
        "    return ' '.join(text.split())\n",
        encoding="utf-8",
    )

    # Verify flips red -> green
    ver = verify.verify_fix(
        "calc-run",
        runs_dir=runs_dir,
        python=sys.executable,
        cwd=target,
        env_pairs=[f"PYTHONPATH={target}"],
    )
    assert ver["ok"] is True
    assert ver["fixed"] == ["probe_norm.py"]

    # Real test-authority evidence closes the obligation requiring 'test'
    te = verify.run_test_evidence(
        "calc-run",
        "ob-c-0001",
        "python -m pytest -q",
        runs_dir=runs_dir,
        python=sys.executable,
        cwd=target,
        env_pairs=[f"PYTHONPATH={target}"],
    )
    assert te["authority"] == "test"
    assert te["verdict"] == "PASS"

    g = gate.evaluate_gate("calc-run", runs_dir=runs_dir, require_verification=True)
    assert g["state"] == "ready"
    assert g["exit_code"] == 0


def test_blocking_vacuity_forces_checker_bug_without_executing(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    probes = runs_dir / "vac-run" / "probes"
    probes.mkdir(parents=True)

    (probes / "p_taut.py").write_text(
        'CLAIM = "c-1"\n'
        "def self_check():\n"
        "    return []\n"
        "def check(failures):\n"
        "    assert True\n"
        "    print('EXECUTED-TAUT')\n",
        encoding="utf-8",
    )
    (probes / "p_swallow.py").write_text(
        'CLAIM = "c-1"\n'
        "def self_check():\n"
        "    if 1 != 1:\n"
        "        return ['broken']\n"
        "    return []\n"
        "def check(failures):\n"
        "    try:\n"
        "        assert 1 == 2\n"
        "    except Exception:\n"
        "        pass\n",
        encoding="utf-8",
    )
    (probes / "p_empty.py").write_text(
        'CLAIM = "c-1"\n'
        "def self_check():\n"
        "    return []\n"
        "def check(failures):\n"
        "    failures.append('x')\n",
        encoding="utf-8",
    )
    (probes / "p_noself.py").write_text(
        'CLAIM = "c-1"\n'
        "def check(failures):\n"
        "    failures.append('x')\n"
        "raise SystemExit(0)\n",
        encoding="utf-8",
    )

    res = runner.run_probes("vac-run", runs_dir=runs_dir, python=sys.executable, cwd=tmp_path)
    assert [row["verdict"] for row in res["results"]] == ["CHECKER_BUG"] * 4
    assert all(row["vacuity_issues"] for row in res["results"])
    assert not any("EXECUTED-TAUT" in row["output"] for row in res["results"])
    kinds = {issue["kind"] for row in res["results"] for issue in row["vacuity_issues"]}
    assert {"tautology-assert", "swallowed-assertion", "empty-self-check", "missing-self-check"} <= kinds

    g = gate.evaluate_gate("vac-run", runs_dir=runs_dir)
    assert g["state"] == "not-ready"
    assert g["exit_code"] == 1
    assert any(b["kind"] == "vacuous-probe" for b in g["blockers"])


def test_verify_flags_regression() -> None:
    before = {
        "results": [
            {"probe": "a.py", "verdict": "FAIL"},
            {"probe": "b.py", "verdict": "PASS"},
        ]
    }
    after = [
        {"probe": "a.py", "verdict": "PASS"},
        {"probe": "b.py", "verdict": "FAIL"},
    ]
    delta = verify.compare_verdicts(before, after)
    assert delta["fixed"] == ["a.py"]
    assert delta["regressed"] == ["b.py"]


def test_shrink_reads_bug_vet_input_and_minimizes_json(tmp_path: Path) -> None:
    probe = tmp_path / "shrink_probe.py"
    probe.write_text(
        "import json, os, sys\n"
        "p = os.environ.get('BUG_VET_INPUT') or os.environ.get('BUGCHECKUP_INPUT')\n"
        "data = json.loads(open(p, encoding='utf-8').read())\n"
        "def has_boom(node):\n"
        "    if isinstance(node, dict):\n"
        "        return node.get('boom') is True or any(has_boom(v) for v in node.values())\n"
        "    if isinstance(node, list):\n"
        "        return any(has_boom(v) for v in node)\n"
        "    return False\n"
        "sys.exit(1 if has_boom(data) else 0)\n",
        encoding="utf-8",
    )
    inp = tmp_path / "failing.json"
    inp.write_text(
        json.dumps(
            {
                "meta": {"tags": ["a", "b"], "note": "extra"},
                "rows": [{"x": 1}, {"y": {"boom": True, "noise": "中文注释"}}],
                "tail": "more",
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    runs_dir = tmp_path / "runs"
    res = shrinker.run_shrink(
        "shrink-run",
        probe,
        inp,
        runs_dir=runs_dir,
        python=sys.executable,
        cwd=tmp_path,
        max_runs=200,
    )
    assert res["confirmed"] is True
    assert res["minimal"] == {"boom": True}
    assert res["minimal_bytes"] < res["original_bytes"]
    assert Path(res["minimal_file"]).exists()


def test_diff_between_two_local_interpreters(tmp_path: Path) -> None:
    scenario = tmp_path / "scen.py"
    scenario.write_text(
        "import os, sys\n"
        "mode = os.environ.get('SCEN_MODE', 'old')\n"
        "for line in sys.stdin:\n"
        "    s = line.strip()\n"
        "    if s:\n"
        "        print(s.upper() if mode == 'new' else s)\n",
        encoding="utf-8",
    )
    inputs = tmp_path / "inputs.jsonl"
    inputs.write_text("alpha\nbeta\n", encoding="utf-8")
    res = verify.run_diff(
        "diff-run",
        scenario,
        inputs,
        runs_dir=tmp_path / "runs",
        old_python=sys.executable,
        new_python=sys.executable,
        old_env=["SCEN_MODE=old"],
        new_env=["SCEN_MODE=new"],
        cwd=tmp_path,
    )
    assert res["different"] == 2
    assert Path(res["artifact"]).exists()


@pytest.mark.skipif(NODE is None, reason="node is not available")
def test_node_probes_run_alongside_python_and_settle_ledger(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    probes = runs_dir / "node-run" / "probes"
    probes.mkdir(parents=True)

    (probes / "p_pass.mjs").write_text(
        "export const CLAIM = 'c-pass'\n"
        "function selfCheck() { if (1 !== 1) return ['bad']; return [] }\n"
        "console.log('PASS')\n",
        encoding="utf-8",
    )
    (probes / "p_fail.mjs").write_text(
        "export const CLAIM = 'c-fail'\n"
        "function selfCheck() { if (1 !== 1) return ['bad']; return [] }\n"
        "console.log('FAIL')\n"
        "process.exitCode = 1\n",
        encoding="utf-8",
    )
    (probes / "p_crash.mjs").write_text(
        "export const CLAIM = 'c-crash'\n"
        "function selfCheck() { if (1 !== 1) return ['bad']; return [] }\n"
        "throw new TypeError('boom before the check ran')\n",
        encoding="utf-8",
    )
    (probes / "p_ok.py").write_text(
        'CLAIM = "c-py"\n'
        "def self_check():\n"
        "    if 1 != 1:\n"
        "        return ['broken']\n"
        "    return []\n"
        "def check(failures):\n"
        "    if 1 == 2:\n"
        "        failures.append('never')\n"
        "def main():\n"
        "    failures = []\n"
        "    check(failures)\n"
        "    if failures:\n"
        "        return 1\n"
        "    print('PASS')\n"
        "    return 0\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n",
        encoding="utf-8",
    )

    ledger_mod.sync_obligations(
        runs_dir / "node-run",
        [
            {"id": cid, "text": cid, "source": "mod.py", "line": 1, "symbol": cid, "kind": "contract", "visibility": "public"}
            for cid in ("c-pass", "c-fail", "c-crash", "c-py")
        ],
    )

    res = runner.run_probes("node-run", runs_dir=runs_dir, python=sys.executable, cwd=tmp_path)
    verdicts = {row["probe"]: row["verdict"] for row in res["results"]}
    assert verdicts == {
        "p_crash.mjs": "ERROR",
        "p_fail.mjs": "FAIL",
        "p_ok.py": "PASS",
        "p_pass.mjs": "PASS",
    }
    assert runner.probe_binding(probes / "p_pass.mjs") == "c-pass"
    assert runner.has_self_check(probes / "p_pass.mjs") is True

    state = ledger_mod.load(runs_dir / "node-run")
    dispositions = {ob["id"]: ob["disposition"] for ob in state["obligations"]}
    assert dispositions == {
        "ob-c-crash": "unknown",
        "ob-c-fail": "probed-fail",
        "ob-c-pass": "probed-pass",
        "ob-c-py": "probed-pass",
    }
    gate_res = gate.evaluate_gate("node-run", runs_dir=runs_dir)
    assert gate_res["counts"]["probed-fail"] == 1
    assert gate_res["counts"]["probed-pass"] == 2
    assert gate_res["counts"]["unknown"] == 1
    assert gate_res["state"] == "partial"


@pytest.mark.skipif(NODE is None, reason="node is not available")
def test_node_probe_without_self_check_is_checker_bug(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    probes = runs_dir / "node-noself" / "probes"
    probes.mkdir(parents=True)
    (probes / "p_noself.mjs").write_text(
        "export const CLAIM = 'c-1'\nconsole.log('PASS')\n",
        encoding="utf-8",
    )
    res = runner.run_probes("node-noself", runs_dir=runs_dir, python=sys.executable, cwd=tmp_path)
    assert res["results"][0]["verdict"] == "CHECKER_BUG"
    assert res["results"][0]["vacuity_issues"][0]["kind"] == "missing-self-check"

    g = gate.evaluate_gate("node-noself", runs_dir=runs_dir)
    assert g["state"] == "not-ready"
    assert any(b["kind"] == "vacuous-probe" for b in g["blockers"])


def test_probe_runner_missing_does_not_abort_remaining_probes(monkeypatch, tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    probes = runs_dir / "mixed-run" / "probes"
    probes.mkdir(parents=True)
    (probes / "p_ok.py").write_text(
        'CLAIM = "c-ok"\n'
        "def self_check():\n"
        "    if 1 != 1:\n"
        "        return ['broken']\n"
        "    return []\n"
        "def check(failures):\n"
        "    if 1 == 2:\n"
        "        failures.append('never')\n"
        "def main():\n"
        "    failures = []\n"
        "    check(failures)\n"
        "    return 1 if failures else 0\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n",
        encoding="utf-8",
    )
    (probes / "p_node.mjs").write_text(
        "export const CLAIM = 'c-node'\n"
        "function selfCheck() { if (1 !== 1) return ['broken']; return [] }\n"
        "console.log('PASS')\n",
        encoding="utf-8",
    )

    real_argv = runner._probe_argv

    def fake_argv(probe: Path, interpreter: str, runtime: str) -> list[str]:
        if probe.suffix == ".mjs":
            raise RuntimeError("node is not on PATH; cannot execute .mjs probes")
        return real_argv(probe, interpreter, runtime)

    monkeypatch.setattr(runner, "_probe_argv", fake_argv)
    res = runner.run_probes("mixed-run", runs_dir=runs_dir, python=sys.executable, cwd=tmp_path)
    verdicts = {row["probe"]: row["verdict"] for row in res["results"]}
    assert verdicts == {"p_node.mjs": "ERROR", "p_ok.py": "PASS"}
    node_row = next(row for row in res["results"] if row["probe"] == "p_node.mjs")
    assert "cannot execute probe" in node_row["output"]


def test_ts_runner_command_uses_no_install_npx(monkeypatch) -> None:
    npx = "C:/tools/npx.exe"

    def fake_which(name: str) -> str | None:
        return npx if name == "npx" else None

    monkeypatch.setattr(runner.shutil, "which", fake_which)
    assert runner.ts_runner_command() == [npx, "--no-install", "tsx"]


def test_ts_probes_listed_only_with_local_ts_runner(monkeypatch, tmp_path: Path) -> None:
    probes = tmp_path / "runs" / "ts-run" / "probes"
    probes.mkdir(parents=True)
    (probes / "a.ts").write_text("const value = 1\n", encoding="utf-8")
    (probes / "b.mjs").write_text("console.log('x')\n", encoding="utf-8")

    monkeypatch.setattr(runner.shutil, "which", lambda name: None)
    assert [probe.name for probe in runner.list_probes(probes.parent)] == ["b.mjs"]

    monkeypatch.setattr(
        runner.shutil,
        "which",
        lambda name: "C:/tools/npx.exe" if name == "npx" else None,
    )
    assert [probe.name for probe in runner.list_probes(probes.parent)] == ["b.mjs"]

    monkeypatch.setattr(
        runner.shutil,
        "which",
        lambda name: "C:/tools/tsx.exe" if name == "tsx" else None,
    )
    assert [probe.name for probe in runner.list_probes(probes.parent)] == ["a.ts", "b.mjs"]


def test_js_arrow_empty_self_check_is_blocked(tmp_path: Path) -> None:
    empty_forms = [
        "export const CLAIM = 'c-1'\nconst selfCheck = () => {}\n",
        "export const CLAIM = 'c-1'\nconst selfCheck = () => []\n",
        "export const CLAIM = 'c-1'\nconst selfCheck = () => { return []; }\n",
        "export const CLAIM = 'c-1'\nconst selfCheck = function() {}\n",
        "export const CLAIM = 'c-1'\nconst selfCheck = async function() { return []; }\n",
    ]
    for source in empty_forms:
        audit = runner.audit_js_probe_source(source)
        assert audit["blocking"] is True, source
        assert audit["blocking_findings"][0]["kind"] == "empty-self-check"

    non_empty = "const selfCheck = () => { if (1 !== 1) return ['bad']; return [] }\n"
    assert runner.audit_js_probe_source(non_empty)["blocking"] is False

    probes = tmp_path / "runs" / "arrow-run" / "probes"
    probes.mkdir(parents=True)
    for index, source in enumerate(empty_forms):
        (probes / f"p_arrow_{index}.mjs").write_text(source, encoding="utf-8")
    res = runner.run_probes("arrow-run", runs_dir=tmp_path / "runs", python=sys.executable, cwd=tmp_path)
    assert [row["verdict"] for row in res["results"]] == ["CHECKER_BUG"] * len(empty_forms)


def test_scaffold_node_probe_template(tmp_path: Path) -> None:
    target = runner.scaffold_probe(
        "scaffold-node",
        "c-1",
        runs_dir=tmp_path / "runs",
        family="security-boundaries",
        ecosystem="node",
    )
    assert target.suffix == ".mjs"
    text = target.read_text(encoding="utf-8")
    assert "function selfCheck()" in text
    assert "c-1" in text
    assert "security-boundaries" in text


def test_uncaught_python_traceback_downgrades_to_error_not_fail(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run_path = runs_dir / "tb-run"
    (run_path / "probes").mkdir(parents=True)

    ledger_mod.sync_obligations(
        run_path,
        [
            {
                "id": "c-crash",
                "text": "contract check crashes before asserting",
                "source": "mod.py",
                "line": 1,
                "symbol": "fn",
                "kind": "contract",
                "visibility": "public",
            }
        ],
    )
    crash_probe = run_path / "probes" / "probe_crash.py"
    crash_probe.write_text(
        'CLAIM = "c-crash"\n'
        "def self_check():\n"
        "    raise TypeError('broken setup before check ran')\n"
        "if __name__ == '__main__':\n"
        "    self_check()\n",
        encoding="utf-8",
    )

    res = runner.run_probes("tb-run", runs_dir=runs_dir, python=sys.executable, cwd=tmp_path)
    assert res["results"][0]["exit_code"] == 1
    assert res["results"][0]["verdict"] == "ERROR"

    state = ledger_mod.load(run_path)
    assert state["obligations"][0]["disposition"] == "unknown"
    rep = ledger_mod.evaluate(state, probe_dir=run_path / "probes")
    assert rep["findings"] == []
    assert rep["state"] == "partial"
    assert any(b["kind"] == "inconclusive" for b in rep["blockers"])
