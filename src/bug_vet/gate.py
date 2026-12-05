"""Fail-closed readiness gate across ledger, red/green verification, and collision checks."""

from __future__ import annotations

import json
from pathlib import Path

from bug_vet import ledger as ledger_mod, runner
from bug_vet.paths import run_dir

STATE_EXIT_CODES = {"ready": 0, "partial": 2, "not-ready": 1}


def scan_vacuous_probes(probe_dir: str | Path) -> list[dict]:
    """Statically audit on-disk probes and return one row per blocking finding."""
    directory = Path(probe_dir)
    if not directory.is_dir():
        return []
    rows: list[dict] = []
    for probe in runner.list_probes(directory.parent):
        try:
            source = probe.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            rows.append({"probe": probe.name, "issues": [{"kind": "unreadable-probe", "detail": str(exc)}]})
            continue
        try:
            audit = runner._probe_audit(probe, source)
        except SyntaxError as exc:
            rows.append(
                {
                    "probe": probe.name,
                    "issues": [{"kind": "unparseable-probe", "detail": f"line {exc.lineno}: {exc.msg}"}],
                }
            )
            continue
        if audit and audit.get("blocking"):
            rows.append(
                {
                    "probe": probe.name,
                    "issues": audit.get("blocking_findings") or audit.get("findings") or [],
                }
            )
    return rows


def evaluate_gate(
    run_name: str,
    *,
    runs_dir: str | Path | None = None,
    require_verification: bool = False,
    require_collision: bool = False,
) -> dict:
    """Evaluate all artifacts for ``run_name``, persist ``gate.json``, and return readiness report."""
    path = run_dir(run_name, runs_dir=runs_dir)
    if not path.exists():
        raise FileNotFoundError(f"run directory does not exist: {path}")

    ledger = ledger_mod.load(path)
    report = ledger_mod.evaluate(ledger, probe_dir=path / "probes")

    ver_path = path / "verification.json"
    if ver_path.exists():
        verification = json.loads(ver_path.read_text(encoding="utf-8", errors="replace"))
        report["verification"] = {
            "fixed": verification.get("fixed", []),
            "still_failing": verification.get("still_failing", []),
            "regressed": verification.get("regressed", []),
        }
        if verification.get("regressed") or verification.get("still_failing"):
            report["blockers"].append(
                {
                    "kind": "verification-failed",
                    "still_failing": verification.get("still_failing", []),
                    "regressed": verification.get("regressed", []),
                }
            )
            report["state"] = "not-ready"
        elif require_verification and not verification.get("fixed"):
            report["blockers"].append({"kind": "verification-no-flip"})
            if report["state"] == "ready":
                report["state"] = "partial"
    elif require_verification:
        report["blockers"].append({"kind": "verification-missing"})
        if report["state"] == "ready":
            report["state"] = "partial"

    col_path = path / "collision-results.json"
    if col_path.exists():
        collision = json.loads(col_path.read_text(encoding="utf-8", errors="replace"))
        report["collision"] = {
            "verdict": collision.get("verdict"),
            "merged_candidates": collision.get("merged_candidates"),
            "related_open_prs": collision.get("related_open_prs"),
        }
        if collision.get("verdict") != "CLEAR":
            report["blockers"].append(
                {"kind": "collision-blocked", "verdict": collision.get("verdict")}
            )
            report["state"] = "not-ready"
    elif require_collision:
        report["blockers"].append({"kind": "collision-missing"})
        if report["state"] == "ready":
            report["state"] = "partial"

    # Final fail-closed backstop: a fake-green probe that was written outside the
    # write hook (shell heredoc, manual edit, copied file) still cannot certify a
    # run. Re-audit every probe currently on disk, independent of the ledger.
    vacuous = scan_vacuous_probes(path / "probes")
    if vacuous:
        report["vacuity"] = vacuous
        report["blockers"].append({"kind": "vacuous-probe", "probes": vacuous})
        report["state"] = "not-ready"

    gate_file = path / "gate.json"
    gate_file.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "run": run_name,
        "artifact": str(gate_file),
        "exit_code": STATE_EXIT_CODES.get(report["state"], 1),
        **report,
    }
