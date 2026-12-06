from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

from bug_vet import collide


def _bin_path(name: str) -> str:
    # sys.executable lives in Scripts/ inside a venv but in the install root on
    # a stock Windows CI runner; sysconfig knows where console scripts land.
    scripts_dir = Path(sysconfig.get_path("scripts") or Path(sys.executable).parent)
    candidates = [scripts_dir / f"{name}.exe", scripts_dir / name]
    for exe in candidates:
        if exe.exists():
            return str(exe)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"CLI binary {name!r} not found under {scripts_dir}")


def test_cli_help_and_alias() -> None:
    for cmd in ("bug-vet", "bugvet"):
        proc = subprocess.run(
            [_bin_path(cmd), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        assert proc.returncode == 0
        assert "setup" in proc.stdout
        assert "mcp" in proc.stdout
        assert "falsify" in proc.stdout


def test_plugin_bundle_lives_in_package_data() -> None:
    import importlib.resources as resources

    from bug_vet import setup_agents

    plugin_root = setup_agents._default_plugin_source()
    assert plugin_root.name == "plugin"
    assert (plugin_root / "hooks" / "guard_probe_vacuity.py").is_file()
    assert resources.files("bug_vet").joinpath("plugin", "plugin.json").is_file()


def test_setup_preview_and_safe_project_apply(tmp_path: Path) -> None:
    # Preview does not modify disk
    preview = subprocess.run(
        [_bin_path("bug-vet"), "setup", "--client", "all", "--json"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert preview.returncode == 0
    data = json.loads(preview.stdout)
    assert data["apply"] is False
    assert set(data["configs"]) == {"claude", "cursor", "codex", "dsh", "antigravity"}
    assert not (tmp_path / ".mcp.json").exists()

    # Apply merges safely and preserves existing mcpServers
    existing = {"mcpServers": {"other": {"command": "other-tool", "args": []}}}
    (tmp_path / ".mcp.json").write_text(json.dumps(existing), encoding="utf-8")

    applied = subprocess.run(
        [_bin_path("bug-vet"), "setup", "--client", "all", "--apply", "--project-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert applied.returncode == 0
    assert (tmp_path / ".mcp.json.bak").exists()
    merged = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert "other" in merged["mcpServers"]
    assert merged["mcpServers"]["bug-vet"]["args"] == ["mcp"]
    cursor_cfg = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_cfg["mcpServers"]["bug-vet"]["command"] == "bug-vet"
    assert (tmp_path / ".agents" / "plugins" / "bug-vet" / "plugin.json").is_file()


def test_setup_uvx_shortcut_emits_uvx_command(tmp_path: Path) -> None:
    proc = subprocess.run(
        [_bin_path("bug-vet"), "setup", "--uvx", "--json"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    for name in ("claude", "cursor", "codex", "dsh", "antigravity"):
        cfg = data["configs"][name]
        if cfg["format"] == "json":
            entry = cfg["payload"]["mcpServers"]["bug-vet"] if name != "antigravity" else cfg["payload"]["mcpServers"]["bug-vet-mcp"]
            assert entry["command"] == "uvx"
            assert entry["args"] == ["bug-vet", "mcp"]


def _run_hook(hook_cmd: str, cwd: Path, payload: dict, *, extra_env: dict[str, str] | None = None) -> dict:
    shell_cmd = ["cmd", "/c", hook_cmd] if os.name == "nt" else ["sh", "-c", hook_cmd]
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        shell_cmd,
        cwd=str(cwd),
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip())


def test_setup_antigravity_plugin_bundle_and_hooks(tmp_path: Path) -> None:
    plugin_dest = tmp_path / "plugins" / "bug-vet"
    proc = subprocess.run(
        [
            _bin_path("bug-vet"),
            "setup",
            "--client",
            "antigravity",
            "--apply",
            "--plugin-dir",
            str(plugin_dest),
            "--command-bin",
            _bin_path("bug-vet"),
            "--python-bin",
            sys.executable,
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    res = json.loads(proc.stdout)
    assert res["apply"] is True
    assert Path(res["applied"][0]["file"]) == plugin_dest.resolve()

    manifest = json.loads((plugin_dest / "plugin.json").read_text(encoding="utf-8"))
    allowed_keys = {
        "name",
        "displayName",
        "version",
        "description",
        "logo",
        "author",
        "homepage",
        "repository",
        "suggestedPrompts",
        "disabled",
    }
    assert manifest["name"] == "bug-vet"
    assert set(manifest).issubset(allowed_keys)
    assert len(manifest["suggestedPrompts"]) == 3
    assert (plugin_dest / manifest["logo"]).is_file()

    mcp_cfg = json.loads((plugin_dest / "mcp_config.json").read_text(encoding="utf-8"))
    assert "bug-vet-mcp" in mcp_cfg["mcpServers"]
    assert mcp_cfg["mcpServers"]["bug-vet-mcp"]["args"] == ["mcp"]

    for skill in ("bug-vet-hunt", "bug-vet-verify", "bug-vet-bench"):
        md = (plugin_dest / "skills" / skill / "SKILL.md").read_text(encoding="utf-8")
        assert f"name: {skill}" in md

    for agent_name in ("bug-vet-hunter", "bug-vet-falsifier"):
        md = (plugin_dest / "agents" / f"{agent_name}.md").read_text(encoding="utf-8")
        assert "subagent: true" in md
        assert "mainAgent: false" in md
        assert "tools:" in md

    rules_md = (plugin_dest / "rules" / "AGENTS.md").read_text(encoding="utf-8")
    assert not rules_md.startswith("---")

    hooks_cfg = json.loads((plugin_dest / "hooks.json").read_text(encoding="utf-8"))
    local_cmd = hooks_cfg["bug-vet-local-guard"]["PreToolUse"][0]["hooks"][0]["command"]
    vac_cmd = hooks_cfg["bug-vet-probe-vacuity-guard"]["PreToolUse"][0]["hooks"][0]["command"]

    assert _run_hook(
        local_cmd, plugin_dest, {"toolCall": {"name": "run_command", "args": {"CommandLine": "git push origin main"}}}
    )["decision"] == "force_ask"
    assert _run_hook(
        local_cmd, plugin_dest, {"toolCall": {"name": "run_command", "args": {"CommandLine": "gh pr create --fill"}}}
    )["decision"] == "force_ask"
    assert _run_hook(
        local_cmd, plugin_dest, {"toolCall": {"name": "run_command", "args": {"CommandLine": "pytest -v"}}}
    )["decision"] == "allow"
    assert _run_hook(
        local_cmd,
        plugin_dest,
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "git push origin main"}}},
        extra_env={"BUG_VET_ALLOW_REMOTE": "1"},
    )["decision"] == "allow"

    # Remote-write variants that previously slipped through
    for remote in (
        "git -C D:\\repo push origin main",
        "git -c core.pager=cat push origin HEAD",
        "npm publish --access public",
        "yarn publish",
        "cargo publish",
        "gh release create v1.0.0",
        "git send-email --to a@b.example",
    ):
        decision = _run_hook(
            local_cmd, plugin_dest, {"toolCall": {"name": "run_command", "args": {"CommandLine": remote}}}
        )["decision"]
        assert decision == "force_ask", remote

    for local_ok in ("git status --short", "git log --grep push", "npm test", "pytest -q"):
        decision = _run_hook(
            local_cmd, plugin_dest, {"toolCall": {"name": "run_command", "args": {"CommandLine": local_ok}}}
        )["decision"]
        assert decision == "allow", local_ok

    assert _run_hook(
        vac_cmd,
        plugin_dest,
        {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/run/probes/p1.py", "Content": "def check(failures):\n    pass\n"}}},
    )["decision"] == "deny"
    assert _run_hook(
        vac_cmd,
        plugin_dest,
        {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/run/probes/p2.py", "Content": "def self_check():\n    return []\n\ndef check(failures):\n    pass\n"}}},
    )["decision"] == "deny"
    assert _run_hook(
        vac_cmd,
        plugin_dest,
        {
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": "/tmp/run/probes/p3.py",
                    "Content": "def self_check():\n    if 1 != 1:\n        return ['x']\n    return []\n\ndef check(failures):\n    failures.append('bad')\n",
                },
            }
        },
    )["decision"] == "allow"
    assert _run_hook(
        vac_cmd,
        plugin_dest,
        {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/other/helper.py", "Content": "x = 1\n"}}},
    )["decision"] == "allow"

    # Legitimate checker styles must not be misreported as empty
    for legit in (
        "def self_check():\n    return [] if 1 == 1 else ['x']\n\ndef check(failures):\n    failures.append('bad')\n",
        "def _probe():\n    return []\n\ndef self_check():\n    return _probe()\n\ndef check(failures):\n    failures.append('bad')\n",
        "import unittest\n\ndef self_check():\n    unittest.TestCase().assertEqual(1, 1)\n\ndef check(failures):\n    failures.append('bad')\n",
    ):
        decision = _run_hook(
            vac_cmd,
            plugin_dest,
            {"toolCall": {"name": "write_file", "args": {"Path": "/tmp/run/probes/legit.py", "Content": legit}}},
        )["decision"]
        assert decision == "allow", legit

    # edit_file is guarded too: an edit that erases self_check() needs confirmation
    probe_dir = plugin_dest / "probes"
    probe_dir.mkdir()
    probe_file = probe_dir / "p_edit.py"
    probe_file.write_text(
        "def self_check():\n    assert 1 == 1\n\ndef check(failures):\n    failures.append('x')\n",
        encoding="utf-8",
    )
    erased = _run_hook(
        vac_cmd,
        plugin_dest,
        {
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": str(probe_file),
                    "Target": "def self_check():",
                    "Replacement": "def helper():",
                },
            }
        },
    )
    assert erased["decision"] == "force_ask"

    benign_edit = _run_hook(
        vac_cmd,
        plugin_dest,
        {
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": str(probe_file),
                    "Target": "assert 1 == 1",
                    "Replacement": "assert 2 == 2",
                },
            }
        },
    )
    assert benign_edit["decision"] == "allow"

    # Appending keeps the existing probe visible to the audit
    appended = _run_hook(
        vac_cmd,
        plugin_dest,
        {
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": str(probe_file),
                    "Content": "\ndef check(failures):\n    pass\n",
                    "Append": True,
                },
            }
        },
    )
    assert appended["decision"] == "deny"


def test_cli_end_to_end_with_runs_dir_before_and_after_subcommand(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("from pkg.core import serialize\n", encoding="utf-8")
    (pkg / "core.py").write_text(
        'def serialize(x):\n    """Lossless serialization."""\n    return x\n',
        encoding="utf-8",
    )

    cli = _bin_path("bug-vet")
    # --runs-dir after subcommand
    r1 = subprocess.run(
        [cli, "scan", str(pkg), "--name", "r1", "--mode", "claims", "--runs-dir", str(runs_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r1.returncode == 0
    assert (runs_dir / "r1" / "claims.json").exists()

    # --runs-dir before subcommand
    r2 = subprocess.run(
        [cli, "--runs-dir", str(runs_dir), "status", "r1"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r2.returncode == 0
    assert "ledger.json" in r2.stdout

    # falsify + gate via CLI
    r3 = subprocess.run(
        [
            cli,
            "falsify",
            "r1",
            "--runs-dir",
            str(runs_dir),
            "--obligation",
            "ob-c-0001",
            "--reason",
            "trivial identity",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r3.returncode == 0

    r4 = subprocess.run(
        [cli, "gate", "r1", "--runs-dir", str(runs_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert r4.returncode == 0
    assert "READY" in r4.stdout


def test_cli_ledger_promote_and_manual_add(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    cli = _bin_path("bug-vet")

    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "seq.py").write_text(
        "from collections.abc import Sequence\n"
        "def take(items: Sequence[str]):\n"
        "    if isinstance(items, list):\n"
        "        return list(items)\n"
        "    raise TypeError('list only')\n",
        encoding="utf-8",
    )

    scan = subprocess.run(
        [cli, "scan", str(repo), "--name", "prom", "--mode", "all", "--runs-dir", str(runs_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert scan.returncode == 0

    prom = subprocess.run(
        [cli, "ledger", "prom", "--runs-dir", str(runs_dir), "--promote", "1"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert prom.returncode == 0
    assert "promoted ob-cand-1-" in prom.stdout

    added = subprocess.run(
        [
            cli,
            "ledger",
            "prom",
            "--runs-dir",
            str(runs_dir),
            "--add",
            "manual boundary promise",
            "--id",
            "man-1",
            "--source",
            str(repo / "seq.py"),
            "--line",
            "2",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert added.returncode == 0
    assert "added ob-man-1" in added.stdout
    state = json.loads((runs_dir / "prom" / "ledger.json").read_text(encoding="utf-8"))
    assert len(state["obligations"]) == 2


def test_release_versions_are_consistent() -> None:
    from bug_vet import __version__

    root = Path(__file__).resolve().parents[1]
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
    assert match is not None
    plugin = json.loads((root / "src" / "bug_vet" / "plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert match.group(1) == __version__ == plugin["version"] == "0.5.0"


def _admission_fake(monkeypatch, repository: dict, nodes: list[dict], members: tuple[str, ...] = ("maintainer",)):
    calls: list[tuple] = []

    def fake(*args: str):
        calls.append(args)
        if args[1] == "graphql":
            joined = " ".join(args)
            if "hasPullRequestsEnabled" in joined:
                return {"data": {"repository": repository}}
            return {"data": {"search": {"nodes": nodes}}}
        if args[1].startswith("orgs/"):
            return [{"login": member} for member in members]
        raise AssertionError(f"unexpected gh call: {args!r}")

    monkeypatch.setattr(collide, "_gh_json", fake)
    return calls


def _repo_info(**overrides) -> dict:
    data = {
        "nameWithOwner": "owner/repo",
        "isArchived": False,
        "isLocked": False,
        "hasPullRequestsEnabled": True,
        "pullRequestCreationPolicy": "ALL",
        "viewerCanCreateIssues": True,
        "interactionAbility": {"limit": None},
    }
    data.update(overrides)
    return data


def _pr(number: int, author: str, *, merged_by: str = "maintainer", latency_days: int = 2) -> dict:
    return {
        "number": number,
        "title": f"pr {number}",
        "author": {"login": author},
        "mergedBy": {"login": merged_by},
        "createdAt": "2026-11-20T00:00:00Z",
        "mergedAt": f"2026-11-{20 + latency_days:02d}T00:00:00Z",
    }


def test_admission_gate0_rejects_collaborators_only_and_archived(monkeypatch, tmp_path: Path) -> None:
    _admission_fake(monkeypatch, _repo_info(pullRequestCreationPolicy="COLLABORATORS_ONLY"), [])
    res = collide.check_admission("owner/repo", runs_dir=tmp_path)
    assert res["verdict"] == "REJECTED"
    assert any("pullRequestCreationPolicy" in reason for reason in res["gate0_reasons"])
    assert Path(res["artifact"]).exists()
    assert json.loads(Path(res["artifact"]).read_text(encoding="utf-8"))["verdict"] == "REJECTED"

    _admission_fake(monkeypatch, _repo_info(isArchived=True), [])
    res2 = collide.check_admission("owner/repo", runs_dir=tmp_path, name="archived")
    assert res2["verdict"] == "REJECTED"
    assert any("archived" in reason for reason in res2["gate0_reasons"])


def test_admission_issues_disabled_is_caution_not_rejection(monkeypatch, tmp_path: Path) -> None:
    nodes = [_pr(i, "maintainer") for i in range(1, 7)]
    nodes += [_pr(i, f"outsider-{i}") for i in range(7, 11)]
    _admission_fake(monkeypatch, _repo_info(viewerCanCreateIssues=False), nodes)
    res = collide.check_admission("owner/repo", runs_dir=tmp_path)
    assert res["verdict"] == "CAUTION"
    assert res["gate0_reasons"] == []
    assert res["gate0"]["viewer_can_create_issues"] is False
    assert any("viewer cannot create issues" in reason for reason in res["reasons"])


def test_admission_bot_merge_queue_does_not_drop_human_prs(monkeypatch, tmp_path: Path) -> None:
    nodes = [_pr(i, f"outsider-{i}", merged_by="github-actions[bot]") for i in range(1, 11)]
    _admission_fake(monkeypatch, _repo_info(), nodes)
    res = collide.check_admission("owner/repo", runs_dir=tmp_path)
    assert res["gate1"]["sampled_prs"] == 10
    assert res["gate1"]["external_prs"] == 10
    assert res["gate1"]["external_ratio"] == 1.0
    assert res["verdict"] == "PASS"


def test_admission_gate1_employee_sweep_is_rejected(monkeypatch, tmp_path: Path) -> None:
    nodes = [_pr(i, "maintainer") for i in range(1, 6)]
    nodes += [_pr(i, "core-dev") for i in range(6, 10)]
    nodes += [_pr(10, "outsider-1")]
    _admission_fake(monkeypatch, _repo_info(), nodes)
    res = collide.check_admission("owner/repo", runs_dir=tmp_path)
    assert res["verdict"] == "REJECTED"
    assert res["gate1"]["sampled_prs"] == 10
    assert res["gate1"]["external_ratio"] == 0.1
    assert any("below the 20% floor" in reason for reason in res["reasons"])


def test_admission_gate1_sampling_failure_is_caution_with_reason(monkeypatch, tmp_path: Path) -> None:
    def fake(*args: str):
        if args[1] == "graphql":
            if "hasPullRequestsEnabled" in " ".join(args):
                return {"data": {"repository": _repo_info()}}
            raise RuntimeError("search unavailable")
        raise AssertionError(f"unexpected gh call: {args!r}")

    monkeypatch.setattr(collide, "_gh_json", fake)
    res = collide.check_admission("owner/repo", runs_dir=tmp_path)
    assert res["verdict"] == "CAUTION"
    assert res["gate1"]["checked"] is False
    assert any("could not be sampled" in reason for reason in res["reasons"])


def test_admission_gate1_open_repo_passes_with_ratio_and_median(monkeypatch, tmp_path: Path) -> None:
    nodes = [_pr(i, "maintainer") for i in range(1, 7)]
    nodes += [_pr(i, f"outsider-{i}") for i in range(7, 11)]
    _admission_fake(monkeypatch, _repo_info(), nodes)
    res = collide.check_admission("owner/repo", runs_dir=tmp_path)
    assert res["verdict"] == "PASS"
    assert res["gate1"]["external_ratio"] == 0.4
    assert res["gate1"]["external_median_days"] == 2.0
    assert res["gate1"]["external_prs"] == 4


def test_admission_cli_and_mcp_surface(monkeypatch, tmp_path: Path, capsys) -> None:
    from bug_vet import cli, mcp_server

    nodes = [_pr(i, "maintainer") for i in range(1, 7)]
    nodes += [_pr(i, f"outsider-{i}") for i in range(7, 11)]
    _admission_fake(monkeypatch, _repo_info(), nodes)
    code = cli.main(["admit", "owner/repo", "--runs-dir", str(tmp_path), "--name", "cli-admit"])
    out = capsys.readouterr().out
    assert code == 0
    assert "admission verdict: PASS" in out
    assert "ratio=40%" in out

    payload = mcp_server._handle_gate(
        {"action": "admit", "repo": "owner/repo", "runs_dir": str(tmp_path), "run": "mcp-admit", "days": 7}
    )
    assert payload["verdict"] == "PASS"
    assert payload["days"] == 7
    assert payload["gate1"]["external_median_days"] == 2.0


def test_collide_handles_missing_gh_gracefully(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    try:
        collide.check_collision("owner/repo", issue=1, runs_dir=tmp_path)
    except RuntimeError as exc:
        assert "gh CLI" in str(exc)
    else:
        raise AssertionError("expected RuntimeError when gh CLI is missing")
