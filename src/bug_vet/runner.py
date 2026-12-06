"""Standalone probe scaffolding and isolated execution."""

from __future__ import annotations

import ast
import importlib.resources
import json
import re
import shutil
import subprocess
from pathlib import Path

from bug_vet import falsifier
from bug_vet import ledger as ledger_mod
from bug_vet.paths import build_env, ensure_run, resolve_python, run_dir

VERDICTS = {0: "PASS", 1: "FAIL", 2: "INCONCLUSIVE", 3: "CHECKER_BUG"}
FAILING_VERDICTS = {"FAIL", "CHECKER_BUG", "ERROR"}

_PROBE_SUFFIXES = (".py", ".mjs")
_TS_SUFFIXES = (".ts", ".mts")

_OBLIGATION_RE = re.compile(r'^OBLIGATION\s*=\s*["\']([A-Za-z0-9_.:-]+)["\']', re.MULTILINE)
_CLAIM_RE = re.compile(r'^CLAIM\s*=\s*["\']([A-Za-z0-9_.:-]+)["\']', re.MULTILINE)
_JS_OBLIGATION_RE = re.compile(
    r'^[ \t]*(?:export\s+)?(?:const|let|var)\s+OBLIGATION\s*=\s*["\']([A-Za-z0-9_.:-]+)["\']',
    re.MULTILINE,
)
_JS_CLAIM_RE = re.compile(
    r'^[ \t]*(?:export\s+)?(?:const|let|var)\s+CLAIM\s*=\s*["\']([A-Za-z0-9_.:-]+)["\']',
    re.MULTILINE,
)
_TRACEBACK_RE = re.compile(
    r"Traceback \(most recent call last\):|(?:^|\n)(?:SyntaxError|IndentationError|TabError):",
    re.MULTILINE,
)
_JS_ERROR_RE = re.compile(
    r"^(?:ReferenceError|TypeError|SyntaxError|RangeError|EvalError|URIError|Error):.*"
    r"(?:\n\s+at )",
    re.MULTILINE,
)
_JS_SELF_CHECK_RE = re.compile(
    r"^[ \t]*(?:export\s+)?(?:async\s+)?function\s+(?:self_check|selfCheck)\s*\(",
    re.MULTILINE,
)
_JS_SELF_CHECK_ASSIGN_RE = re.compile(
    r"^[ \t]*(?:export\s+)?(?:const|let|var)\s+(?:self_check|selfCheck)\s*=\s*"
    r"(?:async\s*)?(?:function|\(|[A-Za-z_$][\w$]*\s*=>)",
    re.MULTILINE,
)
_JS_EMPTY_SELF_CHECK_RE = re.compile(
    r"(?:"
    r"function\s+(?:self_check|selfCheck)\s*\([^)]*\)\s*\{\s*(?:return\s*\[\s*\]\s*;?\s*)?\}"
    r"|"
    r"(?:const|let|var)\s+(?:self_check|selfCheck)\s*=\s*(?:async\s*)?"
    r"function\s*\([^)]*\)\s*\{\s*(?:return\s*\[\s*\]\s*;?\s*)?\}"
    r"|"
    r"(?:const|let|var)\s+(?:self_check|selfCheck)\s*=\s*(?:async\s*)?"
    r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*"
    r"(?:\{\s*(?:return\s*\[\s*\]\s*;?\s*)?\}|\[\s*\]\s*;?)"
    r")",
    re.DOTALL,
)


def is_failing_verdict(verdict: str | None) -> bool:
    """Return True for FAIL, CHECKER_BUG, and every unclassified ``ERROR(<code>)`` verdict."""
    if not verdict:
        return True
    return verdict in FAILING_VERDICTS or verdict.startswith("ERROR")


def _classify_verdict(code: int, stderr: str) -> str:
    """Downgrade uncaught crash tracebacks on exit code 1 to ERROR instead of FAIL."""
    text = stderr or ""
    if code == 1 and (_TRACEBACK_RE.search(text) or _JS_ERROR_RE.search(text)):
        return "ERROR"
    return VERDICTS.get(code, f"ERROR({code})")


def _is_ts_probe(probe: Path) -> bool:
    return probe.suffix.lower() in _TS_SUFFIXES


def _js_self_check_match(source: str) -> bool:
    return bool(_JS_SELF_CHECK_RE.search(source) or _JS_SELF_CHECK_ASSIGN_RE.search(source))


def probe_binding(probe: Path) -> str | None:
    """Read ``OBLIGATION`` / ``CLAIM`` from a Python or JS probe without importing it."""
    try:
        text = probe.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    patterns = (_OBLIGATION_RE, _CLAIM_RE)
    if probe.suffix.lower() != ".py":
        patterns = (_JS_OBLIGATION_RE, _JS_CLAIM_RE)
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


def has_self_check(probe: Path) -> bool:
    """Return True if the probe defines a top-level ``self_check`` function."""
    try:
        source = probe.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if probe.suffix.lower() != ".py":
        return _js_self_check_match(source)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    return any(
        isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == "self_check"
        for node in tree.body
    )


def js_runner_available() -> bool:
    """True when a JS/TS probe runner is present on PATH."""
    return shutil.which("node") is not None


def ts_runner_available() -> bool:
    """True when a local ``bun`` or ``tsx`` binary can execute a ``.ts`` probe.

    ``npx --no-install tsx`` is kept as an explicit argv fallback, but a probe is
    only auto-listed when a local runner exists; otherwise npx may resolve
    nothing (or prompt) and a directory of ``.ts`` files should not fail the run.
    """
    return shutil.which("bun") is not None or shutil.which("tsx") is not None


def ts_runner_command() -> list[str] | None:
    """Return the argv prefix for a TypeScript probe, or ``None`` when unavailable."""
    bun = shutil.which("bun")
    if bun:
        return [bun]
    tsx = shutil.which("tsx")
    if tsx:
        return [tsx]
    npx = shutil.which("npx")
    if npx:
        # --no-install fails fast instead of prompting/installing tsx interactively.
        return [npx, "--no-install", "tsx"]
    return None


def audit_js_probe_source(source: str, *, filename: str = "<memory>") -> dict:
    """Light, fail-closed audit for ``.mjs`` / ``.ts`` probes.

    Only structural mistakes a JS checker cannot recover from are blocking:
    a missing ``selfCheck()`` entrypoint, or one whose body is empty / returns
    an empty array unconditionally.
    """
    findings: list[dict] = []
    if not _js_self_check_match(source):
        findings.append(
            {
                "kind": "missing-self-check",
                "function": "<module>",
                "line": 1,
                "detail": "probe does not define a top-level selfCheck()/self_check()",
            }
        )
    elif _JS_EMPTY_SELF_CHECK_RE.search(source):
        findings.append(
            {
                "kind": "empty-self-check",
                "function": "selfCheck",
                "line": 1,
                "detail": "selfCheck() has an empty body and always reports success",
            }
        )
    return {
        "file": filename,
        "functions_checked": 1 if _js_self_check_match(source) else 0,
        "vacuous": bool(findings),
        "findings": findings,
        "blocking": bool(findings),
        "blocking_findings": findings,
    }


def list_probes(run_path: Path) -> list[Path]:
    """List executable probes: Python, ``.mjs``, and ``.ts`` when a TS runner exists."""
    probes_dir = run_path / "probes"
    if not probes_dir.is_dir():
        return []
    suffixes = (*_PROBE_SUFFIXES, *_TS_SUFFIXES) if ts_runner_available() else _PROBE_SUFFIXES
    probes = [path for path in probes_dir.iterdir() if path.is_file() and path.suffix.lower() in suffixes]
    return sorted(probes, key=lambda path: path.name)


def _probe_argv(probe: Path, interpreter: str, runtime: str) -> list[str]:
    if runtime == "python":
        return [interpreter, str(probe)]
    if runtime == "node":
        node = shutil.which("node")
        if node is None:
            raise RuntimeError("node is not on PATH; cannot execute .mjs probes")
        return [node, str(probe)]
    ts_cmd = ts_runner_command()
    if ts_cmd is None:
        raise RuntimeError("no TypeScript runner found (install bun, tsx, or npx); cannot execute .ts probes")
    return [*ts_cmd, str(probe)]


def _probe_runtime(probe: Path) -> str:
    if probe.suffix.lower() == ".py":
        return "python"
    if probe.suffix.lower() in _TS_SUFFIXES:
        return "typescript"
    return "node"


def _probe_audit(probe: Path, source: str) -> dict | None:
    """Return the vacuity audit for a supported probe, or ``None`` for unknown types."""
    if probe.suffix.lower() == ".py":
        return falsifier.audit_probe_source(source, filename=probe.name)
    if probe.suffix.lower() in (*_PROBE_SUFFIXES[1:], *_TS_SUFFIXES):
        return audit_js_probe_source(source, filename=probe.name)
    return None


def audit_probe_file(probe: Path) -> dict | None:
    """Read and statically audit one probe file (raises ``OSError``/``SyntaxError``)."""
    source = probe.read_text(encoding="utf-8", errors="replace")
    return _probe_audit(probe, source)


def execute_probes(
    run_path: Path,
    *,
    python: str | None = None,
    cwd: str | Path | None = None,
    env_pairs: list[str] | dict[str, str] | None = None,
    timeout: int = 300,
) -> tuple[list[dict], str, Path]:
    """Execute every probe under ``run_path / 'probes'`` and return raw result rows.

    Each probe is statically audited first: blocking vacuity (missing/empty
    ``self_check``, no assertions, tautologies, swallowed assertions) forces a
    ``CHECKER_BUG`` verdict without executing the probe, so a shell-created or
    hand-edited fake-green probe cannot mint a ``PASS``/``FAIL``.
    """
    exec_cwd = Path(cwd).expanduser().resolve() if cwd else run_path.resolve()
    interpreter = resolve_python(python, exec_cwd)
    env = build_env(env_pairs)
    results: list[dict] = []

    for probe in list_probes(run_path):
        runtime = _probe_runtime(probe)
        binding = probe_binding(probe)
        self_checked = has_self_check(probe)
        claim_id, ob_id = ledger_mod.resolve_binding(binding)

        try:
            source = probe.read_text(encoding="utf-8", errors="replace")
            audit = _probe_audit(probe, source)
        except (OSError, SyntaxError) as exc:
            results.append(
                {
                    "probe": probe.name,
                    "claim": claim_id,
                    "obligation_id": ob_id,
                    "has_self_check": False,
                    "exit_code": None,
                    "verdict": "CHECKER_BUG",
                    "output": f"probe could not be audited: {type(exc).__name__}: {exc}"[-4000:],
                    "vacuity_issues": [{"kind": "unparseable-probe", "detail": str(exc)}],
                    "runtime": runtime,
                }
            )
            continue

        if audit and audit.get("blocking"):
            issues = audit.get("blocking_findings") or audit.get("findings") or []
            results.append(
                {
                    "probe": probe.name,
                    "claim": claim_id,
                    "obligation_id": ob_id,
                    "has_self_check": self_checked,
                    "exit_code": None,
                    "verdict": "CHECKER_BUG",
                    "output": "CHECKER BUG: " + "; ".join(str(item.get("kind")) for item in issues),
                    "vacuity_issues": issues,
                    "runtime": runtime,
                }
            )
            continue

        try:
            argv = _probe_argv(probe, interpreter, runtime)
        except RuntimeError as exc:
            results.append(
                {
                    "probe": probe.name,
                    "claim": claim_id,
                    "obligation_id": ob_id,
                    "has_self_check": self_checked,
                    "exit_code": None,
                    "verdict": "ERROR",
                    "output": f"cannot execute probe: {exc}"[-4000:],
                    "vacuity_issues": [],
                    "runtime": runtime,
                }
            )
            continue

        try:
            completed = subprocess.run(
                argv,
                cwd=str(exec_cwd),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            code = completed.returncode
            stderr = completed.stderr or ""
            output = (completed.stdout or "") + stderr
        except subprocess.TimeoutExpired:
            code = -1
            stderr = ""
            output = f"timeout after {timeout}s"

        verdict = _classify_verdict(code, stderr)
        results.append(
            {
                "probe": probe.name,
                "claim": claim_id,
                "obligation_id": ob_id,
                "has_self_check": self_checked,
                "exit_code": code,
                "verdict": verdict,
                "output": output.strip()[-4000:],
                "vacuity_issues": [],
                "runtime": runtime,
            }
        )
    return results, interpreter, exec_cwd


def run_probes(
    run_name: str,
    *,
    runs_dir: str | Path | None = None,
    python: str | None = None,
    cwd: str | Path | None = None,
    env_pairs: list[str] | dict[str, str] | None = None,
    timeout: int = 300,
) -> dict:
    """Execute probes for ``run_name``, persist ``probe-results.json``, and update ``ledger.json``."""
    path = run_dir(run_name, runs_dir=runs_dir)
    if not (path / "probes").exists():
        raise FileNotFoundError(f"no probes/ directory under {path}")
    results, interpreter, exec_cwd = execute_probes(
        path, python=python, cwd=cwd, env_pairs=env_pairs, timeout=timeout
    )
    artifact = path / "probe-results.json"
    artifact.write_text(
        json.dumps({"python": interpreter, "cwd": str(exec_cwd), "results": results}, indent=2, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    ledger = ledger_mod.record_probe_run(path, results, interpreter, exec_cwd, root=exec_cwd)
    failures = sum(1 for row in results if is_failing_verdict(row["verdict"]))
    return {
        "run": run_name,
        "python": interpreter,
        "cwd": str(exec_cwd),
        "artifact": str(artifact),
        "count": len(results),
        "failures": failures,
        "results": results,
        "ledger_summary": ledger_mod.summary(ledger, probe_dir=path / "probes"),
    }


_TEMPLATE_FILES = {
    "python": "python_probe.py.tmpl",
    "node": "node_probe.mjs.tmpl",
    "javascript": "node_probe.mjs.tmpl",
}


def _load_template(ecosystem: str) -> str:
    key = ecosystem.strip().lower()
    filename = _TEMPLATE_FILES.get(key)
    if filename is None:
        raise FileNotFoundError(
            f"no probe template for ecosystem {ecosystem!r}; choose from: {', '.join(sorted(_TEMPLATE_FILES))}"
        )
    try:
        resource = importlib.resources.files("bug_vet").joinpath("templates", filename)
        if resource.is_file():
            return resource.read_text(encoding="utf-8")
    except Exception:
        pass
    local = Path(__file__).resolve().parent / "templates" / filename
    if local.is_file():
        return local.read_text(encoding="utf-8")
    raise FileNotFoundError(f"no probe template for ecosystem {ecosystem!r}")


def scaffold_probe(
    run_name: str,
    claim: str,
    *,
    runs_dir: str | Path | None = None,
    family: str = "roundtrip",
    ecosystem: str = "python",
    description: str | None = None,
    out: str | None = None,
) -> Path:
    """Create a standalone probe file from the bundled template."""
    template = _load_template(ecosystem)
    path = ensure_run(run_name, runs_dir=runs_dir)
    suffix = ".mjs" if ecosystem.strip().lower() in {"node", "javascript"} else ".py"
    filename = out or f"probe_{claim}_{family}{suffix}"
    target = path / "probes" / filename
    body = (
        template.replace("{{claim}}", claim)
        .replace("{{family}}", family)
        .replace("{{filename}}", filename)
        .replace("{{description}}", description or f"{family} contract")
    )
    target.write_text(body, encoding="utf-8")
    return target
