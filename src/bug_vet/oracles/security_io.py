"""Security-boundary oracle: path confinement, redirect header scoping, credential logging.

The rules are deliberately narrow and medium-confidence when they depend on
naming: they are leads for a self-checked probe, not findings. Each rule has a
positive and a clean negative sample in ``tests/test_structural_oracles.py``.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from bug_vet.oracles.base import Candidate, iter_source_files, rel_posix
from bug_vet.paths import ensure_run

PATH_VALIDATOR_NAME_RE = re.compile(
    r"(?:safe|validate|sanitize|resolve|check|normalize|clean)[a-z0-9_]*"
    r"(?:path|file|dir)|(?:path|file|dir)[a-z0-9_]*"
    r"(?:safe|validate|sanitize|resolve|check)",
    re.IGNORECASE,
)
USER_CONTROLLED_PARAMS = frozenset(
    {"name", "filename", "file_name", "filepath", "path", "key", "slug", "stem", "username", "user_id"}
)
BASE_DIR_TOKENS = ("dir", "root", "base", "folder", "home")
PATH_OPERATION_PREFIXES = (
    "_create",
    "_load",
    "_delete",
    "_save",
    "_write",
    "_read",
    "create",
    "load",
    "delete",
    "save",
    "write",
    "read",
    "open",
    "remove",
    "resolve",
    "get",
    "put",
)
AUTH_HEADER_NAMES = frozenset({"authorization", "cookie", "proxy-authorization", "set-cookie"})
REDIRECT_STATUSES = frozenset({"301", "302", "303", "307", "308"})
LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical", "log"})
REDACTION_TOKENS = frozenset({"redact", "sanitize", "mask", "[redacted]", "***"})
SENSITIVE_LOG_TOKENS = frozenset({"authorization", "cookie", "password", "secret", "apikey", "api-key"})


def _string_literals(node: ast.AST) -> set[str]:
    return {
        sub.value.lower()
        for sub in ast.walk(node)
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
    }


def _literal_tokens(node: ast.AST) -> set[str]:
    """String and integer constants rendered as text (``301`` and ``"302"`` both match)."""
    tokens: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, (str, int)) and not isinstance(sub.value, bool):
            tokens.add(str(sub.value).lower())
    return tokens


def _mentions_literal(node: ast.AST, tokens: frozenset[str] | set[str]) -> bool:
    lowered = _string_literals(node)
    return any(token in value for value in lowered for token in tokens)


def _call_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            names.add(_call_name(sub))
    return names


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _fn_params(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    return {arg.arg for arg in args if arg.arg not in {"self", "cls"}}


def _has_nul_check(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if "\x00" in sub.value or sub.value in {"\\0", "\\x00"}:
                return True
    return False


def _has_traversal_check(node: ast.AST) -> bool:
    """True only for an explicit ``..`` traversal check (not just confinement)."""
    return ".." in _string_literals(node)


def _scan_path_nul_bypass(rel: str, tree: ast.Module) -> list[Candidate]:
    """Rule S1a: a path validator checks ``..``/confinement but not embedded NUL bytes."""
    candidates: list[Candidate] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if not PATH_VALIDATOR_NAME_RE.search(node.name):
            continue
        if not _has_traversal_check(node) or _has_nul_check(node):
            continue
        candidates.append(
            Candidate(
                oracle="security_io",
                family="security-boundaries",
                file=rel,
                line=node.lineno,
                symbol=node.name,
                detail=(
                    f"{node.name} validates traversal/confinement but never rejects embedded "
                    "NUL (\\x00) in the path; a Python string with NUL reaches open()/Path()"
                ),
                confidence="high",
                evidence={"rule": "path-nul-bypass"},
                playbook_id="security-boundaries",
            )
        )
    return candidates


def _scan_path_prefix_escape(rel: str, tree: ast.Module) -> list[Candidate]:
    """Rule S1b: confinement via bare ``startswith`` on a resolved path allows sibling-prefix escapes."""
    candidates: list[Candidate] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if not PATH_VALIDATOR_NAME_RE.search(node.name):
            continue
        body_text = ast.unparse(node)
        if "is_relative_to" in body_text or "relative_to(" in body_text or "os.sep" in body_text:
            continue
        for sub in ast.walk(node):
            if not (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr in {"startswith", "startswith_any"}
            ):
                continue
            call_text = ast.unparse(sub)
            if not any(token in call_text for token in ("resolve", "absolute", "Path(")):
                continue
            if any(literal in {"..", "../", "..\\"} for literal in _string_literals(sub)):
                continue
            candidates.append(
                Candidate(
                    oracle="security_io",
                    family="security-boundaries",
                    file=rel,
                    line=sub.lineno,
                    symbol=node.name,
                    detail=(
                        f"{node.name} checks confinement with a bare startswith() on a resolved "
                        "path; sibling directories sharing the prefix escape. Use is_relative_to() "
                        "or compare against base + separator"
                    ),
                    confidence="medium",
                    evidence={"rule": "path-prefix-escape"},
                    playbook_id="security-boundaries",
                )
            )
            break
    return candidates


def _looks_like_path_base(expr: ast.AST) -> bool:
    text = ast.unparse(expr).lower()
    return any(token in text for token in BASE_DIR_TOKENS)


def _scan_unsanitized_path_join(rel: str, tree: ast.Module) -> list[Candidate]:
    """Rule S1c: ``base_dir / f"{user_name}.ext"`` with no confinement or traversal check."""
    candidates: list[Candidate] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if not node.name.lower().startswith(PATH_OPERATION_PREFIXES):
            continue
        params = _fn_params(node)
        if not params & USER_CONTROLLED_PARAMS:
            continue
        body_text = ast.unparse(node).lower()
        if any(token in body_text for token in ("is_relative_to", "relative_to(", "os.sep")):
            continue
        if ".." in _string_literals(node) or '"/"' in body_text or '"\\\\"' in body_text:
            continue
        validated = False
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            if isinstance(sub.func, ast.Attribute):
                callee = sub.func.attr.lower()
            elif isinstance(sub.func, ast.Name):
                callee = sub.func.id.lower()
            else:
                continue
            if any(token in callee for token in ("validate", "safe", "confine", "sanitize")):
                validated = True
                break
            if "path" in callee and any(token in callee for token in ("resolve", "confine")):
                validated = True
                break
        if validated:
            continue

        for sub in ast.walk(node):
            if not isinstance(sub, ast.BinOp) or not isinstance(sub.op, ast.Div):
                continue
            if not _looks_like_path_base(sub.left):
                continue
            right_text = ast.unparse(sub.right).lower()
            param = next((name for name in sorted(params) if name in right_text), None)
            if param is None or param not in USER_CONTROLLED_PARAMS:
                continue
            candidates.append(
                Candidate(
                    oracle="security_io",
                    family="security-boundaries",
                    file=rel,
                    line=sub.lineno,
                    symbol=node.name,
                    detail=(
                        f"{node.name} joins the user-controlled '{param}' onto a base directory "
                        "without validating separators, '..', confinement, or embedded NUL"
                    ),
                    confidence="medium",
                    evidence={"rule": "unsanitized-path-join", "param": param},
                    playbook_id="security-boundaries",
                )
            )
            break
    return candidates


def _strips_auth_headers(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
            if sub.func.attr in {"pop", "discard", "remove"} and _mentions_literal(sub, AUTH_HEADER_NAMES):
                return True
        if isinstance(sub, ast.Delete):
            if _mentions_literal(sub, AUTH_HEADER_NAMES):
                return True
        if isinstance(sub, ast.DictComp) or isinstance(sub, ast.comprehension):
            if _mentions_literal(sub, AUTH_HEADER_NAMES):
                return True
    return False


def _scan_redirect_header_leak(rel: str, tree: ast.Module) -> list[Candidate]:
    """Rule S2a: manual redirect loop reuses Authorization/Cookie across origins."""
    candidates: list[Candidate] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        literals = _string_literals(node)
        calls = _call_names(node)
        if not (_literal_tokens(node) & REDIRECT_STATUSES):
            continue
        if "location" not in literals:
            continue
        if not calls & {"urljoin", "urlparse", "urlsplit", "urlunparse"}:
            continue
        if not _mentions_literal(node, AUTH_HEADER_NAMES):
            continue
        body_text = ast.unparse(node).lower()
        if not re.search(r"\b(?:netloc|hostname|origin|host)\b", body_text):
            continue
        if _strips_auth_headers(node):
            continue
        candidates.append(
            Candidate(
                oracle="security_io",
                family="security-boundaries",
                file=rel,
                line=node.lineno,
                symbol=node.name,
                detail=(
                    f"{node.name} follows redirects manually and keeps Authorization/Cookie "
                    "headers when the host/origin changes; strip credential headers on cross-origin hops"
                ),
                confidence="high",
                evidence={"rule": "cross-origin-redirect-header-leak"},
                playbook_id="security-boundaries",
            )
        )
    return candidates


_TS_FETCH_WITH_HEADERS_RE = re.compile(
    r"(?P<fetch>(?<![\w$])(?:[A-Za-z_$][\w$]*[Ff]etch[\w$]*|[Ff]etch[\w$]*|request)\s*\(\s*[^,;\n]{1,200}?,\s*\{"
    r"(?P<opts>[^{};]{0,600}?headers\s*:[^{};]{0,400}?)\}\s*\))",
    re.DOTALL,
)
_TS_REDIRECT_MANUAL_RE = re.compile(r"redirect\s*:\s*['\"]manual['\"]")
_TS_LOCATION_RE = re.compile(r"\blocation\b", re.IGNORECASE)
_TS_REDIRECT_STATUS_RE = re.compile(r"\b(?:301|302|303|307|308)\b")
_TS_AUTH_RE = re.compile(r"authorization|cookie|proxy-authorization", re.IGNORECASE)
_TS_ORIGIN_RE = re.compile(r"\b(?:origin|hostname|host)\b", re.IGNORECASE)
_TS_LOG_RE = re.compile(
    r"(?:console\s*\.\s*(?:log|info|warn|error|debug)|logEvent|logger\s*\.\s*(?:log|info|warn|error|debug))"
    r"\s*\((?P<args>[^\n;]{0,400})\)",
    re.IGNORECASE,
)
_TS_SENSITIVE_ARG_RE = re.compile(r"headers|authorization|cookie|password|secret", re.IGNORECASE)
_TS_REDACT_ARG_RE = re.compile(r"redact|sanitize|mask|\[REDACTED\]|\*\*\*", re.IGNORECASE)
_TS_REDACT_FN_RE = re.compile(r"\b(?:function|const|let|var)\s+([A-Za-z_$][\w$]*)\b")


_TS_SPREAD_RE = re.compile(r"\.\.\.\s*([A-Za-z_$][\w$]*)")
_TS_OBJECT_TYPE_PROP_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\??\s*:\s*\{")


def _scan_ts_partial_redaction(rel: str, source: str) -> list[Candidate]:
    """Rule S3b: a redaction helper spreads an options object but never inspects nested holders.

    Generic structural test: the helper redacts a flat ``headers`` field and
    spreads the rest. If its parameter type declares nested object-typed
    properties, every one of them must be referenced (and therefore redacted);
    with no nested property it is still a spread-based redactor whose future
    nested credential holder would leak.
    """
    candidates: list[Candidate] = []
    for match in _TS_REDACT_FN_RE.finditer(source):
        name = match.group(1)
        if not any(token in name.lower() for token in ("redact", "sanitize", "mask")):
            continue
        window = source[match.start() : match.start() + 3000]
        if "..." not in window or "headers" not in window.lower():
            continue
        if "REDACTED" not in window and "***" not in window:
            continue
        spread = _TS_SPREAD_RE.search(window)
        spread_param = spread.group(1) if spread else "options"
        nested = set(_TS_OBJECT_TYPE_PROP_RE.findall(window))
        referenced = {
            prop
            for prop in nested
            if re.search(rf"\b{re.escape(spread_param)}\s*\.\s*{re.escape(prop)}\b", window)
        }
        if nested and referenced == nested:
            continue
        unhandled = sorted(nested - referenced)
        suffix = f" (unhandled nested holder: {', '.join(unhandled)})" if unhandled else ""
        line = source.count("\n", 0, match.start()) + 1
        candidates.append(
            Candidate(
                oracle="security_io",
                family="security-boundaries",
                file=rel,
                line=line,
                symbol=match.group(1),
                detail=(
                    f"{match.group(1)} spreads the options object and redacts top-level headers only; "
                    f"nested credential holders pass through to logs{suffix}"
                ),
                confidence="medium",
                evidence={"rule": "partial-redaction-spread"},
                playbook_id="security-boundaries",
            )
        )
        if len(candidates) >= 3:
            break
    return candidates


def _scan_ts_redirect_header_leak(rel: str, source: str) -> list[Candidate]:
    """Rule S2a-js: fetch with custom headers follows redirects without origin scoping."""
    candidates: list[Candidate] = []
    for match in _TS_FETCH_WITH_HEADERS_RE.finditer(source):
        block = match.group("fetch")
        if _TS_REDIRECT_MANUAL_RE.search(block):
            continue
        line = source.count("\n", 0, match.start("fetch")) + 1
        candidates.append(
            Candidate(
                oracle="security_io",
                family="security-boundaries",
                file=rel,
                line=line,
                symbol=_ts_symbol_at(source, match.start("fetch")),
                detail=(
                    "fetch call passes custom headers without redirect:'manual' or an origin check; "
                    "fetch forwards Authorization/Cookie headers to a cross-origin redirect target"
                ),
                confidence="medium",
                evidence={"rule": "fetch-follows-redirects-with-headers"},
                playbook_id="security-boundaries",
            )
        )
        if len(candidates) >= 5:
            break

    if not (_TS_LOCATION_RE.search(source) and _TS_REDIRECT_STATUS_RE.search(source) and _TS_AUTH_RE.search(source)):
        return candidates
    if not _TS_ORIGIN_RE.search(source):
        return candidates
    # A manual loop that never removes credential headers before the next hop.
    if re.search(r"(?:headers\s*=\s*\{\s*\}|delete\s+\w*headers|\.pop\(\s*['\"](?:authorization|cookie))", source, re.IGNORECASE):
        return candidates
    line = source.count("\n", 0, _TS_LOCATION_RE.search(source).start()) + 1
    candidates.append(
        Candidate(
            oracle="security_io",
            family="security-boundaries",
            file=rel,
            line=line,
            symbol=_ts_symbol_at(source, _TS_LOCATION_RE.search(source).start()),
            detail=(
                "manual redirect loop handles Location/3xx and compares origins but never strips "
                "Authorization/Cookie before following a cross-origin hop"
            ),
            confidence="medium",
            evidence={"rule": "cross-origin-redirect-header-leak"},
            playbook_id="security-boundaries",
        )
    )
    return candidates


def _scan_ts_credential_logging(rel: str, source: str) -> list[Candidate]:
    """Rule S3-js: console/logger call receives headers or a credential-bearing URL unredacted."""
    candidates: list[Candidate] = []
    for match in _TS_LOG_RE.finditer(source):
        args = match.group("args")
        if not _TS_SENSITIVE_ARG_RE.search(args) or _TS_REDACT_ARG_RE.search(args):
            continue
        line = source.count("\n", 0, match.start()) + 1
        candidates.append(
            Candidate(
                oracle="security_io",
                family="security-boundaries",
                file=rel,
                line=line,
                symbol=_ts_symbol_at(source, match.start()),
                detail=(
                    "log/console call receives headers or credential-bearing options without a "
                    "redaction helper; secrets reach stdout or persisted connection logs"
                ),
                confidence="medium",
                evidence={"rule": "unsanitized-credential-log"},
                playbook_id="security-boundaries",
            )
        )
        if len(candidates) >= 5:
            break
    return candidates


def _ts_symbol_at(source: str, offset: int) -> str | None:
    """Best-effort enclosing TS function name for a regex match."""
    prefix = source[:offset]
    matches = list(
        re.finditer(
            r"(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(",
            prefix,
        )
    )
    if not matches:
        return None
    last = matches[-1]
    return last.group(1) or last.group(2)


def _is_log_call(call: ast.Call) -> bool:
    name = _call_name(call)
    if name == "print":
        return True
    if name not in LOG_METHODS:
        return False
    root = call.func
    while isinstance(root, ast.Attribute):
        root = root.value
    return isinstance(root, ast.Name) and root.id.lower() in {"logger", "log", "logging", "console"}


def _scan_credential_logging(rel: str, tree: ast.Module) -> list[Candidate]:
    """Rule S3: ``logger.*``/``print`` receives headers or an authorization value."""
    candidates: list[Candidate] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _is_log_call(node):
            continue
        text = ast.unparse(node).lower()
        if any(token in text for token in REDACTION_TOKENS):
            continue
        sensitive = "headers" in text or any(token in text for token in SENSITIVE_LOG_TOKENS)
        if not sensitive:
            continue
        candidates.append(
            Candidate(
                oracle="security_io",
                family="security-boundaries",
                file=rel,
                line=node.lineno,
                symbol=None,
                detail=(
                    "log call receives headers/credentials without a redaction helper; "
                    "Authorization, Cookie, or URL userinfo lands in logs"
                ),
                confidence="medium",
                evidence={"rule": "unsanitized-credential-log"},
                playbook_id="security-boundaries",
            )
        )
    return candidates


def scan_security_io(root: str | Path) -> list[Candidate]:
    """Run path, redirect, and credential-logging checks over Python and TS/JS sources."""
    target = Path(root).resolve()
    if not target.exists():
        raise FileNotFoundError(f"target path does not exist: {target}")

    candidates: list[Candidate] = []
    for file in iter_source_files(target, suffixes=(".py",), include_tests=False):
        try:
            tree = ast.parse(file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        rel = rel_posix(file, target)
        candidates.extend(_scan_path_nul_bypass(rel, tree))
        candidates.extend(_scan_path_prefix_escape(rel, tree))
        candidates.extend(_scan_unsanitized_path_join(rel, tree))
        candidates.extend(_scan_redirect_header_leak(rel, tree))
        candidates.extend(_scan_credential_logging(rel, tree))

    for file in iter_source_files(target, suffixes=(".ts", ".tsx", ".js", ".mjs"), include_tests=False):
        try:
            source = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = rel_posix(file, target)
        candidates.extend(_scan_ts_redirect_header_leak(rel, source))
        candidates.extend(_scan_ts_credential_logging(rel, source))
        candidates.extend(_scan_ts_partial_redaction(rel, source))

    seen: set[tuple] = set()
    unique: list[Candidate] = []
    for cand in candidates:
        key = (cand.file, cand.line, cand.symbol, cand.evidence.get("rule"), cand.detail)
        if key not in seen:
            seen.add(key)
            unique.append(cand)
    return unique


def run_security_io_scan(
    run_name: str,
    target_path: str | Path,
    *,
    runs_dir: str | Path | None = None,
    register_obligations: bool = False,
) -> dict[str, Any]:
    """Execute ``scan_security_io`` and persist ``security-io-results.json``."""
    from bug_vet import ledger as ledger_mod

    cands = scan_security_io(target_path)
    run_path = ensure_run(run_name, runs_dir=runs_dir)
    if register_obligations:
        for idx, cand in enumerate(cands, start=1):
            slug = ledger_mod.digest(cand.file, cand.line, cand.symbol, cand.family)[:8]
            ledger_mod.add_obligation(
                run_path,
                {
                    "id": f"sec-{slug}-{idx}",
                    "origin": "oracle:security_io",
                    "kind": cand.family,
                    "text": cand.detail,
                    "source": cand.file,
                    "line": cand.line,
                    "symbol": cand.symbol,
                    "visibility": "public",
                },
            )

    payload = {
        "run": run_name,
        "oracle": "security_io",
        "count": len(cands),
        "candidates": [c.to_dict() for c in cands],
    }
    artifact = run_path / "security-io-results.json"
    artifact.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    payload["artifact"] = str(artifact)
    return payload
