# Playbook: Security Boundaries — Path Confinement, Redirect Scoping & Credential Logging

## Trigger Signals
- A hand-rolled path validator (`validate_*path*`, `safe_path`, `resolve_skill*`) checks `..` or `resolve()` confinement but never rejects an embedded NUL (`"\x00"`).
- Confinement is tested with `str(resolved).startswith(str(root))` instead of `is_relative_to()` or a separator-boundary compare.
- A user-controlled `name`/`path` param is joined onto a base directory (`base_dir / f"{name}.toml"`) with no separator, traversal, or confinement check.
- A manual redirect loop (`301/302/303/307/308` + `location` + `urljoin`) follows a cross-origin hop without stripping `Authorization`, `Cookie`, or `Proxy-Authorization`.
- A `fetch`/`marketFetch` call passes custom headers without `redirect: 'manual'` or an origin check, so the runtime forwards credentials to the redirect target.
- A `logger.*`/`console.*`/`print` call receives `headers`, `wsOptions.headers`, `Authorization`, or a URL with `user:pass@` and no redaction helper.

## Probe & Audit Recipe
1. **Path NUL**: build the shortest input that reaches the validator with `"safe\x00../../etc/passwd"`; assert the validator returns `None`/raises instead of returning a confined path. The bug is the missing NUL branch, not the traversal branch.
2. **Path escape**: point the base at `tmp/base` and the candidate at `tmp/base-evil/x`; a prefix-only comparator accepts it while `is_relative_to()` rejects it.
3. **Redirect scope**: stand up two local origins (`127.0.0.1` and `localhost`, different ports) where the first returns `302 Location: <second>`; assert the second request carries no `Authorization`/`Cookie`.
4. **Log leak**: capture the logger/console sink and assert the emitted record contains `[REDACTED]` and not the secret; cover nested `wsOptions.headers` and URL userinfo, not only top-level `headers`.
5. **Fake client drift**: run `audit_source_vacuity`; a `Fake*`/`MagicMock` replacement for a pinned third-party client emits the `fake-third-party-client` warning. Check `inspect.signature` against the pinned version before trusting green.

## Mandatory Falsification & Pitfalls
1. **Threat-model the source.** A path that comes from the user's own config file is not the same trust boundary as a path parsed from an external payload; say which one the probe exercises.
2. **Never add production branches for mocks.** `isinstance(client, httpx.AsyncClient)` / `isinstance(x, AsyncMock)` in shipping code is a smell: the real dependency never produces the shape that branch serves. Remove the branch and fix the fake instead.
3. **Don't "fix" a path check by lowercasing or stripping.** NUL, `..`, absolute paths, UNC/Windows device prefixes, and symlinks are different classes; a probe must show the exact class it closes.
4. **Redirect fixes must fail closed.** If the origin cannot be parsed or the scheme is not `http(s)`, reject rather than forwarding headers to an unknown host.
5. **Redaction must cover nested holders.** Spreading the options object (`{...options}`) and redacting only `options.headers` still leaks `wsOptions.headers` and any future nested secret.

## Verification Checklist
- Positive sample: the vulnerable function produces a candidate and a red probe.
- Negative sample: the fixed function produces zero candidates; `gate` stays `ready`.
- `bug-vet falsify --check-mock-leak <file>` reports `leak=false` for production source.
