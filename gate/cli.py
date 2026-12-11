"""saluca merge gate: run the estate's merge standard against a repo, locally or in CI.

  python -m gate run [--repo DIR] [--only a,b] [--json out.json] [--offline] [--deep]
  python -m gate fast FILE...          pre-commit: paths, control chars, style, secrets on files
  python -m gate baseline [--repo DIR] write .gate-baseline.json from today's blocking findings
                                       (refused, exit 2, while any check it runs cannot tell)
  python -m gate detect                print python=/node= for the CI workflow
  python -m gate list                  the checks and their requirement ids
  python -m gate bootstrap             fetch pinned gitleaks, a pip-audit and bandit venv, and semgrep
                                       (a venv, or its Docker image on Windows) into ~/.cache

The printed report truncates each check at 40 findings (`... N more`); the --json file is the full
list and the contract for any tool or agent asking about a specific finding.

Exit codes: 0 green (warnings allowed), 1 a blocking finding, 2 cannot tell. Cannot tell is
never a pass. A red gate is never pushed. The standard is saluca-handoff
KB/workflows/repo-merge-gate.md; requirement ids (SEC-1, CLM-3, ...) are its section ids.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import sys
import tomllib
from pathlib import Path

from .checks import (ci_hygiene, claims, consistency, control_chars, deps, docs, licence, log_redaction, mutation,
                     packaging, paths, sast, secrets, security, style, test_markers)
from . import hostslot
from .core import BLOCK, CANNOT, CI_ONLY, FAIL, NA, PASS, WARN, WARN_S, Repo, Result

CHECKS = {  # name: (runner, requirement ids, kind)
    "secrets": (secrets.run, "SEC-1..SEC-4", "change"),
    "paths": (paths.run, "TST-3, EXP-1", "change"),
    "control-chars": (control_chars.run, "TST-4", "change"),
    "style": (style.run, "STY-1, STY-3", "change"),
    "test-markers": (test_markers.run, "TST-1, TST-2", "change"),
    "claims": (claims.run, "CLM-1..CLM-7", "change"),
    "packaging": (packaging.run, "PKG-1, PKG-2", "change"),
    "licence": (licence.run, "LIC-1..LIC-4", "change"),
    "ci-hygiene": (ci_hygiene.run, "CI-1..CI-5", "change"),
    "deps": (deps.run, "DEP-1..DEP-3", "change"),
    "security": (security.run, "SEC-5..SEC-8", "change"),
    "log-redaction": (log_redaction.run, "SEC-9", "change"),
    "consistency": (consistency.run, "CON-1, CON-2", "change"),
    "docs": (docs.run, "DOC-1", "change"),
    "mutation": (mutation.run, "TST-5", "change"),
    "bandit": (sast.run_bandit, "SEC-10", "change"),
    "semgrep": (sast.run_semgrep, "SEC-10", "change"),
    "branch-protection": (ci_hygiene.run_protection, "CI-6", "settings"),
}
FAST = ("paths", "control-chars", "style", "secrets")
NO_WAIVE = {"secrets"}  # a secret is rotated, never waived; reviewed gitleaks fixtures go in .gitleaksignore
NO_BASELINE = {"secrets"}
# Checks a version-2 baseline (no "checks" list) could not have evaluated: before 2026-10-30
# SAST ran in CI only, so a v2 file never holds its debt. Their first entries are adoption, not
# growth (GATE-3), exactly as a PR that adds the first baseline is.
NOT_IN_V2 = {"bandit", "semgrep"}
CONFIG_KEYS = {"gate": {"visibility"}, "claims": {"none"}, "docs": {"required-headings"},
               "mutation": {"targets", "test-command", "install-command", "max-mutants"}, "waive": None}
ISSUE_URL = re.compile(r"^https://github\.com/[\w.-]+/[\w.-]+/(issues|pull)/\d+$")


def load_config(repo: Repo, cfg_result: Result) -> None:
    p = repo.root / ".gate.toml"
    if not p.is_file():
        return
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        cfg_result.cannot(f".gate.toml does not parse: {e}")
        return
    for k, v in data.items():
        if k not in CONFIG_KEYS:
            cfg_result.add(BLOCK, f"GATE-1: unknown .gate.toml section [{k}] (config may only waive named findings "
                           "or describe the repo; it cannot switch checks off)", ".gate.toml", key=f"unknown|{k}")
        elif CONFIG_KEYS[k] is not None and isinstance(v, dict):
            for kk in v:
                if kk not in CONFIG_KEYS[k]:
                    cfg_result.add(BLOCK, f"GATE-1: unknown key {k}.{kk} in .gate.toml", ".gate.toml", key=f"unknown|{k}.{kk}")
    repo.config = data


def waivers(repo: Repo, cfg_result: Result, today: dt.date) -> list[dict]:
    out = []
    for i, w in enumerate(repo.config.get("waive", []) or [], 1):
        where = f"waive #{i}"
        problems = []
        if w.get("check") not in CHECKS:
            problems.append(f"check {w.get('check')!r} is not a gate check")
        if w.get("check") in NO_WAIVE:
            problems.append(f"{w.get('check')} findings cannot be waived (rotate the secret; reviewed gitleaks fixtures "
                            "go in .gitleaksignore with a reason)")
        if len(str(w.get("reason", "")).strip()) < 20:
            problems.append("reason missing or under 20 characters")
        if not ISSUE_URL.match(str(w.get("issue", ""))):
            problems.append("issue must be a full GitHub issue or PR URL")
        try:
            exp = dt.date.fromisoformat(str(w.get("expires", "")))
            if (exp - today).days > 366:
                problems.append("expires more than a year out")
        except ValueError:
            exp = None
            problems.append("expires must be a YYYY-MM-DD date")
        if not w.get("path") and not w.get("match"):
            problems.append("needs path (a glob) or match (text in the message), so it names a finding")
        if problems:
            cfg_result.add(BLOCK, f"GATE-2: {where} is invalid: {'; '.join(problems)}", ".gate.toml", key=f"waiver|{i}")
            continue
        if exp and exp < today:
            cfg_result.add(WARN, f"GATE-2: {where} expired on {exp}; it no longer applies", ".gate.toml", key=f"expired|{i}")
            continue
        out.append(dict(w, _n=i, _used=0))
    return out


def apply_waivers(results: list[Result], ws: list[dict]) -> None:
    for r in results:
        for f in r.findings:
            if f.severity != BLOCK or f.state != "open":
                continue
            for w in ws:
                if w["check"] != r.check:
                    continue
                if w.get("path") and not fnmatch.fnmatch(f.path, w["path"]):
                    continue
                if w.get("match") and w["match"] not in f.message:
                    continue
                f.state, f.note = "waived", f"waived until {w['expires']}: {w['reason']} ({w['issue']})"
                w["_used"] += 1
                break


def fid(f) -> str:
    """A finding's baseline id: a hash, so the file never republishes what was found (a path, a host)."""
    return hashlib.sha256(f"{f.check}|{f.ident()}".encode("utf-8")).hexdigest()[:20]


def entry_id(e: dict) -> str:
    if "id" in e:
        return e["id"]
    return hashlib.sha256(f"{e['check']}|{e['key']}".encode("utf-8")).hexdigest()[:20]  # version 1 files


def baseline_path(repo: Repo) -> Path:
    return repo.root / ".gate-baseline.json"


def covered(data: dict) -> set[str]:
    """The checks a baseline file was written from. Version 3 lists them; older files were written
    by a gate that evaluated every check except NOT_IN_V2."""
    if isinstance(data.get("checks"), list):
        return {str(c) for c in data["checks"]}
    return set(CHECKS) - NOT_IN_V2 - NO_BASELINE


def apply_baseline(repo: Repo, results: list[Result], cfg_result: Result, base_ref: str | None) -> None:
    p = baseline_path(repo)
    if not p.is_file():
        return
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        entries = {(e["check"], entry_id(e)) for e in data.get("entries", [])}
    except (json.JSONDecodeError, KeyError, TypeError):
        cfg_result.cannot(".gate-baseline.json is not valid")
        return
    if base_ref:
        try:
            old = json.loads(repo.git("show", f"{base_ref}:.gate-baseline.json"))
            old_entries = {(e["check"], entry_id(e)) for e in old.get("entries", [])}
            old_cov = covered(old)
            new = entries - old_entries
            # Entries for a check the base file never evaluated are that check's adoption, the same
            # as a PR that adds the first baseline: the reviewer reads them. Growth is only ever
            # measured for a check whose debt the base file already recorded.
            grown = {(c, i) for (c, i) in new if c in old_cov}
            adopted = sorted({c for (c, i) in new if c not in old_cov})
            if grown:
                cfg_result.add(BLOCK, f"GATE-3: the baseline grew by {len(grown)} entr{'y' if len(grown) == 1 else 'ies'} "
                               f"against {base_ref}; debt may only shrink (new findings are fixed or waived with a reason)",
                               ".gate-baseline.json", key="grown")
            if adopted:
                n = len(new) - len(grown)
                cfg_result.add(WARN, f"GATE-3: {n} baseline entr{'y' if n == 1 else 'ies'} for {', '.join(adopted)}, which "
                               f"the baseline on {base_ref} never covered: this adopts {'it' if len(adopted) == 1 else 'them'}; "
                               "list every entry in the PR body", ".gate-baseline.json", key="adopted")
        except RuntimeError:
            pass  # no baseline on the base branch: this PR adopts the gate, and the reviewer reads the file
        except (json.JSONDecodeError, KeyError, TypeError):
            cfg_result.cannot(f"{base_ref}:.gate-baseline.json is not valid")
    used = set()
    for r in results:
        if r.check in NO_BASELINE:
            continue
        for f in r.findings:
            if f.severity == BLOCK and f.state == "open" and (r.check, fid(f)) in entries:
                f.state, f.note = "baselined", "pre-existing debt recorded in .gate-baseline.json"
                used.add((r.check, fid(f)))
    # ONLY A CHECK THAT RAN CAN SAY AN ENTRY IS FIXED. merge-gate.yml runs each check
    # in its own job (`run --only <check>`), so `used` holds one check's findings and
    # `entries - used` called every other check's debt "fixed" on every run. Found on
    # the first consumer to adopt the gate with a baseline: fourteen jobs each reported
    # the one check that had one. A warning that always fires is read as noise, and the
    # run where it means something is then missed.
    # A PR-light semgrep run (`--semgrep-scope changed`) saw only the changed files with fewer packs, so it cannot
    # say an entry is fixed either.
    ran = {r.check for r in results if not getattr(r, "partial_scope", False)} - NO_BASELINE
    stale = {(c, i) for (c, i) in entries if c in ran} - used
    if stale:
        cfg_result.add(WARN, f"GATE-3: {len(stale)} baseline entr{'y is' if len(stale) == 1 else 'ies are'} fixed; "
                       "run `python -m gate baseline` to shrink the file", ".gate-baseline.json", key="stale")


def write_baseline(repo: Repo, results: list[Result], cfg: Result, today: dt.date) -> int:
    """`gate baseline`: record today's blocking findings as debt.

    REFUSED WHILE ANY CHECK IT RAN CANNOT TELL. A check that could not run has no findings to
    record, so a baseline written then omits its debt, and the first run that CAN evaluate it goes
    red on everything it was never given. That is how tiresias-zt adopted the gate green with 989
    entries and went red on main with 45 SAST findings. Nothing is written and the exit is 2.

    A run with --only rewrites the entries of the checks it ran and keeps every other check's
    entries, so recording one check's debt (`--only bandit,semgrep` after a pin move) does not
    erase the rest. The file lists the checks it covers; GATE-3 measures growth against that.
    """
    blind = [r for r in results if r.status == CANNOT] + ([cfg] if cfg.status == CANNOT else [])
    if blind:
        print("gate baseline: REFUSED, nothing written. Cannot tell for: " +
              "; ".join(f"{r.check} ({' '.join(r.notes)[:300]})" for r in blind), file=sys.stderr)
        print("A baseline written now would omit their debt, and the first run that can evaluate them would go red. "
              "Make every check runnable (`python tools/gate.py bootstrap`, Docker for semgrep on Windows), then rerun.",
              file=sys.stderr)
        return 2
    ran = {r.check for r in results} - NO_BASELINE
    kept, cov = [], set()
    p = baseline_path(repo)
    if p.is_file():
        try:
            old = json.loads(p.read_text(encoding="utf-8"))
            kept = [{"check": e["check"], "id": entry_id(e), "path": e.get("path", "")}
                    for e in old.get("entries", []) if e["check"] not in ran]
            cov = covered(old) & set(CHECKS)
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
            print(f"gate baseline: REFUSED, nothing written. {p.name} is not valid, so the entries of the checks this "
                  "run did not cover cannot be kept; fix or delete it", file=sys.stderr)
            return 2
    # ONE ENTRY PER FINDING. The id is a hash of check|path|message, so the same
    # defect written twice in one file hashes to the same id; it used to be
    # written twice as well. Matching is by id, so the second copy is debt the
    # file claims and nothing can ever pay off, and it inflated every count.
    seen, entries = {(e["check"], e["id"]) for e in kept}, list(kept)
    for r in results:
        if r.check in NO_BASELINE:
            continue
        for f in sorted(r.findings, key=lambda f: (f.path or "", f.ident())):
            if f.severity != BLOCK or f.state != "open":
                continue
            key = (r.check, fid(f))
            if key in seen:
                continue
            seen.add(key)
            entries.append({"check": r.check, "id": key[1], "path": f.path})
    cov = sorted((cov | ran) - NO_BASELINE)
    p.write_text(json.dumps({"version": 3, "written": today.isoformat(),
                             "rule": "debt may only shrink; see repo-merge-gate.md GATE-3",
                             "note": "ids are hashes of each finding; run `python -m gate run` to see them",
                             "checks": cov, "entries": entries}, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {p} with {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}, covering {len(cov)} check(s)")
    missing = sorted((set(CHECKS) - NO_BASELINE) - set(cov))
    if missing:
        print(f"note: not covered: {', '.join(missing)}. This is not a complete adoption baseline; run "
              "`gate baseline` without --only (or --only those checks) before adopting.")
    return 0


def visibility(repo: Repo, a) -> str | None:
    if a.visibility:
        return a.visibility
    if not a.offline:
        from .core import origin_slug, env_token
        slug = a.repo_slug or origin_slug(repo)
        if slug:
            code, meta = ci_hygiene.api(f"/repos/{slug}", env_token())
            if code == 200 and isinstance(meta, dict):
                return "private" if meta.get("private") else "public"
    return repo.config.get("gate", {}).get("visibility") or "public"


def run_checks(repo: Repo, names: list[str], a) -> list[Result]:
    results = []
    for name in names:
        fn, _ids, kind = CHECKS[name]
        try:
            results.append(fn(repo, a))
        except Exception as e:  # noqa: BLE001 - a crashing check is cannot-tell, never a pass
            r = Result(name, name)
            r.cannot(f"check crashed: {type(e).__name__}: {e}")
            results.append(r)
    return results


class _SanitisedStream:
    """A text stream whose encoding cannot carry every character, made unable to raise.

    Anything its inner encoding cannot represent is rewritten as a backslash escape
    (``\\u2192``) rather than raising. Used only when the stream itself cannot be
    reconfigured to UTF-8.
    """

    def __init__(self, inner):
        self._inner = inner

    @property
    def encoding(self):
        return getattr(self._inner, "encoding", None)

    def write(self, text: str):
        enc = getattr(self._inner, "encoding", None)
        if enc:
            try:
                text.encode(enc)
            except UnicodeEncodeError:
                text = text.encode(enc, "backslashreplace").decode(enc)
        return self._inner.write(text)

    def flush(self):
        flush = getattr(self._inner, "flush", None)
        if callable(flush):
            flush()


def safe_out(stream):
    """`stream`, changed so that printing to it can never raise UnicodeEncodeError.

    A finding's message quotes text taken from the repository, and a repository can contain any
    character. stdout on Windows is cp1252 unless PYTHONIOENCODING or the console says otherwise,
    and one U+2192 arrow in a KB file was enough to kill the gate: every check had already run,
    `render` raised, and the caller never reached the --json write or the verdict line. The
    command exited 1 with nothing behind it. A crash that mimics a verdict is the same defect as
    a check that cannot tell and prints nothing.

    UTF-8 is tried first, because that renders the character properly as well as not raising. A
    stream that refuses reconfigure is wrapped instead, so the report still prints, with the
    unrepresentable characters escaped. StringIO (contextlib.redirect_stdout) has no encoding and
    is returned untouched.
    """
    enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
    if not enc or enc == "utf8":
        return stream
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(encoding="utf-8", errors="backslashreplace")
            return stream
        except (AttributeError, OSError, ValueError):
            pass
    return _SanitisedStream(stream)


def render(repo: Repo, results: list[Result], out=None, max_items: int = 40) -> None:
    # `out` is resolved per call, so contextlib.redirect_stdout (gate_matrix.py) captures it.
    # safe_out here, not at the caller, because this is where repository text reaches a print,
    # and because a caller passing its own stream must get the same protection.
    out = safe_out(out or sys.stdout)
    print(f"saluca merge gate: {repo.root.name}  ({dt.date.today().isoformat()})", file=out)
    print(f"{'check':<19}{'status':<13}{'block':>6}{'warn':>6}{'waived':>8}{'debt':>6}", file=out)
    for r in results:
        b = sum(1 for f in r.findings if f.severity == BLOCK and f.state == "open")
        w = sum(1 for f in r.findings if f.severity == WARN)
        wv = sum(1 for f in r.findings if f.state == "waived")
        d = sum(1 for f in r.findings if f.state == "baselined")
        print(f"{r.check:<19}{r.status:<13}{b:>6}{w:>6}{wv:>8}{d:>6}", file=out)
    for r in results:
        shown = [f for f in r.findings if f.state == "open" and f.severity == BLOCK] + \
            [f for f in r.findings if f.severity == WARN] + [f for f in r.findings if f.state == "waived"]
        pre = [f for f in r.findings if f.state == "pre-existing"]
        if not shown and not pre and not (r.notes and r.status in (CANNOT, NA, CI_ONLY)):
            continue
        print(f"\n[{r.check}] {r.title}: {r.status}", file=out)
        for n in r.notes:
            print(f"  note: {n}", file=out)
        for f in shown[:max_items]:
            tag = "WAIVED" if f.state == "waived" else ("BLOCK" if f.severity == BLOCK else "warn")
            print(f"  {tag:<6} {f.where()}  {f.message}" + (f"  [{f.note}]" if f.note else ""), file=out)
        if len(shown) > max_items:
            print(f"  ... {len(shown) - max_items} more (use --json for all)", file=out)
        if pre:
            print(f"  pre-existing secrets ({len(pre)}, outside this change, not blocking; list them in the PR body "
                  "by fingerprint, never by value):", file=out)
            for f in pre[:max_items]:
                print(f"  pre    {f.where()}  {f.message}", file=out)
            if len(pre) > max_items:
                print(f"  ... {len(pre) - max_items} more (use --json for all)", file=out)


def verdict(results: list[Result]) -> int:
    st = [r.status for r in results]
    if FAIL in st:
        return 1
    if CANNOT in st:
        return 2
    return 0


def annotate(results: list[Result]) -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    for r in results:
        for f in r.findings:
            if f.state != "open":
                continue
            level = "error" if f.severity == BLOCK else "warning"
            loc = f" file={f.path}" + (f",line={f.line}" if f.line else "") if f.path and not f.path.startswith("(") else ""
            msg = f.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::{level}{loc},title=merge gate: {r.check}::{msg}" if loc else f"::{level} title=merge gate: {r.check}::{msg}")
        if r.status == CANNOT:
            print(f"::error title=merge gate: {r.check}::cannot tell: {'; '.join(r.notes)[:900]}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("| check | status | block | warn |\n|---|---|---|---|\n")
            for r in results:
                b = sum(1 for f in r.findings if f.severity == BLOCK and f.state == "open")
                w = sum(1 for f in r.findings if f.severity == WARN)
                fh.write(f"| {r.check} | {r.status} | {b} | {w} |\n")


def to_json(repo: Repo, results: list[Result]) -> dict:
    return {"repo": repo.root.name, "date": dt.date.today().isoformat(), "exit": verdict(results),
            "checks": [{"check": r.check, "status": r.status, "title": r.title, "notes": r.notes,
                        "findings": [f.__dict__ for f in r.findings]} for r in results]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="gate", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", nargs="?", default="run", choices=["run", "fast", "baseline", "detect", "list", "bootstrap"])
    ap.add_argument("files", nargs="*")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--only", help="comma-separated check names")
    ap.add_argument("--skip-settings", action="store_true", help="leave out branch-protection (a repo setting)")
    ap.add_argument("--json")
    ap.add_argument("--offline", action="store_true", help="no network: online checks become cannot-tell")
    ap.add_argument("--deep", action="store_true", help="also pip download every PyPI package the README installs")
    ap.add_argument("--no-audit", dest="audit", action="store_false")
    ap.add_argument("--no-sast", action="store_true", help="bootstrap: leave out semgrep")
    ap.add_argument("--no-history", action="store_true", help="secrets: tree only (pre-commit speed; never a push verdict)")
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--base-ref", help="the PR's base. Secrets: the change is merge-base(BASE, HEAD)..HEAD plus the working "
                    "tree, and only a secret it adds or touches blocks (default: the remote default branch, origin/HEAD, "
                    "origin/main or origin/master; none resolvable is cannot tell). Also the baseline-may-only-shrink rule")
    ap.add_argument("--whole-repo", action="store_true", help="secrets: no base; every commit of every ref is the change "
                    "and every finding blocks (a repo's first push, or a full audit)")
    ap.add_argument("--repo-slug")
    ap.add_argument("--semgrep-scope", choices=["full", "changed"], default="full",
                    help="semgrep: full (default; the weekly and local scan) or changed (PR-light: the files the change "
                         "touched, focused packs; needs --base-ref)")
    ap.add_argument("--branch")
    ap.add_argument("--visibility", choices=["public", "private"])
    ap.add_argument("--today", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    if a.command == "bootstrap":
        from . import bootstrap
        return bootstrap.main(a.files + ([] if a.audit else ["--no-audit"]) + (["--no-sast"] if a.no_sast else []))
    if a.command == "list":
        for name, (_fn, ids, kind) in CHECKS.items():
            print(f"{name:<19}{ids:<16}{kind}")
        return 0
    repo = Repo(Path(a.repo), base_ref=a.base_ref)
    if a.command == "detect":
        files = set(repo.tracked())
        py = any(f in files for f in ("pyproject.toml", "setup.py", "setup.cfg")) or any(
            re.match(r"requirements[\w.-]*\.txt$", f) for f in files)
        node = "package.json" in files
        lines = [f"python={'true' if py else 'false'}", f"node={'true' if node else 'false'}"]
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
        print("\n".join(lines))
        return 0
    if not repo.is_git():
        print(f"gate: {repo.root} is not a git work tree; cannot tell", file=sys.stderr)
        return 2
    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    cfg = Result("gate-config", "Gate configuration (.gate.toml waivers, .gate-baseline.json)")
    load_config(repo, cfg)
    ws = waivers(repo, cfg, today)

    if a.command == "fast":
        a.files = [f.replace("\\", "/") for f in a.files] or None
        a.no_history = True
        names = list(FAST)
    else:
        a.files = None
        names = list(CHECKS)
        if a.only:
            names = [n.strip() for n in a.only.split(",") if n.strip()]
            bad = [n for n in names if n not in CHECKS]
            if bad:
                print(f"gate: unknown check(s) {bad}; see `python -m gate list`", file=sys.stderr)
                return 2
        if a.skip_settings and "branch-protection" in names:
            names.remove("branch-protection")
    if "docs" in names or "paths" in names:
        a.visibility = visibility(repo, a)
    if a.command == "baseline" and a.semgrep_scope != "full":
        print("gate: `baseline` needs the full semgrep scope; a PR-light scan cannot record the debt", file=sys.stderr)
        return 2
    # Below normal priority (nice on POSIX) before any check starts a child: they all inherit it, so the person at
    # the keyboard wins under contention (2026-12-10). Never raised, only lowered.
    print(f"gate: {hostslot.lower_priority()}", file=sys.stderr)
    results = run_checks(repo, names, a)
    if a.command == "baseline":
        return write_baseline(repo, results, cfg, today)
    apply_waivers(results, ws)
    apply_baseline(repo, results, cfg, a.base_ref)
    for w in ws:
        if not w["_used"]:
            cfg.add(WARN, f"GATE-2: waive #{w['_n']} matches no finding; delete it", ".gate.toml", key=f"unused|{w['_n']}")
    if cfg.findings or cfg.forced:
        results.insert(0, cfg)
    render(repo, results)
    annotate(results)
    code = verdict(results)
    if a.json:
        Path(a.json).write_text(json.dumps(to_json(repo, results), indent=1, default=str), encoding="utf-8")
    word = {0: "GREEN", 1: "RED", 2: "RED (cannot tell)"}[code]
    ci_only = [r.check for r in results if r.status == CI_ONLY]
    print(f"\nVerdict: {word}." + (" Do not push." if code else "") +
          (f" CI-only, not judged here: {', '.join(ci_only)}." if ci_only else ""))
    return code


if __name__ == "__main__":
    sys.exit(main())
