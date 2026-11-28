"""agent_pr.py - how an agent opens a PR and ENDS: local gate, review on record, push, PR, GitHub auto-merge. No polling.

Cristian, 2026-11-27: "we shouldnt have processes waiting in an active session, we should have watchers that are on
grafana or something like that"; for merging he chose "GitHub auto-merge (Recommended)": once the review and the local
gate pass, the agent sets GitHub's own auto-merge and ends. GitHub merges only when every branch-protection required
check is green. The watcher (life-os agent_pr_watch.py, Windmill f/ops_monitoring/agent_pr_watch) shows the PR on the
Grafana "Agent PRs" dashboard, alerts on a red check, a conflict, >24 h or a disarmed auto-merge, and after the merge
runs the PR's allowlisted post-merge block. Workflow: saluca-handoff KB/workflows/agent-pr-auto-merge.md. Register 5ai.
Built by an agent (Claude Code, sub-agent of session cc-bd29cbeb).

    python tools/agent_pr.py open --repo <path> --title "..." --body-file body.md --review-file review.md \
        --agent "Claude Code" --session cc-xxxx [--post-merge-file steps.yaml] [--base main]

In order, stopping at the first refusal (exit 1) or cannot-tell (exit 2):
  1. the tree is on a branch that is not the base, and clean;
  2. the LOCAL merge gate is green (gate.py run; exit 2 is red);
  3. the independent review is on record (--review-file, non-empty: who reviewed, what was checked, the verdict);
  4. the post-merge block, if any, is well formed (a syntax check; the watcher's allowlist, life-os agent_pr_spec.py,
     is the gate and refuses at merge time what this does not catch);
  5. push, open the PR with the agent-pr marker, the review, the block and the attribution;
  6. arm auto-merge (gh pr merge --auto --squash) ONLY when the repo allows it AND its base branch has required status
     checks AND the PR touches no path held for Cristian's own word (5ai): the register and its twin, the estate
     rules, persona files. Otherwise the PR is left open, unarmed, and the tool says why. Read back the armed state.
Then it exits. It never waits for CI and never merges by itself.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE = HERE / "gate.py"
MARKER = '<!-- agent-pr v1 agent="{agent}" session="{session}" -->'
#: Kept in step with life-os agent_pr_spec.KINDS. A kind missing here only fails early; the watcher is the gate.
KNOWN_KINDS = ("checkout_ff", "windmill_push", "windmill_enable", "register_apply", "drift_check", "verify_log")
#: (repo, path regex) the agent may open but never arm: 5ai holds these for Cristian's word on that PR.
HELD = (
    ("salucallc/saluca-handoff", r"^KB/reference/standing-authorisations\.(md|json)$"),
    ("salucallc/estate-rules", r"."),
    ("salucallc/saluca-corp", r"^agents/"),
)
FOOTER = ("\n\n---\nAgent-authored PR ({agent}, session {session}). GitHub records Cristian because the credential "
          "is his; opening it and arming auto-merge are agent acts under 5ai. GitHub merges only when every required "
          "check is green.\n\n\U0001F916 Generated with [Claude Code](https://claude.com/claude-code)\n")


class Stop(SystemExit):
    pass


def sh(argv: list[str], cwd: str | Path, check: bool = True) -> str:
    r = subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode != 0:
        raise Stop(f"agent_pr: {' '.join(argv[:3])} exit {r.returncode}: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout.strip()


def lint_block(text: str) -> list[str]:
    """Syntax only. Returns the kinds in order. Raises Stop on anything that is not '- kind: x' / '  key: value'."""
    kinds = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^(- |  )([a-z_]+):( .*)?$", line.rstrip())
        if not m:
            raise Stop(f"agent_pr: post-merge line {n} is not '- key: value' or '  key: value'")
        if m.group(1) == "- " and m.group(2) != "kind":
            raise Stop(f"agent_pr: post-merge line {n}: each step starts with '- kind:'")
        if m.group(2) == "kind":
            k = (m.group(3) or "").strip()
            if k not in KNOWN_KINDS:
                raise Stop(f"agent_pr: post-merge line {n}: unknown kind {k!r}; known: {', '.join(KNOWN_KINDS)}")
            kinds.append(k)
    if not kinds:
        raise Stop("agent_pr: the post-merge file has no steps")
    return kinds


def held_paths(repo: str, files: list[str]) -> list[str]:
    return [f for r, rx in HELD if r == repo for f in files if re.search(rx, f)]


def compose_body(body: str, review: str, block: str | None, agent: str, session: str) -> str:
    parts = [MARKER.format(agent=agent, session=session), body.strip(), "## Independent review", review.strip()]
    if block:
        parts += ["## Post-merge steps (run by the watcher, allowlisted)", "```post-merge\n" + block.strip() + "\n```"]
    return "\n\n".join(parts) + FOOTER.format(agent=agent, session=session)


def readiness(repo: str, base: str, cwd: Path) -> str | None:
    """None when GitHub auto-merge here means 'merge when the required checks are green'; else the reason not to arm."""
    info = json.loads(sh(["gh", "api", f"repos/{repo}"], cwd))
    if not info.get("allow_auto_merge"):
        return f"{repo} does not allow auto-merge"
    r = subprocess.run(["gh", "api", f"repos/{repo}/branches/{base}/protection/required_status_checks"],
                       cwd=str(cwd), capture_output=True, text=True)
    classic = json.loads(r.stdout).get("contexts") if r.returncode == 0 else []
    rules = json.loads(sh(["gh", "api", f"repos/{repo}/rules/branches/{base}"], cwd) or "[]")
    ruled = [c for x in rules if x.get("type") == "required_status_checks"
             for c in x.get("parameters", {}).get("required_status_checks", [])]
    if not classic and not ruled:
        return f"{repo}:{base} has no required status checks, so auto-merge would merge on nothing"
    return None


def cmd_open(a: argparse.Namespace) -> int:
    repo_dir = Path(a.repo).resolve()
    branch = sh(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo_dir)
    if branch in (a.base, "HEAD"):
        raise Stop(f"agent_pr: on {branch}; agents work on a branch, never the base")
    if sh(["git", "status", "--porcelain", "--untracked-files=no"], repo_dir):
        raise Stop("agent_pr: uncommitted tracked changes; commit first (git commits the index, not the file)")
    review = Path(a.review_file).read_text(encoding="utf-8") if a.review_file else ""
    if len(review.strip()) < 40:
        raise Stop("agent_pr: --review-file must hold the independent review (who, what was checked, verdict)")
    block = Path(a.post_merge_file).read_text(encoding="utf-8") if a.post_merge_file else None
    if block is not None:
        lint_block(block)
    if not a.skip_gate:
        g = subprocess.run([sys.executable, str(GATE), "run", "--repo", str(repo_dir)], cwd=str(repo_dir))
        if g.returncode != 0:
            raise Stop(f"agent_pr: the local merge gate is not green (exit {g.returncode}); not pushing")
    url = sh(["git", "remote", "get-url", "origin"], repo_dir)
    m = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url)
    if not m:
        raise Stop(f"agent_pr: origin {url} is not a GitHub repo")
    repo = m.group(1)
    files = sh(["git", "diff", "--name-only", f"origin/{a.base}...HEAD"], repo_dir).splitlines()
    body = compose_body(Path(a.body_file).read_text(encoding="utf-8"), review, block, a.agent, a.session)
    sh(["git", "push", "-u", "origin", branch], repo_dir)
    existing = sh(["gh", "pr", "list", "--head", branch, "--json", "url", "-q", ".[0].url"], repo_dir)
    if existing:
        sh(["gh", "pr", "edit", existing, "--body", body], repo_dir)
        pr_url = existing
    else:
        pr_url = sh(["gh", "pr", "create", "--base", a.base, "--head", branch, "--title", a.title, "--body", body],
                    repo_dir).splitlines()[-1]
    print(f"agent_pr: PR {pr_url}")
    held = held_paths(repo, files)
    why = (f"touches paths held for Cristian's word (5ai): {', '.join(held[:5])}" if held
           else readiness(repo, a.base, repo_dir))
    if why:
        print(f"agent_pr: NOT armed: {why}. The PR stays open for a person; the watcher does not see unarmed repos.")
        return 1
    sh(["gh", "pr", "merge", pr_url, "--auto", "--squash"], repo_dir)
    armed = sh(["gh", "pr", "view", pr_url, "--json", "autoMergeRequest", "-q", ".autoMergeRequest.mergeMethod"], repo_dir)
    if armed != "SQUASH":
        raise Stop(f"agent_pr: auto-merge did not read back as armed ({armed!r}); cannot tell")
    print("agent_pr: auto-merge ARMED (squash). Done: GitHub merges on green, the watcher does the rest. Ending.")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("open")
    o.add_argument("--repo", default=".")
    o.add_argument("--title", required=True)
    o.add_argument("--body-file", required=True)
    o.add_argument("--review-file", required=True)
    o.add_argument("--post-merge-file")
    o.add_argument("--agent", required=True)
    o.add_argument("--session", required=True)
    o.add_argument("--base", default="main")
    o.add_argument("--skip-gate", action="store_true", help="only when the gate already ran green on this HEAD")
    sub.add_parser("lint").add_argument("file")
    a = p.parse_args(argv)
    if a.cmd == "lint":
        print(" -> ".join(lint_block(Path(a.file).read_text(encoding="utf-8"))))
        return 0
    return cmd_open(a)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Stop as e:
        print(e.code if isinstance(e.code, str) else e, file=sys.stderr)
        sys.exit(1)
