"""agent_pr.py - how an agent opens a PR and ENDS: local gate, review on record, push, PR, GitHub auto-merge. No polling.

Cristian, 2026-11-27: "we shouldnt have processes waiting in an active session, we should have watchers that are on
grafana or something like that"; for merging he chose "GitHub auto-merge (Recommended)": once the review and the local
gate pass, the agent sets GitHub's own auto-merge and ends. GitHub merges only when every branch-protection required
check is green. The watcher (life-os agent_pr_watch.py, Windmill f/ops_monitoring/agent_pr_watch) shows the PR on the
Grafana "Agent PRs" dashboard, alerts on a red check, a conflict, >24 h or a disarmed auto-merge, and after the merge
runs the PR's allowlisted post-merge block. Workflow: saluca-handoff KB/workflows/agent-pr-auto-merge.md. Register 5ai.
Built by an agent (Claude Code, sub-agent of session cc-bd29cbeb).

    python tools/agent_pr.py open --repo <path> --title "..." --body-file body.md --review-file review.md \
        --agent "Claude Code" --session cc-xxxx [--post-merge-file steps.yaml] [--base main] [--remote origin]

In order, stopping at the first refusal (exit 1) or cannot-tell (exit 2):
  1. the tree is on a branch that is not the base, and clean;
  2. the LOCAL merge gate is green (gate.py run; exit 2 is red);
  3. the independent review is on record (--review-file, non-empty: who reviewed, what was checked, the verdict);
  4. the post-merge block, if any, is well formed (a syntax check; the watcher's allowlist, life-os agent_pr_spec.py,
     is the gate and refuses at merge time what this does not catch);
  5. push, open the PR with the agent-pr marker, the review, the block and the attribution;
  6. arm auto-merge (gh pr merge --auto --squash) ONLY when ALL of these hold, else the PR stays open, unarmed:
     - the repo allows auto-merge;
     - its base branch has required status checks, and EVERY check that ran on the base's head or has started on
       this PR's head is required or is a sub-job of the required merge gate (5ai: "every check on the head" green).
       A PR-only check that has not started yet is not seen here: the watcher refuses the post-merge block of any PR
       that merged with a head check not green, and alerts;
     - branch protection requires conversation resolution (5ai: no merge while a reviewer question is open);
     - the PR (file list read back from GitHub after the push, renames as delete + add) touches no HELD path.
     Then read back the armed state. On ANY refusal the PR is disarmed (--disable-auto) and that is read back, so a
     re-run never leaves an earlier arming in place. Holds are enforced HERE and DETECTED by the watcher; GitHub itself
     does not refuse them until CODEOWNERS plus code-owner review exist on the held paths (proposed, his call).
The marker carries block_sha256 of the post-merge block, so a block edited after the review is refused by the watcher.
Then it exits. It never waits for CI and never merges by itself.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE = HERE / "gate.py"
MARKER = '<!-- agent-pr v1 agent="{agent}" session="{session}"{extra} -->'
#: Kept in step with life-os agent_pr_spec.KINDS. A kind missing here only fails early; the watcher is the gate.
KNOWN_KINDS = ("checkout_ff", "windmill_push", "windmill_enable", "drift_check", "verify_log")
#: (repo, path regex) the agent may open but never arm. The SAME list as life-os agent_pr_spec.HELD (the watcher
#: alerts on an armed or merged one): 5ai's holds plus the gate code, which auto-merge must never widen by itself.
HELD = (
    ("salucallc/saluca-handoff", r"^KB/reference/standing-authorisations\."),
    ("salucallc/estate-rules", r"."),
    ("salucallc/saluca-corp", r"^agents/"),
    ("salucallc/life-os", r"^(agent_pr_[a-z]+|agent_merge[a-z_]*|incident_fixer|alert_triage|machine_creds)\.py$"),
    ("salucallc/social-publisher",
     r"^(autonomy|clause_registry|video_gate|x_autoreply|engagement_auto|x_cold|follow_auto)\.py$"),
    ("salucallc/social-publisher", r"^[a-z_]*_5[a-z]{1,2}\.py$"),
    ("salucallc/social-publisher", r"^proposals/register_"),
    ("salucallc/saluca-windmill", r"^nas/(program-runner/runner|game-team/team)\.py$"),
    ("salucallc/ci-shared", r"^tools/agent_pr\.py$"),
)
GATE_ALL = "Merge gate all"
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


def block_hash(text: str) -> str:
    """Same as life-os agent_pr_spec.block_hash: sha256 of the block text, CRLF folded, stripped."""
    return hashlib.sha256(text.replace(chr(13) + chr(10), chr(10)).strip().encode("utf-8")).hexdigest()


def compose_body(body: str, review: str, block: str | None, agent: str, session: str) -> str:
    extra = f' block_sha256="{block_hash(block)}"' if block else ""
    parts = [MARKER.format(agent=agent, session=session, extra=extra), body.strip(), "## Independent review",
             review.strip()]
    if block:
        parts += ["## Post-merge steps (run by the watcher, allowlisted)", "```post-merge\n" + block.strip() + "\n```"]
    return "\n\n".join(parts) + FOOTER.format(agent=agent, session=session)


def uncovered(required: list[str], ran: list[str]) -> list[str]:
    """Checks that ran on the base's head but that auto-merge would not wait for. A sub-job of the required merge gate
    ("<caller> / Merge gate (x)") is covered by "<caller> / Merge gate all", which fails when any sub-job fails."""
    gate_prefixes = [r[: -len(GATE_ALL)] + "Merge gate (" for r in required if r.endswith(GATE_ALL)]
    return sorted({c for c in ran if c not in required and not any(c.startswith(g) for g in gate_prefixes)})


def readiness(repo: str, base: str, cwd: Path, pr_head: str | None = None) -> str | None:
    """None when GitHub auto-merge here means 'merge when every check is green'; else the reason not to arm."""
    info = json.loads(sh(["gh", "api", f"repos/{repo}"], cwd))
    if not info.get("allow_auto_merge"):
        return f"{repo} does not allow auto-merge"
    r = subprocess.run(["gh", "api", f"repos/{repo}/branches/{base}/protection"], cwd=str(cwd),
                       capture_output=True, text=True)
    prot = json.loads(r.stdout) if r.returncode == 0 else {}
    required = list((prot.get("required_status_checks") or {}).get("contexts") or [])
    rules = json.loads(sh(["gh", "api", f"repos/{repo}/rules/branches/{base}"], cwd) or "[]")
    required += [c["context"] for x in rules if x.get("type") == "required_status_checks"
                 for c in x.get("parameters", {}).get("required_status_checks", [])]
    if not required:
        return f"{repo}:{base} has no required status checks, so auto-merge would merge on nothing"
    resolution = (prot.get("required_conversation_resolution") or {}).get("enabled") or any(
        x.get("type") == "pull_request" and x.get("parameters", {}).get("required_review_thread_resolution")
        for x in rules)
    if not resolution:
        return f"{repo}:{base} does not require conversation resolution, so an open review question would not block"
    head = sh(["gh", "api", f"repos/{repo}/commits/{base}", "-q", ".sha"], cwd)
    runs = json.loads(sh(["gh", "api", f"repos/{repo}/commits/{head}/check-runs?per_page=100"], cwd))
    statuses = json.loads(sh(["gh", "api", f"repos/{repo}/commits/{head}/status"], cwd))
    ran = [c["name"] for c in runs.get("check_runs") or []] + [c["context"] for c in statuses.get("statuses") or []]
    if runs.get("total_count", 0) > len(runs.get("check_runs") or []):
        return f"{repo}:{base} has more check runs than one page; cannot tell they are all required"
    if pr_head:  # PR-only or path-filtered workflows never run on the base: count what started on this PR too
        pr_runs = json.loads(sh(["gh", "api", f"repos/{repo}/commits/{pr_head}/check-runs?per_page=100"], cwd))
        ran += [c["name"] for c in pr_runs.get("check_runs") or []]
    left = uncovered(required, ran)
    if left:
        return (f"{repo}:{base} runs checks that are not required ({', '.join(left[:6])}); auto-merge would not wait "
                "for them. Propose making them required")
    return None


def disarm(pr_url: str, cwd: Path) -> None:
    """A refusal on a PR that an earlier run armed must not leave it armed. Read back; cannot tell is a Stop."""
    subprocess.run(["gh", "pr", "merge", pr_url, "--disable-auto"], cwd=str(cwd), capture_output=True, text=True)
    armed = sh(["gh", "pr", "view", pr_url, "--json", "autoMergeRequest", "-q", ".autoMergeRequest.mergeMethod"], cwd)
    if armed:
        raise Stop(f"agent_pr: {pr_url} is still armed ({armed}) after --disable-auto; disarm it by hand")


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
    g = subprocess.run([sys.executable, str(GATE), "run", "--repo", str(repo_dir)], cwd=str(repo_dir))
    if g.returncode != 0:
        raise Stop(f"agent_pr: the local merge gate is not green (exit {g.returncode}); not pushing")
    url = sh(["git", "remote", "get-url", a.remote], repo_dir)
    m = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url)
    if not m:
        raise Stop(f"agent_pr: origin {url} is not a GitHub repo")
    repo = m.group(1)
    body = compose_body(Path(a.body_file).read_text(encoding="utf-8"), review, block, a.agent, a.session)
    sh(["git", "push", "-u", a.remote, branch], repo_dir)
    existing = sh(["gh", "pr", "list", "-R", repo, "--head", branch, "--json", "url", "-q", ".[0].url"], repo_dir)
    if existing:
        sh(["gh", "pr", "edit", existing, "--body", body], repo_dir)
        pr_url = existing
    else:
        pr_url = sh(["gh", "pr", "create", "-R", repo, "--base", a.base, "--head", branch, "--title", a.title,
                     "--body", body], repo_dir).splitlines()[-1]
    print(f"agent_pr: PR {pr_url}")
    listing = json.loads(sh(["gh", "pr", "view", pr_url, "--json", "files,changedFiles"], repo_dir))
    files = [f["path"] for f in listing.get("files") or []]
    local = sh(["git", "diff", "--name-only", "--no-renames", f"{a.remote}/{a.base}...HEAD"], repo_dir).splitlines()
    if listing.get("changedFiles", -1) != len(files):
        disarm(pr_url, repo_dir)
        print("agent_pr: NOT armed: GitHub's file list is paginated or unreadable; cannot tell which paths it touches")
        return 2
    held = held_paths(repo, sorted(set(files) | set(local)))
    head = sh(["git", "rev-parse", "HEAD"], repo_dir)
    why = (f"touches paths held for Cristian's word (5ai): {', '.join(held[:5])}" if held
           else readiness(repo, a.base, repo_dir, pr_head=head))
    if why:
        disarm(pr_url, repo_dir)
        print(f"agent_pr: NOT armed: {why}. The PR stays open for a person.")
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
    o.add_argument("--remote", default="origin", help="the GitHub remote (saluca-windmill: gh)")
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
