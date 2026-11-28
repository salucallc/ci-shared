"""Tests for tools/agent_pr.py's pure parts: the post-merge syntax check, the held paths and the PR body.
Agent act (Claude Code, sub-agent of session cc-bd29cbeb), 2026-11-27.

    python -m pytest -q gate/tests/test_agent_pr.py
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[2] / "tools" / "agent_pr.py"
_spec = importlib.util.spec_from_file_location("agent_pr", TOOL)
ap = importlib.util.module_from_spec(_spec)
sys.modules["agent_pr"] = ap
_spec.loader.exec_module(ap)


def test_lint_accepts_known_kinds_in_order():
    assert ap.lint_block("- kind: checkout_ff\n  target: life-os\n- kind: drift_check\n  expect: x\n") == [
        "checkout_ff", "drift_check"]


@pytest.mark.parametrize("text", [
    "- kind: shell\n  cmd: x\n",
    "- target: life-os\n",
    "kind: checkout_ff\n",
    "# only a comment\n",
    "- kind: checkout_ff\n    target: deep\n",
])
def test_lint_refuses(text):
    with pytest.raises(ap.Stop):
        ap.lint_block(text)


def test_held_paths():
    assert ap.held_paths("salucallc/saluca-handoff", ["KB/reference/standing-authorisations.json", "KB/x.md"]) == [
        "KB/reference/standing-authorisations.json"]
    assert ap.held_paths("salucallc/estate-rules", ["anything.md"]) == ["anything.md"]
    assert ap.held_paths("salucallc/saluca-corp", ["agents/x.md", "docs/y.md"]) == ["agents/x.md"]
    assert ap.held_paths("salucallc/life-os", ["KB/reference/standing-authorisations.json"]) == []


def test_body_carries_marker_review_block_and_attribution():
    b = ap.compose_body("What it does.", "Reviewed by X: verdict ok.", "- kind: checkout_ff\n  target: life-os",
                        "Claude Code", "cc-1")
    assert b.startswith('<!-- agent-pr v1 agent="Claude Code" session="cc-1" block_sha256="')
    assert ap.block_hash("- kind: checkout_ff\n  target: life-os") in b.splitlines()[0]
    assert "## Independent review" in b and "```post-merge\n- kind: checkout_ff" in b
    assert "Agent-authored PR" in b and "Generated with [Claude Code]" in b
    assert "```post-merge" not in ap.compose_body("x", "y" * 50, None, "a", "s")


def test_held_covers_gate_code():
    assert ap.held_paths("salucallc/life-os", ["agent_pr_spec.py"]) == ["agent_pr_spec.py"]
    assert ap.held_paths("salucallc/social-publisher", ["clause_registry.py", "crosspost_5al.py"]) == [
        "clause_registry.py", "crosspost_5al.py"]


def test_uncovered_checks():
    req = ["gate / Merge gate all"]
    assert ap.uncovered(req, ["gate / Merge gate all", "gate / Merge gate (secrets)"]) == []
    assert ap.uncovered(req, ["gate / Merge gate all", "gitleaks"]) == ["gitleaks"]
    assert ap.uncovered(["gitleaks", "test"], ["gitleaks", "test", "gate / Merge gate (x)"]) == ["gate / Merge gate (x)"]


def test_block_hash_matches_the_watchers_definition():
    # life-os agent_pr_spec.block_hash: sha256 of text with CRLF folded, stripped
    import hashlib
    assert ap.block_hash("a\r\nb\n") == hashlib.sha256(b"a\nb").hexdigest()
